//! `ndn-sec` — manage a file-based PIB of Ed25519 / ECDSA-P256 keys and
//! self-signed certificates for `ndn-fwd` and other NDN tools.
//!
//! Beyond key generation, `ndn-sec export` / `ndn-sec import` move whole
//! identities — certificate plus password-encrypted private key — through
//! the ndn-cxx-compatible SafeBag wire (`ndnsec export`/`import` interop)
//! for both supported signature types.

mod os_keeper;

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use bytes::Bytes;
use clap::{Parser, Subcommand, ValueEnum};
use ndn_packet::Name;
use ndn_security::{
    SecurityManager,
    cert_cache::Certificate,
    pib::{FilePib, name_to_uri},
    safebag::SafeBag,
    spki,
};

/// Signature/key algorithm for a freshly generated identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum KeyType {
    /// Ed25519 (compact, fast; ndn-rs-native — not verifiable by ndn-cxx/NFD).
    Ed25519,
    /// ECDSA P-256 (interops with ndn-cxx / NFD and `ndnsec`).
    Ecdsa,
}

#[derive(Parser)]
#[command(
    name = "ndn-sec",
    about = "NDN key and certificate management",
    version
)]
struct Cli {
    /// Path to the PIB directory.  Defaults to $NDN_PIB or ~/.ndn/pib.
    #[arg(long, global = true, env = "NDN_PIB")]
    pib: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new key pair and self-signed certificate.
    Keygen {
        /// NDN identity name (e.g., /ndn/router1).
        name: String,

        /// Key algorithm: `ed25519` (default) or `ecdsa` (P-256, ndn-cxx-interop).
        #[arg(long, value_enum, default_value_t = KeyType::Ed25519)]
        r#type: KeyType,

        /// Also register the new certificate as a trust anchor in the PIB.
        #[arg(long)]
        anchor: bool,

        /// Certificate validity in days (default: 365).
        #[arg(long, default_value = "365")]
        days: u64,

        /// Skip silently if a key for this identity already exists in the PIB.
        ///
        /// Useful for idempotent NixOS / systemd ExecStartPre invocations:
        /// the key is generated on first boot and ignored on subsequent starts.
        #[arg(long)]
        skip_if_exists: bool,
    },

    /// Display certificate details for a stored key.
    Certdump {
        /// NDN identity name.
        name: String,

        /// Write the certificate itself, base64 as `ndnsec cert-dump`, to
        /// this file (`-`: stdout) instead.
        #[arg(short, long)]
        out: Option<String>,
    },

    /// Certify another identity's key with a key of this PIB. The request is
    /// that identity's self-signed certificate (`certdump -o`).
    Certify {
        /// Certificate file, raw TLV or base64; `-` reads from stdin.
        request: String,

        /// Identity to certify; a request of any other is refused. The
        /// certificate lets its holder speak for this name and all below it.
        #[arg(long)]
        identity: String,

        /// Identity whose key signs the certificate.
        #[arg(long)]
        issuer: String,

        /// Certificate validity in days.
        #[arg(long, default_value = "365")]
        days: u64,

        /// Output file for the certificate (base64); `-` writes to stdout.
        #[arg(short, long, default_value = "-")]
        out: String,
    },

    /// Store a certificate somebody else issued or published: this PIB's
    /// key's, an issuer's on its chain (served beside it), or a trust anchor.
    Install {
        /// Certificate file, raw TLV or base64; `-` reads from stdin.
        file: String,

        /// Store it as a trust anchor.
        #[arg(long)]
        anchor: bool,
    },

    /// List all keys stored in the PIB.
    List,

    /// Delete a key and its certificate from the PIB.
    Delete {
        /// NDN identity name.
        name: String,
    },

    /// Export an identity as a SafeBag (cert + password-encrypted private
    /// key), compatible with `ndnsec import`. Works for both Ed25519 and
    /// ECDSA-P256 keys.
    Export {
        /// NDN identity name (e.g., /ndn/router1).
        name: String,

        /// Output file. Defaults to `<identity-tail>.safebag` in the CWD;
        /// `-` writes to stdout.
        #[arg(short, long)]
        out: Option<String>,

        /// Passphrase to encrypt the private key. Prompted on stdin when
        /// omitted (or piped: `echo pw | ndn-sec export … `).
        #[arg(long)]
        password: Option<String>,

        /// Wire encoding: `base64` (default, `ndnsec`-compatible text) or
        /// `raw` (binary SafeBag TLV).
        #[arg(long, value_enum, default_value_t = WireFormat::Base64)]
        format: WireFormat,
    },

    /// Import a SafeBag (from `ndn-sec export` or `ndnsec export`) into the
    /// PIB. The file may be raw TLV or base64; the key name is taken from
    /// the embedded certificate. Works for both Ed25519 and ECDSA-P256.
    Import {
        /// SafeBag file to import; `-` reads from stdin.
        file: String,

        /// Passphrase that decrypts the SafeBag. Prompted on stdin when
        /// omitted.
        #[arg(long)]
        password: Option<String>,

        /// Also register the imported certificate as a trust anchor.
        #[arg(long)]
        anchor: bool,
    },

    /// Trust anchor sub-commands.
    #[command(subcommand_value_name = "SUBCOMMAND")]
    Anchor {
        #[command(subcommand)]
        subcmd: AnchorCmd,
    },
}

/// On-wire encoding for `ndn-sec export`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum WireFormat {
    /// Base64 text — what `ndnsec export` emits; safe to paste/email.
    Base64,
    /// Raw binary SafeBag TLV.
    Raw,
}

#[derive(Subcommand)]
enum AnchorCmd {
    /// Mark an existing key's certificate as a trust anchor.
    Add {
        /// NDN identity name.
        name: String,
    },
    /// Remove a trust anchor from the PIB.
    Remove {
        /// NDN identity name.
        name: String,
    },
    /// List all trust anchors stored in the PIB.
    List,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    os_keeper::install();
    let pib_path = resolve_pib_path(cli.pib.as_deref());

    match cli.command {
        Command::Keygen {
            name,
            r#type,
            anchor,
            days,
            skip_if_exists,
        } => {
            cmd_keygen(&pib_path, &name, r#type, anchor, days, skip_if_exists)?;
        }
        Command::Certdump { name, out } => match out {
            Some(out) => cmd_cert_export(&pib_path, &name, &out)?,
            None => cmd_certdump(&pib_path, &name)?,
        },
        Command::Certify {
            request,
            identity,
            issuer,
            days,
            out,
        } => {
            cmd_certify(&pib_path, &request, &identity, &issuer, days, &out)?;
        }
        Command::Install { file, anchor } => {
            cmd_install(&pib_path, &file, anchor)?;
        }
        Command::List => {
            cmd_list(&pib_path)?;
        }
        Command::Delete { name } => {
            cmd_delete(&pib_path, &name)?;
        }
        Command::Export {
            name,
            out,
            password,
            format,
        } => {
            cmd_export(&pib_path, &name, out.as_deref(), password, format)?;
        }
        Command::Import {
            file,
            password,
            anchor,
        } => {
            cmd_import(&pib_path, &file, password, anchor)?;
        }
        Command::Anchor { subcmd } => match subcmd {
            AnchorCmd::Add { name } => cmd_anchor_add(&pib_path, &name)?,
            AnchorCmd::Remove { name } => cmd_anchor_remove(&pib_path, &name)?,
            AnchorCmd::List => cmd_anchor_list(&pib_path)?,
        },
    }

    Ok(())
}

fn cmd_keygen(
    pib_path: &PathBuf,
    name_str: &str,
    key_type: KeyType,
    make_anchor: bool,
    days: u64,
    skip_if_exists: bool,
) -> anyhow::Result<()> {
    use ndn_security::Signer as _;

    let identity = parse_name(name_str)?;
    let pib = FilePib::new(pib_path, ndn_tools_core::keeper::process())?;

    if skip_if_exists
        && let Ok(existing_pib) = FilePib::open(pib_path, ndn_tools_core::keeper::process())
        && find_key_name(&existing_pib, &identity).is_some()
    {
        return Ok(());
    }

    // Certificate Format v2: the key is `<identity>/KEY/<keyid>` (a random
    // 8-byte key id, as ndn-cxx and `ndn-fwd` auto_init generate); its
    // self-signed certificate `<key>/self/<version>`.
    let key_name = ndn_security::cert_name::new_key_name(&identity)?;

    // The certificate carries the public key in SPKI form for both
    // algorithms (Certificate Format v2 §3); `issue_self_signed` signs it
    // with the key itself.
    let mgr = SecurityManager::new();
    let pk = match key_type {
        KeyType::Ed25519 => {
            let signer = pib.generate_ed25519(&key_name)?;
            let pk = spki::wrap_ed25519(&signer.public_key_bytes());
            mgr.install_signer(signer);
            pk
        }
        KeyType::Ecdsa => {
            let signer = pib.generate_ecdsa_p256(&key_name)?;
            // `EcdsaP256Signer::public_key()` already returns SPKI DER.
            let pk = signer
                .public_key()
                .ok_or_else(|| anyhow::anyhow!("ECDSA signer produced no public key"))?;
            mgr.install_signer(signer);
            pk
        }
    };
    let cert = mgr.issue_self_signed(&key_name, pk, days * 24 * 3600 * 1_000)?;
    pib.store_cert(&key_name, &cert)?;

    if make_anchor {
        pib.add_trust_anchor(&key_name, &cert)?;
        println!("Generated key and self-signed certificate for {name_str} (trust anchor).");
    } else {
        println!("Generated key and self-signed certificate for {name_str}.");
    }

    println!("  Algorithm  : {}", key_type_label(key_type));
    println!("  Key name   : {key_name}");
    println!("  Cert name  : {}", cert.name);
    println!("  Public key : {}", hex_encode(&cert.public_key));
    println!("  Valid from : {}", format_ns(cert.valid_from));
    println!("  Valid until: {}", format_ns(cert.valid_until));
    println!("  PIB        : {}", pib_path.display());

    Ok(())
}

fn cmd_export(
    pib_path: &PathBuf,
    name_str: &str,
    out: Option<&str>,
    password: Option<String>,
    format: WireFormat,
) -> anyhow::Result<()> {
    let identity = parse_name(name_str)?;
    let pib = open_pib(pib_path)?;
    let key_name = find_key_name(&pib, &identity).ok_or_else(|| {
        anyhow::anyhow!("No key for {name_str}. Run `ndn-sec keygen {name_str}` first.")
    })?;

    let password = resolve_password(password, "Passphrase to encrypt the private key: ", true)?;
    if password.is_empty() {
        anyhow::bail!("refusing to export with an empty passphrase");
    }

    let wire = pib
        .export_safebag(&key_name, password.as_bytes())
        .map_err(|e| anyhow::anyhow!("export failed: {e}"))?;

    let payload: Vec<u8> = match format {
        WireFormat::Raw => wire,
        WireFormat::Base64 => {
            let mut s = base64::engine::general_purpose::STANDARD.encode(&wire);
            s.push('\n');
            s.into_bytes()
        }
    };

    // Default file name from the identity tail, e.g. /ndn/router1 → router1.safebag.
    let default_name = identity
        .components()
        .last()
        .map(|c| String::from_utf8_lossy(c.value.as_ref()).into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "identity".to_owned());
    let out = out
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{default_name}.safebag"));

    if out == "-" {
        std::io::stdout().write_all(&payload)?;
    } else {
        // Passphrase-encrypted, but still private key material: owner-only.
        ndn_security::secure_fs::write_private(std::path::Path::new(&out), &payload)?;
        eprintln!("Exported {key_name}");
        eprintln!(
            "  → {out} ({} bytes, {})",
            payload.len(),
            format_label(format)
        );
        eprintln!("  Import elsewhere with `ndn-sec import {out}` or `ndnsec import {out}`.");
    }
    Ok(())
}

fn cmd_import(
    pib_path: &PathBuf,
    file: &str,
    password: Option<String>,
    make_anchor: bool,
) -> anyhow::Result<()> {
    let raw = if file == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf)?;
        buf
    } else {
        std::fs::read(file).map_err(|e| anyhow::anyhow!("read {file}: {e}"))?
    };
    let wire = normalize_safebag_bytes(&raw)
        .ok_or_else(|| anyhow::anyhow!("input is neither a raw SafeBag TLV nor base64"))?;

    // The embedded certificate names the key, so the operator doesn't have
    // to restate it: the key is the certificate name without its issuer id
    // and version.
    let bag = SafeBag::decode(&wire).map_err(|e| anyhow::anyhow!("SafeBag decode: {e}"))?;
    let cert_data = ndn_packet::Data::decode(Bytes::copy_from_slice(&bag.certificate))
        .map_err(|e| anyhow::anyhow!("certificate Data decode: {e:?}"))?;
    let cert =
        Certificate::decode(&cert_data).map_err(|e| anyhow::anyhow!("Certificate decode: {e}"))?;
    let key_name = cert.key_name();

    let password = resolve_password(password, "Passphrase that decrypts the SafeBag: ", false)?;

    let pib = FilePib::new(pib_path, ndn_tools_core::keeper::process())?;
    let stored = pib
        .store_safebag(&key_name, &wire, password.as_bytes())
        .map_err(|e| {
            anyhow::anyhow!("import failed (wrong passphrase or unsupported key?): {e}")
        })?;

    println!("Imported identity into {}", pib_path.display());
    println!("  Key name   : {key_name}");
    println!("  Cert name  : {}", stored.name);

    if make_anchor {
        pib.add_trust_anchor(&key_name, &stored)
            .map_err(|e| anyhow::anyhow!("imported, but anchor-add failed: {e}"))?;
        println!("  Trust anchor: yes");
    }
    Ok(())
}

/// Accept either a raw SafeBag TLV (starts with the 0x80 type byte) or a
/// base64-encoded one (what `ndnsec export` emits). Returns the raw wire.
fn normalize_safebag_bytes(input: &[u8]) -> Option<Vec<u8>> {
    tlv_or_base64(input, 0x80)
}

/// `input` if it is a TLV of type `tlv`, or the one it is base64 of.
fn tlv_or_base64(input: &[u8], tlv: u8) -> Option<Vec<u8>> {
    if input.first() == Some(&tlv) {
        return Some(input.to_vec());
    }
    // Strip whitespace/newlines, then base64-decode.
    let cleaned: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .ok()
        .filter(|w| w.first() == Some(&tlv))
}

/// Resolve a passphrase from the `--password` flag or an interactive/piped
/// stdin read. `confirm` re-prompts to catch typos on the export side.
///
/// Note: stdin input is not hidden (no extra dependency); pipe the password
/// or use `--password` in scripts. Empty input is returned verbatim so the
/// caller can decide whether to reject it.
fn resolve_password(flag: Option<String>, prompt: &str, confirm: bool) -> anyhow::Result<String> {
    if let Some(p) = flag {
        return Ok(p);
    }
    let pw = read_line_prompt(prompt)?;
    // Re-prompt only on an interactive terminal — a piped password has no
    // second line to read.
    if confirm && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let again = read_line_prompt("Confirm passphrase: ")?;
        if pw != again {
            anyhow::bail!("passphrases did not match");
        }
    }
    Ok(pw)
}

/// Print `prompt` to stderr and read one line from stdin (trailing newline
/// stripped). Works for both interactive and piped input.
fn read_line_prompt(prompt: &str) -> anyhow::Result<String> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn key_type_label(t: KeyType) -> &'static str {
    match t {
        KeyType::Ed25519 => "Ed25519",
        KeyType::Ecdsa => "ECDSA P-256",
    }
}

/// Human label for a certificate's `SignatureType` (the stored algorithm).
fn sig_type_label(t: ndn_packet::SignatureType) -> &'static str {
    use ndn_packet::SignatureType as S;
    match t {
        S::SignatureEd25519 => "Ed25519",
        S::SignatureSha256WithEcdsa => "ECDSA P-256",
        S::SignatureSha256WithRsa => "RSA (SHA-256)",
        S::DigestSha256 => "SHA-256 digest (no key)",
        _ => "other",
    }
}

fn format_label(f: WireFormat) -> &'static str {
    match f {
        WireFormat::Base64 => "base64",
        WireFormat::Raw => "raw TLV",
    }
}

fn cmd_certdump(pib_path: &PathBuf, name_str: &str) -> anyhow::Result<()> {
    let identity = parse_name(name_str)?;
    let pib = open_pib(pib_path)?;
    let key_name = find_key_name(&pib, &identity).ok_or_else(|| {
        anyhow::anyhow!("No key for {name_str}. Run `ndn-sec keygen {name_str}` first.")
    })?;
    let cert = pib
        .get_cert(&key_name)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let expired = cert.valid_until != u64::MAX && cert.valid_until < now_ns();
    println!("Certificate for {name_str}");
    println!("  Key name   : {key_name}");
    println!("  Cert name  : {}", cert.name);
    println!("  Algorithm  : {}", sig_type_label(cert.sig_type));
    println!("  Public key : {}", hex_encode(&cert.public_key));
    println!("  Valid from : {}", format_ns(cert.valid_from));
    println!(
        "  Valid until: {}{}",
        format_ns(cert.valid_until),
        if expired { "  [EXPIRED]" } else { "" }
    );

    Ok(())
}

/// Write `name_str`'s current certificate as Data, for `ndn-sec certify`,
/// `ndn-sec install` or an `ndnsec` user.
fn cmd_cert_export(pib_path: &PathBuf, name_str: &str, out: &str) -> anyhow::Result<()> {
    let identity = parse_name(name_str)?;
    let pib = open_pib(pib_path)?;
    let wire = find_key_name(&pib, &identity)
        .and_then(|key| pib.get_issued_cert(&key).transpose())
        .ok_or_else(|| anyhow::anyhow!("No certificate for {name_str}."))??;
    write_cert(&wire, out)
}

/// `wire` in base64 (as `ndnsec cert-dump`) to the file `out`, or stdout.
fn write_cert(wire: &[u8], out: &str) -> anyhow::Result<()> {
    let mut text = base64::engine::general_purpose::STANDARD.encode(wire);
    text.push('\n');
    if out == "-" {
        std::io::stdout().write_all(text.as_bytes())?;
    } else {
        std::fs::write(out, text).map_err(|e| anyhow::anyhow!("write {out}: {e}"))?;
    }
    Ok(())
}

/// The certificate in `file` (`-`: stdin), raw TLV or base64, and its Data.
fn read_cert(file: &str) -> anyhow::Result<(Certificate, ndn_packet::Data)> {
    let mut raw = Vec::new();
    if file == "-" {
        std::io::stdin().read_to_end(&mut raw)?;
    } else {
        raw = std::fs::read(file).map_err(|e| anyhow::anyhow!("read {file}: {e}"))?;
    }
    let wire = tlv_or_base64(&raw, ndn_packet::tlv_type::DATA as u8)
        .ok_or_else(|| anyhow::anyhow!("{file} is neither certificate Data nor base64 of it"))?;
    let data = ndn_packet::Data::decode(Bytes::from(wire))
        .map_err(|e| anyhow::anyhow!("{file}: not a Data packet: {e:?}"))?;
    if !ndn_security::cert_name::is_cert_name(&data.name) {
        anyhow::bail!("{file}: {} is not a certificate name", data.name);
    }
    let cert =
        Certificate::decode(&data).map_err(|e| anyhow::anyhow!("{file}: no certificate: {e}"))?;
    Ok((cert, data))
}

/// Certify the key of the certificate in `request`, which must be a key of
/// `identity`, with `issuer`'s key.
fn cmd_certify(
    pib_path: &PathBuf,
    request: &str,
    identity: &str,
    issuer: &str,
    days: u64,
    out: &str,
) -> anyhow::Result<()> {
    let (subject, _) = read_cert(request)?;
    let key_name = subject.key_name();
    // The name is the asker's choice: one above its own would certify others.
    let wanted = parse_name(identity)?;
    if key_name.len() != wanted.len() + 2 || !key_name.has_prefix(&wanted) {
        anyhow::bail!(
            "{request} asks for a certificate of the key {}, not of one of {identity}: nothing \
             is signed",
            name_to_uri(&key_name)
        );
    }
    // Self-signed: whoever asks holds the key (as `ndnsec cert-gen` checks).
    let signed = subject.signed_region.as_deref().unwrap_or_default();
    let signature = subject.sig_value.as_deref().unwrap_or_default();
    let own = ndn_security::verify_public_key_signature(
        subject.sig_type,
        signed,
        signature,
        &subject.public_key,
    );
    if !matches!(own, Ok(ndn_security::VerifyOutcome::Valid)) {
        anyhow::bail!("{} is not signed by its own key", subject.name);
    }
    let pib = open_pib(pib_path)?;
    let issuer_key = find_key_name(&pib, &parse_name(issuer)?)
        .ok_or_else(|| anyhow::anyhow!("No key for {issuer}."))?;
    let mgr = SecurityManager::new();
    mgr.register_signer(issuer_key.clone(), pib.get_signer(&issuer_key)?);
    let cert = tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(mgr.certify(
            &key_name,
            subject.public_key.clone(),
            &issuer_key,
            days * 24 * 3600 * 1_000,
        ))?;
    let wire = cert
        .data_wire()
        .ok_or_else(|| anyhow::anyhow!("the certificate has no wire"))?;
    write_cert(&wire, out)?;
    eprintln!("Issued {}", cert.name);
    Ok(())
}

/// Store the certificate in `file`: as a trust anchor, as a certificate of a
/// key the PIB holds, or else among the issuer certificates a forwarder
/// serves beside its own.
fn cmd_install(pib_path: &PathBuf, file: &str, make_anchor: bool) -> anyhow::Result<()> {
    let (cert, data) = read_cert(file)?;
    let pib = FilePib::new(pib_path, ndn_tools_core::keeper::process())?;
    let key_name = cert.key_name();
    let stored_as = if make_anchor {
        pib.add_trust_anchor(&key_name, &cert)?;
        "a trust anchor"
    } else if pib.list_keys()?.contains(&key_name) {
        let held = pib.get_signer(&key_name)?.public_key();
        if held.as_ref() != Some(&cert.public_key) {
            anyhow::bail!("{} is of another key of that name", cert.name);
        }
        pib.store_issued_cert(&key_name, data.raw())?;
        "a certificate of this PIB's key"
    } else {
        ndn_cert::issuers::keep_issuer_certs(pib.root(), std::slice::from_ref(&data))?;
        "an issuer's certificate"
    };
    println!("Installed {} as {stored_as}.", cert.name);
    Ok(())
}

fn cmd_list(pib_path: &PathBuf) -> anyhow::Result<()> {
    let pib = open_pib(pib_path)?;
    let keys = pib.list_keys()?;

    if keys.is_empty() {
        println!("No keys in PIB at {}.", pib_path.display());
        return Ok(());
    }

    println!("Keys in {} ({}):", pib_path.display(), keys.len());
    for key in &keys {
        println!("  {}", name_to_uri(key));
        let mut certs = pib.certs(key).unwrap_or_default();
        if certs.is_empty() {
            println!("    [no cert]");
        }
        certs.sort_by(|a, b| a.name.cmp(&b.name));
        for cert in &certs {
            let expired = cert.valid_until != u64::MAX && cert.valid_until < now_ns();
            println!(
                "    cert {}{}",
                name_to_uri(&cert.name),
                if expired { "  [EXPIRED]" } else { "" }
            );
        }
    }

    Ok(())
}

fn cmd_delete(pib_path: &PathBuf, name_str: &str) -> anyhow::Result<()> {
    let identity = parse_name(name_str)?;
    let pib = open_pib(pib_path)?;
    let key_name =
        find_key_name(&pib, &identity).ok_or_else(|| anyhow::anyhow!("No key for {name_str}."))?;
    pib.delete_key(&key_name)?;
    println!("Deleted {name_str} from PIB.");
    Ok(())
}

fn cmd_anchor_add(pib_path: &PathBuf, name_str: &str) -> anyhow::Result<()> {
    let identity = parse_name(name_str)?;
    let pib = open_pib(pib_path)?;
    let key_name = find_key_name(&pib, &identity).ok_or_else(|| {
        anyhow::anyhow!("No certificate for {name_str}. Run `ndn-sec keygen {name_str}` first.")
    })?;
    let cert = pib
        .get_cert(&key_name)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    pib.add_trust_anchor(&key_name, &cert)?;
    println!("Marked {name_str} as a trust anchor.");
    Ok(())
}

/// Remove the anchors of `name_str`'s keys. An anchor need not have its key
/// in the PIB (`ndn-sec install --anchor`), so the anchors are looked at.
fn cmd_anchor_remove(pib_path: &PathBuf, name_str: &str) -> anyhow::Result<()> {
    let identity = parse_name(name_str)?;
    let pib = open_pib(pib_path)?;
    let of_identity = |key: &Name| {
        key.has_prefix(&identity)
            && key
                .components()
                .get(identity.len())
                .is_some_and(|c| c.value.as_ref() == b"KEY")
    };
    let anchors: Vec<Name> = pib
        .list_anchors()?
        .into_iter()
        .filter(of_identity)
        .collect();
    if anchors.is_empty() {
        anyhow::bail!("No trust anchor for {name_str}.");
    }
    for key_name in &anchors {
        pib.remove_trust_anchor(key_name)?;
    }
    println!("Removed {name_str} from trust anchors.");
    Ok(())
}

fn cmd_anchor_list(pib_path: &PathBuf) -> anyhow::Result<()> {
    let pib = open_pib(pib_path)?;
    let names = pib.list_anchors()?;

    if names.is_empty() {
        println!("No trust anchors in PIB at {}.", pib_path.display());
        return Ok(());
    }

    println!("Trust anchors ({}):", names.len());
    for name in &names {
        println!("  {}", name_to_uri(name));
    }

    Ok(())
}

/// Resolve the PIB path: CLI flag → $NDN_PIB → ~/.ndn/pib.
fn resolve_pib_path(arg: Option<&str>) -> PathBuf {
    if let Some(p) = arg {
        return PathBuf::from(p);
    }
    if let Ok(p) = std::env::var("NDN_PIB") {
        return PathBuf::from(p);
    }
    let mut home = dirs_next();
    home.push(".ndn");
    home.push("pib");
    home
}

/// Return the user's home directory, falling back to `/tmp/ndn-pib`.
fn dirs_next() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/ndn-pib-fallback"))
}

fn open_pib(path: &PathBuf) -> anyhow::Result<FilePib> {
    FilePib::open(path, ndn_tools_core::keeper::process()).map_err(|e| {
        anyhow::anyhow!(
            "{e}\nRun `ndn-sec keygen <name>` to create a PIB at {}.",
            path.display()
        )
    })
}

/// The key `identity` signs with ([`FilePib::default_key`]: among its keys
/// under `<identity>/KEY/`, the one with the newest valid certificate).
/// Covers keys earlier releases stored under a certificate-shaped name.
fn find_key_name(pib: &FilePib, identity: &Name) -> Option<Name> {
    pib.default_key(identity).ok().flatten()
}

/// Parse an NDN URI like `/ndn/router1` into a `Name`.
fn parse_name(s: &str) -> anyhow::Result<Name> {
    s.parse()
        .map_err(|e| anyhow::anyhow!("Invalid NDN name '{s}': {e}"))
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

/// Format a nanosecond Unix timestamp as a human-readable date/time.
fn format_ns(ns: u64) -> String {
    if ns == u64::MAX {
        return "never".to_string();
    }
    let secs = ns / 1_000_000_000;
    format_unix_secs(secs)
}

/// Minimal RFC 3339 date formatter using only stdlib arithmetic.
///
/// Handles all dates representable as a u64 nanosecond timestamp (year ≥ 1970).
fn format_unix_secs(secs: u64) -> String {
    let s_in_day = secs % 86400;
    let h = s_in_day / 3600;
    let m = (s_in_day % 3600) / 60;
    let s = s_in_day % 60;

    // Civil calendar from https://howardhinnant.github.io/date_algorithms.html
    let z = (secs / 86400) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `/net` certifies the key `/net/a` made in a PIB of its own, and `a`
    /// installs the certificate and the root as its anchor: what the config
    /// reference tells an NLSR operator to run.
    #[test]
    fn one_pib_certifies_a_key_of_another() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name).display().to_string();
        let pib = |name: &str| {
            let path = dir.path().join(name);
            let pib = FilePib::create(&path, None, ndn_security::KeyStore::File).unwrap();
            (path, pib)
        };
        let (root_path, root) = pib("root");
        let (a_path, a) = pib("a");
        let net = parse_name("/net").unwrap();
        cmd_keygen(&root_path, "/net", KeyType::Ecdsa, false, 365, false).unwrap();
        cmd_keygen(&a_path, "/net/a", KeyType::Ecdsa, false, 365, false).unwrap();
        cmd_cert_export(&root_path, "/net", &file("root.cert")).unwrap();
        cmd_cert_export(&a_path, "/net/a", &file("a.req")).unwrap();
        let certify = |request: &str, identity: &str, out: &str| {
            cmd_certify(&root_path, &file(request), identity, "/net", 30, &file(out))
        };
        certify("a.req", "/net/a", "a.cert").unwrap();
        cmd_install(&a_path, &file("a.cert"), false).unwrap();
        cmd_install(&a_path, &file("root.cert"), true).unwrap();

        let root_key = root.default_key(&net).unwrap().unwrap();
        let key = find_key_name(&a, &parse_name("/net/a").unwrap()).unwrap();
        let issued = a
            .certs(&key)
            .unwrap()
            .into_iter()
            .find(|c| c.issuer.as_deref() == Some(&root_key))
            .expect("a certificate of /net/a's key by /net's");
        let anchors = a.trust_anchors().unwrap();
        assert_eq!(anchors.len(), 1);
        assert_eq!(anchors[0].key_name(), root_key);
        let verified = ndn_security::verify_public_key_signature(
            issued.sig_type,
            &issued.signed_region.unwrap(),
            &issued.sig_value.unwrap(),
            &anchors[0].public_key,
        );
        assert!(matches!(verified, Ok(ndn_security::VerifyOutcome::Valid)));

        // Only the holder of a key asks for its certificate: what /net
        // issued is not signed by /net/a's key.
        assert!(certify("a.cert", "/net/a", "x").is_err());
        // Nor for more than the issuer means to give: here a key named as the
        // root's own, whose holder could certify any router.
        cmd_keygen(&a_path, "/net", KeyType::Ecdsa, false, 365, false).unwrap();
        cmd_cert_export(&a_path, "/net", &file("greedy.req")).unwrap();
        for identity in ["/net/a", "/", "/net/KEY"] {
            let refused = certify("greedy.req", identity, "greedy.cert");
            assert!(refused.is_err(), "signed for {identity}");
        }
        assert!(!dir.path().join("greedy.cert").exists());
        // A certificate of a key this PIB lacks is an issuer's.
        cmd_install(&root_path, &file("a.cert"), false).unwrap();
        assert_eq!(ndn_cert::issuers::stored_issuer_certs(root.root()).len(), 1);
        // An anchor without its key can be removed.
        cmd_anchor_remove(&a_path, "/net").unwrap();
        assert!(a.trust_anchors().unwrap().is_empty());

        // The certificate of another key under this key's name is not its.
        let other = SecurityManager::new();
        other.generate_ecdsa_p256(key.clone()).unwrap();
        let public = other.get_signer_sync(&key).unwrap().public_key().unwrap();
        let mislabelled = other.issue_self_signed(&key, public, 1_000_000).unwrap();
        write_cert(&mislabelled.data_wire().unwrap(), &file("wrong.cert")).unwrap();
        assert!(cmd_install(&a_path, &file("wrong.cert"), false).is_err());
    }
}
