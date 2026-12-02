//! `ndn-fwd key protect [<key> | --all]`: move keys kept in files into the OS
//! keychain (SHAPES-R8 §3.5, over `FilePib::protect` / `protect_all`); and
//! `ndn-fwd key store os-keyring|file`: where the PIB keeps the keys made from
//! now on (`<pib>/custody.toml`). Nothing moves keys unasked: a PIB keeps
//! its file keys ("keys in files" in `ndn-fwd status`) until `key protect`.

use anyhow::{Context, Result, anyhow, bail};
use ndn_packet::Name;
use ndn_security::{FilePib, KeyStore, KeyStoreRefusal, PibError};

use crate::onboard::{pib_dir, positionals};

const USAGE: &str = "usage: ndn-fwd key protect <key> | --all [--pib <dir> | -c <config>]\n       \
                     ndn-fwd key store os-keyring|file [--pib <dir> | -c <config>]";

/// What the verb says once plaintext key files were shredded.
const SHREDDED: &str = "The plaintext key files were overwritten and removed. Copies of them in \
                        backups or snapshots taken before are not: delete those yourself. A \
                        running daemon keeps signing with the keys it opened at its start; it \
                        opens them through the keychain at its next start.";

pub(crate) fn run(args: &[String]) -> Result<()> {
    match positionals(args).first().copied() {
        Some("protect") => protect(args),
        Some("store") => store(args),
        _ => bail!("{USAGE}"),
    }
}

/// A PIB error as the operator reads it: a key store's refusal with what
/// to do (§3.4), anything else as it is.
fn refused(e: PibError) -> anyhow::Error {
    match e {
        PibError::KeyStore(r) => anyhow!(crate::context_adopt::render_refusal(
            &ndn_cert::report::key_store_refusal(&r)
        )),
        e => anyhow!(e),
    }
}

fn protect(args: &[String]) -> Result<()> {
    let pib_dir = pib_dir(args)?;
    let pib = FilePib::open(&pib_dir, crate::keeper::process())
        .with_context(|| format!("open the PIB {}", pib_dir.display()))?;
    let all = args.iter().any(|a| a == "--all");
    match (all, positionals(args).get(1)) {
        (true, None) => {
            pib.protect_all().map_err(refused)?;
            println!(
                "# every key and secret of {} is sealed by the OS keychain; new keys go there too",
                pib_dir.display()
            );
        }
        (false, Some(key)) => {
            let key: Name = key
                .parse()
                .with_context(|| format!("{key:?} is not a key name"))?;
            pib.protect(&key).map_err(refused)?;
            println!("# {key} is sealed by the OS keychain");
        }
        _ => bail!("key protect takes one key name or --all, not both\n{USAGE}"),
    }
    println!("{SHREDDED}");
    Ok(())
}

fn store(args: &[String]) -> Result<()> {
    let Some(store) = positionals(args).get(1).copied() else {
        bail!("{USAGE}");
    };
    let store: KeyStore = store.parse().map_err(|_| {
        anyhow!(
            "key store {store:?}: give os-keyring (keys sealed by the OS keychain) or file (keys \
             readable by every program of this user)"
        )
    })?;
    let pib_dir = pib_dir(args)?;
    let keeper = crate::keeper::process();
    let pib = FilePib::new(&pib_dir, keeper.clone())
        .with_context(|| format!("open the PIB {}", pib_dir.display()))?;
    // A keychain this process cannot reach is refused now, not at the next
    // key made.
    if store == KeyStore::OsKeyring {
        let at = pib_dir.display().to_string();
        match &keeper {
            None => return Err(refused(KeyStoreRefusal::NotBuilt { key: at }.into())),
            Some(k) => k
                .probe()
                .map_err(|error| refused(KeyStoreRefusal::Keeper { key: at, error }.into()))?,
        }
    }
    pib.set_new_keys(store).map_err(refused)?;
    println!(
        "# new keys of {} are kept {}; keys made before stay where they are{}",
        pib_dir.display(),
        match store {
            KeyStore::OsKeyring => "sealed by the OS keychain",
            KeyStore::File => "in files, readable by every program of this user",
        },
        match store {
            KeyStore::OsKeyring => " (`ndn-fwd key protect --all` moves them)",
            KeyStore::File => "",
        }
    );
    Ok(())
}

/// `ndn-fwd status` lines: where each key of the PIB is kept, "keys in
/// files" while any key is a file key, and each key that cannot open with
/// why. A PIB that cannot be read says so in one line.
pub(crate) fn custody_lines(pib_dir: &std::path::Path) -> Vec<String> {
    let pib = match FilePib::open(pib_dir, crate::keeper::process()) {
        Ok(pib) => pib,
        Err(e) => return vec![format!("keys           = not known ({e})")],
    };
    let keys = match pib.list_keys() {
        Ok(keys) => keys,
        Err(e) => return vec![format!("keys           = not known ({e})")],
    };
    let mut lines = Vec::new();
    let mut in_files = 0usize;
    for key in keys {
        let custody = match pib.key_custody(&key) {
            Ok(Some(store)) => store,
            // A certificate without its private key here.
            Ok(None) => continue,
            Err(e) => {
                lines.push(format!(
                    "key            = {key} (cannot open: {})",
                    refused(e)
                ));
                continue;
            }
        };
        in_files += usize::from(custody == KeyStore::File);
        match pib.get_signer(&key) {
            Ok(_) => lines.push(format!("key            = {key} ({custody})")),
            Err(e) => lines.push(format!(
                "key            = {key} ({custody}; cannot open: {})",
                refused(e)
            )),
        }
    }
    if in_files > 0 {
        lines.push(format!(
            "keys_in_files  = {in_files}: readable by every program of this user; \
             `ndn-fwd key protect --all` seals them by the OS keychain"
        ));
    }
    lines
}
