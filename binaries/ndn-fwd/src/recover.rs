//! `ndn-fwd recover`: make a replacement device the root device of a
//! namespace whose root device is lost, with a recovery kit — the CLI over
//! [`ndn_namespace::root::recover`].
//!
//! On the replacement device, its own daemon running (the one that uses the
//! PIB recovered into) and linked to the namespace (directly or through a
//! relay):
//!
//! 1. **The newest version, by name.** The daemon refreshes the context it
//!    holds (RDR, under the continuity rule — the same as `ndn-fwd context
//!    refresh`); a device holding none (`--from network`, the default)
//!    adopts it first, over a link to each `--endpoint <ip:port>` (the
//!    person's Hub; none given: a file kit's own `Endpoints`), the namespace
//!    by its self-certifying name or a file kit's expected fingerprint; a
//!    version adopted that way is jumped past by 64 (a version the Hub
//!    withheld cannot take the namespace back). Recovering from an older
//!    version than the namespace serves would fork it, so a failed refresh
//!    stops here. When nothing answers at all, `--from-held` recovers from
//!    the version held (the operator vouches that no newer one exists);
//!    holding none, `--kit-copy <version>` recovers from a file kit's own
//!    copy at exactly that version — the one the refusal named with the
//!    date written in the file (keeping nothing). A version
//!    that answers and is refused still stops it
//!    ([`ndn_namespace::admin::newest_of`]). `--from held` refuses a device
//!    holding none.
//! 2. **The kit.** Its key must be a recovery anchor of that version (and
//!    the version must verify under its own anchors), else nothing is
//!    signed. A mistyped word list is refused by its checksum. A YubiKey
//!    kit's token is selected with `--kit-yubikey-serial/--kit-yubikey-slot`.
//! 3. **The devices in the person's hand.** On a device that holds the
//!    namespace, the daemon's own record ([`crate::first_seen`]) tells which of
//!    the person's other devices it verified before the loss. With a terminal it
//!    asks when the old root device was lost and of each whether the person has it
//!    in their hand, or of a Hub whether it is still theirs and out of reach of
//!    whoever has the lost computer; no is the default. Without one,
//!    `--in-hand <device>` and `--lost <when>` say so; else none is kept. A Hub
//!    that isn't is revoked by name. The new CA certifies those again
//!    for the key they have: they need no invite
//!    ([`ndn_namespace::root::in_hand`]).
//! 4. **The new root device.** [`ndn_cert::recover_namespace_in_pib`]: a new
//!    root in the root store the operator picks (as `init`; never on the
//!    kit's token, nor over an occupied slot without `--replace-slot`), a
//!    new CA key and admin identity with fresh key ids, version `N+1` signed
//!    by the recovery key — the old root removed and revoked with the old CA
//!    and admin keys, every other device's, and every recovery kit but the
//!    one used and those named with `--keep-kit` (whoever held the root
//!    could have added a kit), whatever became of the old root device: a
//!    broken one can't be told from a stolen one for certain — and version `N+2`, the same content
//!    signed by the new root. Every anchor `N+1` keeps is printed. The roots
//!    of other trusted prefixes this PIB holds stay beside the recovered one.
//! 5. **Hand-over.** `N+1`, then `N+2`, go to the daemon
//!    (`security/context-update`), which adopts each by the continuity rule,
//!    stores and publishes it; every other node adopts them the same way at
//!    its next refresh, one after the other (a node that missed `N+1`
//!    follows the versions by name, `ndn_cert::follow_versions`). Only the
//!    daemon's refusal of `N+1` removes what step 4 wrote; a request it does
//!    not answer in time is made again, and the answer says what became of
//!    `N+1` ([`ndn_namespace::admin::hand_over`]). Once `N+2` is taken, the
//!    newest version is signed by the new root, so the root's fingerprint is
//!    the namespace's expected fingerprint again: the anchor link printed,
//!    and invites minted from then on, carry it. Until then no link is
//!    printed.
//!
//! **Revocation cuts.** `N+1` and `N+2` carry every cut the held version
//! holds, except orphan cuts and cuts naming packets outside their key's
//! device log, which whoever held a compromised root could have planted:
//! those are dropped and listed (`dropped_cut`). `--cut <file>` (repeatable) adds the cut of a key the
//! recovery newly revokes (the old admin key, a kit not kept), beside its
//! revocation: a cut file the device's data layer wrote, bounded at or
//! before the time the old root device was lost (**"When did you lose
//! it?"**, `--lost <when>` without a terminal) and carrying its whole
//! manifest (a cut of tips, one tip per log, needs none), else nothing is
//! signed (`cut-refused`); its manifest packets, if any, are stored and
//! served with `N+1`, and the entries its bound left out
//! are listed for re-admission one by one ([`crate::readmit`]). The old CA
//! no longer chains then, so a key revoked with a cut could not renew and
//! the packets its cut accepts would stop verifying: once `N+1` is taken,
//! the cuts it holds are shown and the operator is asked whether the new
//! CA certifies those keys again (`--recertify-cuts yes|no` without a
//! terminal; no answer is no). Only a certificate of each key whose public
//! key is the one its cut names (CutKeyDigest) is certified again (a
//! certificate of the new CA, recorded in its store and served from its
//! next start; the key stays revoked for everything else); a cut naming no
//! public key is never re-certified (`no_key_digest`). A key of none held
//! is listed; `ndn-fwd recertify <cert-file>` certifies it once its
//! certificate is at hand ([`run_recertify`]).

use anyhow::{Context, Result, bail};
use ndn_cert::report::{Detail, code};
use ndn_cert::{CutKeyCertificates, GivenCut};
use ndn_namespace::admin::NotTaken;
use ndn_namespace::hex;
use ndn_namespace::root::RootError;
use ndn_namespace::root::in_hand::{self, InHand};
use ndn_namespace::root::recover::{self, AnchorKind, Recertify, RecoverRequest, RevokedKind};
use ndn_namespace::root::revoke::format_when;
use ndn_packet::{Data, Name};
use ndn_security::{Certificate, RevocationCut};

use crate::context_adopt::namespace_words;
use crate::onboard::{flag, flag_values, pib_dir, positionals};
use crate::recovery_kit::kit_spec;
use crate::revoke::{
    ask_loss_time, cut_refused, cut_text, given_loss_time, loss_time, print_left_out, read_cut_file,
};
use crate::root_host::{
    Secrets, daemon, handed_text, namespace_arg, now_ms, print_enc, print_keys_to_end, render,
};

/// The question a recovery asks once `N+1` is taken.
const RECERTIFY_QUESTION: &str = "Certify these keys again with the new CA? [y/N]";

/// The cuts re-certification considers, one line each, as the CLI shows
/// them before it asks.
fn print_cuts_to_recertify(cuts: &[RevocationCut]) {
    eprintln!("These keys are revoked with a cut. Certifying one again lets the packets its");
    eprintln!("cut accepts verify under the CA; check that each cut is one you made:");
    for cut in cuts {
        let digest = match cut.key_digest() {
            Some(_) => "names its public key",
            None => "names no public key: never certified again",
        };
        eprintln!("  {}: {} ({digest})", cut.key(), cut_text(cut));
    }
}

/// Ask `question` on the terminal, showing `cuts`: only `y` or `yes`
/// certifies.
fn ask_recertify(cuts: &[RevocationCut], question: &str) -> bool {
    print_cuts_to_recertify(cuts);
    eprint!("{question} ");
    let _ = std::io::Write::flush(&mut std::io::stderr());
    let mut answer = String::new();
    match std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut answer) {
        Ok(_) => matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
        Err(_) => false,
    }
}

/// Whether there is a terminal to ask on.
fn interactive() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// `--recertify-cuts yes|no`, else asked once `N+1` is taken when there is
/// a terminal, else not now (`ndn-fwd recertify` does it later).
fn recertify_choice(args: &[String]) -> Result<Recertify> {
    match flag(args, &["--recertify-cuts"]) {
        Some("yes") => Ok(Recertify::Yes),
        Some("no") => Ok(Recertify::No),
        Some(other) => bail!(
            "recover refused: --recertify-cuts {other:?}: say `yes` (the new CA certifies again \
             the keys revoked with a cut whose certificate this PIB holds) or `no` (later, with \
             `ndn-fwd recertify`). Nothing was signed"
        ),
        None if interactive() => Ok(Recertify::Ask(Box::new(|cuts| {
            ask_recertify(cuts, RECERTIFY_QUESTION)
        }))),
        None => Ok(Recertify::No),
    }
}

/// The lines of a re-certification's outcome, with the PIB `pib` for the
/// command that finishes it.
fn print_recertified(done: &CutKeyCertificates, pib: &std::path::Path, what: &str) {
    for cert in &done.issued {
        println!(
            "recertified    = {} (revoked with a cut; certified again by {what})",
            cert.name
        );
    }
    for key in &done.unheld {
        println!(
            "not_recertified = {key} (unheld: no certificate of it with the public key its cut \
             names is given or kept here; the packets its cut accepts stop verifying until \
             `ndn-fwd recertify <its certificate file> --pib {}`)",
            pib.display()
        );
    }
    for key in &done.no_key_digest {
        println!(
            "not_recertified = {key} (no_key_digest: its cut names no public key, so nothing \
             ties it to the key that signed what it accepts; never certified again)"
        );
    }
}

/// The answer the anti-fork check refused on, in the CLI's words: the
/// detail it carries as its cause.
fn newest_detail(e: &RootError) -> String {
    let detail = Detail {
        code: e.param("cause").unwrap_or_default().to_string(),
        params: e.refusal.params.clone(),
        text: e.param("detail").unwrap_or_default().to_string(),
    };
    namespace_words().render_detail(&detail)
}

/// A refused recovery, as the CLI says it.
fn refused(e: RootError) -> anyhow::Error {
    let p = |key: &str| e.param(key).unwrap_or_default().to_string();
    let (namespace, held) = (p("namespace"), p("held_version"));
    if e.is(code::ALREADY_ROOT_DEVICE) && e.underlying().is_none() {
        return anyhow::anyhow!(
            "{} holds the root of {namespace} ({} root store): this already is a root device of \
             it. Recover on a replacement device whose PIB holds no root of {namespace} (the \
             roots of other trusted prefixes may stay)",
            p("pib"),
            p("store")
        );
    }
    if e.is(code::DEVICE_NOT_RUNNING) || e.is(code::DEVICE_UNREACHABLE) {
        return anyhow::anyhow!(
            "recover refused: the daemon is not reachable at {} ({}). The running daemon does \
             it; start ndn-fwd (with `-c <config>` if it uses another socket) and retry",
            p("address"),
            p("error")
        );
    }
    if e.is(code::NEWEST_BEHIND) {
        return anyhow::anyhow!(
            "{}. A newer version of {namespace} exists than the held v{held}: recovering from it \
             would fork the namespace; refresh until it is held, then retry",
            newest_detail(&e)
        );
    }
    if e.is(code::NEWEST_UNCONFIRMED)
        && let Some(v_kit) = e.param("v_kit")
    {
        let date = match e.param("written_secs").and_then(|s| s.parse::<u64>().ok()) {
            Some(secs) => format!(
                "from {} (as written in the file)",
                ndn_cert::kit_written_date(secs)
            ),
            None => "of an unknown date".to_string(),
        };
        let said = match e.param("confirmed") {
            Some(confirmed) => format!(" (--kit-copy {confirmed} names another version)"),
            None => String::new(),
        };
        return anyhow::anyhow!(
            "nothing of {namespace} answered. Your kit's copy is {date}, version {v_kit}{said}: \
             recovering from it means devices you still have must be paired again, and any newer \
             changes are replaced. To use it, retry with --kit-copy {v_kit}; else connect this \
             device to your Hub or another of your devices, then retry"
        );
    }
    if e.is(code::NEWEST_UNCONFIRMED) {
        return anyhow::anyhow!(
            "{}. Recovering from the held v{held} without knowing it is the newest could fork \
             the namespace: give this device a face and a route toward a relay or member that \
             holds it, then retry. If no other node holding {namespace} exists or can be \
             reached, and you know no version newer than v{held} was made, retry with \
             --from-held",
            newest_detail(&e)
        );
    }
    if e.is(code::NEWEST_FAILED) {
        return anyhow::anyhow!(
            "could not get the newest trust context of {namespace} by name ({}). Recovering from \
             v{held} without knowing it is the newest would fork the namespace: make sure this \
             device reaches the namespace (a face and a route toward a relay or member that \
             holds it), then retry",
            newest_detail(&e)
        );
    }
    if e.is(code::ESCROW_GRANTS_MISSING) {
        return anyhow::anyhow!(
            "{}. If your Hub or another device that kept {namespace} cannot be reached, retry \
             with --without-escrow: the recovery proceeds, and {}",
            e.refusal.reason,
            ndn_namespace::root::enc::WITHOUT_ESCROW_WARNING
        );
    }
    if e.is(code::RECOVER_ON_ROOT_DEVICE) {
        return anyhow::anyhow!(
            "this device holds the root of {namespace} (`ndn-fwd root-key status`): it is the \
             root device, nothing to recover"
        );
    }
    if e.is(code::NEWEST_NOT_HELD) {
        return anyhow::anyhow!(
            "this device's daemon holds no trust context for {namespace}. Adopt it first with \
             the namespace's anchor link (`ndn-fwd adopt <ndn-trust://anchor/…>`, the link \
             `ndn-fwd init` printed), so the version recovered from is authenticated, then retry"
        );
    }
    if e.is(code::DEVICE_STORE_MISMATCH) {
        let stored = match e.param("stored") {
            Some(stored) => format!("stores v{stored}"),
            None => "has no stored copy".to_string(),
        };
        return anyhow::anyhow!(
            "the daemon holds {namespace} v{} but {} {stored}; is -c/--pib the daemon's PIB?",
            p("version"),
            p("pib")
        );
    }
    if e.is(code::HELD_CONTEXT_INVALID) {
        let context = format!("the stored {namespace} v{} does not verify", p("version"));
        return render(e).context(context);
    }
    if e.is(code::VERSION_NOT_TAKEN) {
        return render(e).context(
            "the daemon did not take the recovered version; everything this command wrote to the \
             PIB was removed again and nothing changed",
        );
    }
    if e.is(code::HAND_OVER_UNKNOWN) {
        let (next, pib) = (p("version"), p("pib"));
        let context = format!(
            "whether the daemon adopted v{next} is not known, so nothing this command wrote was \
             removed (v{next} names the new root {}). `ndn-fwd recovery-kit list --pib {pib}` \
             shows the version the daemon stored: v{next} means the recovery took — run \
             `ndn-fwd recovery-kit create --pib {pib}` then, so the new root signs the newest \
             version; v{held} once the daemon is idle or restarted means it did not — remove \
             {pib}/root, {pib}/ca and the keys {} and {} from the PIB, and recover again",
            p("root_key"),
            p("ca_key"),
            p("device_key"),
        );
        return render(e).context(context);
    }
    cut_refused(e, "recover")
}

/// Where the newest version comes from, as `--from`, `--endpoint`,
/// `--from-held` and `--kit-copy` say.
fn recover_from(
    args: &[String],
    endpoints: Vec<std::net::SocketAddr>,
) -> Result<recover::RecoverFrom> {
    let from_held = args.iter().any(|a| a == "--from-held");
    let kit_copy = flag(args, &["--kit-copy"])
        .map(|v| {
            v.parse::<u64>().map_err(|_| {
                anyhow::anyhow!(
                    "--kit-copy {v:?} is not a version: give the kit's version the refusal named"
                )
            })
        })
        .transpose()?;
    Ok(match flag(args, &["--from"]) {
        Some("held") if kit_copy.is_some() => bail!(
            "--kit-copy recovers from the kit's own copy, which a device holding the namespace \
             never does: drop --from held or --kit-copy"
        ),
        Some("held") if endpoints.is_empty() => recover::RecoverFrom::Held,
        Some("held") => bail!("--from held recovers from what this device holds: drop --endpoint"),
        Some("network") | None if from_held || kit_copy.is_some() => {
            recover::RecoverFrom::NetworkElseKit {
                endpoints,
                kit_copy,
            }
        }
        Some("network") | None => recover::RecoverFrom::Network { endpoints },
        Some(other) => bail!("--from {other:?}: use held or network"),
    })
}

/// The namespace recovered, where the devices of it that this one knows can be asked for: `given`,
/// else the only one held in the PIB. `None`: nothing is known of its devices here.
fn held_namespace(pib_dir: &std::path::Path, given: Option<&Name>) -> Option<Name> {
    use ndn_namespace::ContextStore as _;
    let held = ndn_namespace::PibContextStore::new(pib_dir).stored_contexts();
    let held = held.unwrap_or_default().into_iter();
    let names = held.filter_map(|kept| Some(kept.read.ok()?.0.namespace().clone()));
    let names: std::collections::BTreeSet<Name> = names.filter(|n| !n.is_empty()).collect();
    match given {
        Some(given) => names.contains(given).then(|| given.clone()),
        None if names.len() == 1 => names.into_iter().next(),
        None => None,
    }
}

/// The device's own name in `key`.
fn device_name(namespace: &Name, key: &Name) -> String {
    ndn_cert::roles::parse_device_key(namespace, key).map_or_else(|| key.to_string(), |d| d.device)
}

/// What the person calls a device: `phone (member)`.
fn device_words(namespace: &Name, key: &Name) -> String {
    match ndn_cert::roles::parse_device_key(namespace, key) {
        Some(device) => format!("{} ({})", device.device, device.role),
        None => key.to_string(),
    }
}

/// When the old root device was lost, and the keys of the other devices the person has in their
/// hand: `--in-hand`, else asked on the terminal, else none.
async fn in_hand(
    args: &[String],
    daemon: &ndn_namespace::root::daemon::MgmtDevice,
    pib_dir: &std::path::Path,
    namespace: Option<&Name>,
    lost: Option<u64>,
) -> Result<(Option<u64>, Vec<Name>)> {
    let named = flag_values(args, "--in-hand");
    let Some(namespace) = held_namespace(pib_dir, namespace) else {
        if !named.is_empty() {
            bail!(
                "recover refused: --in-hand: this device doesn't hold the namespace, so it knows \
                 none of your devices. Recover without it, then let them in from here. Nothing was \
                 signed"
            );
        }
        return Ok((lost, Vec::new()));
    };
    let offered = async |lost_at: u64| in_hand::offered(daemon, pib_dir, &namespace, lost_at).await;
    if !named.is_empty() {
        let Some(at) = lost else {
            bail!(
                "recover refused: --in-hand needs --lost <when>: only a device this one verified \
                 before the loss is certified again. Nothing was signed"
            );
        };
        let offered = offered(at).await.map_err(render)?;
        let kept = chosen(&namespace, &offered, &named)?;
        for hub in offered.iter().filter(|o| o.role == ndn_cert::Role::Node) {
            if kept.contains(&hub.key) {
                eprintln!(
                    "warning: --in-hand {}: a Hub is safe to keep only if nobody with the lost \
                     computer could log in to it (an SSH key, a saved password)",
                    device_name(&namespace, &hub.key)
                );
            }
        }
        return Ok((lost, kept));
    }
    // A record that can't be read costs an invite for each, never the recovery.
    let none = |e: RootError| {
        eprintln!(
            "# Which of your devices could be kept isn't known: {:#}",
            render(e)
        );
        Vec::new()
    };
    let known = offered(lost.unwrap_or_else(now_ms)).await;
    let known = known.unwrap_or_else(none);
    if known.is_empty() {
        eprintln!(
            "# This device knows no other device of {namespace} for certain (its daemon keeps a \
             record of what it verified itself, since the version of ndn-fwd that began it): each \
             needs a new invite."
        );
        return Ok((lost, Vec::new()));
    }
    if !interactive() {
        for device in &known {
            eprintln!(
                "# taken as not kept: {}",
                device_words(&namespace, &device.key)
            );
        }
        eprintln!(
            "# There is no terminal to ask. A device you have in your hand, or a Hub that nobody \
             with the lost computer could log in to, you keep with --in-hand <name> and \
             --lost <when>."
        );
        return Ok((lost, Vec::new()));
    }
    let (lost, known) = match lost {
        Some(at) => (at, known),
        None => {
            let why = "Your other devices can go on as they are, if this one knew them before the \
                       loss.";
            let at = ask_loss_time(why, "recover")?;
            (at, offered(at).await.unwrap_or_else(none))
        }
    };
    if known.is_empty() {
        eprintln!("# This device knew none of them before that: each needs a new invite.");
    }
    let mut kept = Vec::new();
    for device in known {
        let since = format_when(device.first_seen_ms);
        eprintln!(
            "{} (known here since {since})",
            device_words(&namespace, &device.key)
        );
        eprint!("{} [y/N] ", kept_question(&namespace, &device));
        let _ = std::io::Write::flush(&mut std::io::stderr());
        let mut answer = String::new();
        if std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut answer)? == 0 {
            bail!("recover refused: no answer. Nothing was signed");
        }
        if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            kept.push(device.key);
        }
    }
    Ok((Some(lost), kept))
}

/// What decides whether `device` goes on with its key: a Hub is in nobody's hand, and the lost
/// computer may have the login to it.
fn kept_question(namespace: &Name, device: &InHand) -> String {
    let name = device_name(namespace, &device.key);
    match device.role {
        ndn_cert::Role::Node => {
            format!("Is {name} still yours, and could nobody with the lost computer log in to it?")
        }
        _ => format!("Do you still have {name} in your hand?"),
    }
}

/// The keys of `offered` that `named` names, by the device's name or its key.
fn chosen(namespace: &Name, offered: &[InHand], named: &[&str]) -> Result<Vec<Name>> {
    named
        .iter()
        .map(|name| {
            let is_it = |key: &Name| {
                let device = ndn_cert::roles::parse_device_key(namespace, key);
                key.to_string() == **name
                    || device.is_some_and(|d| d.device.eq_ignore_ascii_case(name))
            };
            let found = offered.iter().find(|o| is_it(&o.key));
            found.map(|o| o.key.clone()).ok_or_else(|| {
                anyhow::anyhow!(
                    "recover refused: --in-hand {name}: this device didn't verify it before the \
                     loss, or knows two of that name, so it can't be told from one a thief made. \
                     Recover without it, then let it in from here. Nothing was signed"
                )
            })
        })
        .collect()
}

pub(crate) async fn run(args: &[String]) -> Result<()> {
    let kit = kit_spec(
        args,
        flag(args, &["--kit"]).context("recover needs --kit words|yubikey|<kit-file>")?,
    )?;
    let kit_format = kit.format();
    let pib_dir = pib_dir(args)?;
    let namespace = namespace_arg(args)?;
    let device = match flag(args, &["--device"]) {
        Some(device) => device.to_string(),
        None => crate::onboard::default_device()?,
    };
    let kept_kits = flag_values(args, "--keep-kit")
        .into_iter()
        .map(|key| {
            key.parse::<Name>()
                .map_err(|e| anyhow::anyhow!("--keep-kit {key:?} is not an NDN name: {e}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let cut_files = flag_values(args, "--cut")
        .into_iter()
        .map(|path| read_cut_file(path, "recover"))
        .collect::<Result<Vec<_>>>()?;
    // One loss time for every cut: when the old root device was lost.
    let cuts: Vec<GivenCut> = match cut_files.is_empty() {
        true => Vec::new(),
        false => {
            let lost = loss_time(args, "the old root device", "recover")?;
            cut_files
                .into_iter()
                .map(|file| GivenCut { file, lost })
                .collect()
        }
    };
    let recertify = recertify_choice(args)?;
    let from_held = args.iter().any(|a| a == "--from-held");
    let without_escrow = args.iter().any(|a| a == "--without-escrow");
    if without_escrow {
        eprintln!(
            "warning: --without-escrow: {}",
            ndn_namespace::root::enc::WITHOUT_ESCROW_WARNING
        );
    }
    let endpoints = flag_values(args, "--endpoint")
        .into_iter()
        .map(|e| {
            e.parse::<std::net::SocketAddr>().map_err(|_| {
                anyhow::anyhow!("--endpoint {e:?} is not <ip>:<port> (a Hub's link address)")
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let from = recover_from(args, endpoints)?;
    let root = crate::root_key::root_store_choice(args)?;
    let daemon = daemon(args)?;
    let lost = match cuts.first() {
        Some(given) => Some(given.lost),
        None => given_loss_time(args, "recover")?,
    };
    let (lost, in_hand) = in_hand(args, &daemon, &pib_dir, namespace.as_ref(), lost).await?;
    let done = recover::recover(
        RecoverRequest {
            pib_dir: pib_dir.clone(),
            kit,
            namespace,
            device,
            kept_kits,
            lost,
            cuts,
            in_hand,
            from,
            from_held,
            root,
            recertify,
            keeper: crate::keeper::process(),
            key_store: crate::onboard::key_store_arg(args)?,
            without_escrow,
        },
        &daemon,
        &Secrets { args },
    )
    .await
    .map_err(refused)?;

    let links = done.anchor_links();
    let recover::Recovered {
        namespace,
        source,
        recovered,
        handed,
        root_handed,
        anchor_fingerprint,
        pib_abs,
        anchors,
        revoked,
        cuts: cut_files,
        recertified,
        enc,
        ..
    } = done;
    let v = &recovered.version;
    let next = v.bump.context.version();
    let settled = recovered.root_version.context.version();
    let root_fp = hex(&anchor_fingerprint);
    println!("# ndn-fwd recover: this device is the root device of {namespace} now");
    println!("namespace      = {namespace}");
    println!("recovered_with = {} ({kit_format} kit)", v.recovery_key);
    let jumped = matches!(
        source,
        recover::NewestSource::Network {
            jumped_to: Some(_),
            ..
        } | recover::NewestSource::Kit { .. }
    );
    if jumped && !flag_values(args, "--keep-kit").is_empty() {
        println!(
            "kept_kits      = none (--keep-kit ignored: the version recovered from may not be the \
             newest, and a newer one may have revoked the kits named; add them again with \
             `ndn-fwd recovery-kit create`)"
        );
    }
    match source {
        recover::NewestSource::Network {
            version,
            via,
            jumped_to,
        } => {
            let via = match via.is_empty() {
                true => "this device's routes".to_string(),
                false => via
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
            };
            println!("newest_check   = v{version} answered over {via}");
            if let Some(jumped_to) = jumped_to {
                println!(
                    "jumped_to      = v{jumped_to} (the newest came from the Hub alone: a holder of \
                     a version it withheld cannot take theirs over this one)"
                );
            }
        }
        recover::NewestSource::Vouched { version } => println!(
            "newest_check   = not confirmed: nothing answered for {namespace}; recovered from the \
             held v{version} (--from-held)"
        ),
        recover::NewestSource::Kit {
            v_kit,
            written_secs,
            jumped_to,
        } => println!(
            "newest_check   = not confirmed: nothing answered for {namespace}; recovered from the \
             kit's own copy v{v_kit} ({}; --kit-copy {v_kit}), jumped to v{jumped_to}, keeping \
             nothing else: pair your devices again",
            written_secs.map_or_else(
                || "written at an unknown time".to_string(),
                |s| format!("written {} as the file says", ndn_cert::kit_written_date(s))
            )
        ),
    }
    if without_escrow {
        println!(
            "escrow         = not opened (--without-escrow): {}",
            ndn_namespace::root::enc::WITHOUT_ESCROW_WARNING
        );
    }
    println!(
        "trust_context  = v{} -> v{next} (signed by the recovery key; {})",
        recovered.previous_version,
        handed_text(&handed, &daemon, next, &pib_dir)
    );
    print_enc(enc.as_ref());
    // Whether the new root signs the newest version.
    let root_taken = match root_handed {
        Ok(handed) => {
            println!(
                "trust_context  = v{next} -> v{settled} (the same, signed by the new root; {})",
                handed_text(&handed, &daemon, settled, &pib_dir)
            );
            true
        }
        Err(NotTaken::Refused(e)) => {
            println!(
                "trust_context  = v{settled} (the same, signed by the new root) NOT taken: {:#}",
                render(e)
            );
            false
        }
        Err(NotTaken::Unknown(e)) => {
            println!(
                "trust_context  = v{settled} (the same, signed by the new root) NOT KNOWN whether \
                 taken: {:#}",
                render(e)
            );
            false
        }
    };
    println!("root_key       = {}", recovered.anchor.key_name());
    println!("anchor_fp      = {root_fp}");
    for line in crate::root_key::describe_new_root(&recovered.root_store, &pib_abs) {
        println!("{line}");
    }
    println!("ca_key         = {}", recovered.ca_key);
    println!(
        "ca_cert        = {} (issued by the new root)",
        recovered.ca_cert_path.display()
    );
    println!("device         = {} (admin)", recovered.device_identity);
    println!("device_key     = {}", recovered.device_key);
    println!(
        "device_cert    = {} (issued by the new CA)",
        recovered.device_cert_path.display()
    );
    // Every anchor v{next} keeps, so a key nobody expects stands out.
    for (key, kind) in &anchors {
        let what = match kind {
            AnchorKind::NewRoot => "the new root",
            AnchorKind::KitUsed => "recovery kit, used here",
            AnchorKind::RecoveryKit => "recovery kit",
        };
        println!("anchor         = {key} ({what})");
    }
    for cert in &recovered.again {
        println!(
            "certified      = {} (in your hand: it goes on with its key, no invite)",
            cert.name
        );
    }
    for (key, kind) in &revoked {
        let what = match kind {
            RevokedKind::UnkeptKit => "a recovery kit not named with --keep-kit",
            RevokedKind::OldRoot => "the old root",
            RevokedKind::OldRootDeviceKey => "a key of the old root device",
            RevokedKind::OwnOldKey => "the key this device had until now",
            RevokedKind::OtherDevice => "another of your devices; pair it again",
        };
        println!("revoked        = {key} ({what})");
        let hub = ndn_cert::roles::parse_device_key(&namespace, key)
            .filter(|d| matches!(kind, RevokedKind::OtherDevice) && d.role == ndn_cert::Role::Node);
        if let Some(hub) = hub {
            println!(
                "# {} was removed. To make it your Hub again, pair it as a new one.",
                hub.device
            );
        }
    }
    // Every cut v{next} holds: the held ones, carried, and those given.
    for cut in v.bump.context.revocation_cuts() {
        println!("cut            = {}: {}", cut.key(), cut_text(cut));
    }
    for file in &cut_files {
        print_left_out(file);
    }
    // Cuts of v{previous} not carried: orphan cuts (no revocation names their
    // key) and cuts naming packets outside their key's device log.
    for dropped in &v.dropped_cuts {
        println!("dropped_cut    = {}: {}", dropped.key, dropped.reason);
    }
    if let Some(of) = v.settings_of {
        println!(
            "settings       = those of v{of}, the last one this device had before the loss: relays, CA, \
             link policy and schema were changed since. Make a change of your own again"
        );
    }
    // For its size: whoever had the lost root can fill a version.
    let left = &v.left_out;
    for (what, names) in [
        ("relay, not advertised any more", &left.relays),
        ("when it was removed", &left.cuts),
        ("removal by name, its CA being gone", &left.revocations),
        ("in a role this program doesn't know or use", &left.roles),
    ] {
        for name in names {
            println!("left_out       = {name}: {what}");
        }
    }
    if left.settings {
        println!("left_out       = settings: they are those of a new namespace");
    }
    if let Some(octets) = left.still {
        println!(
            "warning        = the version has {octets} octets: some devices may not be able to take it"
        );
    }
    for name in &v.not_carried {
        println!(
            "not_carried    = v{} revoked {name}, which would end the new keys too: somebody else \
             made it, with the lost root",
            recovered.previous_version
        );
    }
    match recertified {
        Some(Ok(done)) => print_recertified(&done, &pib_abs, "the new CA"),
        Some(Err(e)) => println!(
            "recertified    = NOT done ({:#}): run `ndn-fwd recertify --pib {}` to certify them \
             again",
            render(e),
            pib_abs.display()
        ),
        None if v
            .bump
            .context
            .revocation_cuts()
            .iter()
            .any(|c| v.bump.context.revocations().contains(c.key())) =>
        {
            println!(
                "recertified    = not now (not confirmed): the packets the cuts above accept stop \
                 verifying where the old CA no longer chains, until `ndn-fwd recertify --pib {}`",
                pib_abs.display()
            );
        }
        None => {}
    }
    // An anchor link names the newest version's signer as the expected
    // fingerprint: the new root, once it signed v{settled}. Until then no
    // link is printed — one with the recovery key's fingerprint would stop
    // working as soon as the root signs anything, and would put the kit's
    // fingerprint into circulation.
    if let Some((full, fingerprint_only)) = links {
        println!("anchor_uri     = {}", full.to_uri());
        println!("anchor_uri_fp  = {}", fingerprint_only.to_uri());
    }
    println!();
    println!("# Restart this device's daemon with these lines in ndn-fwd.toml, so it signs as its");
    println!("# admin identity and runs the namespace CA (the endpoint stays {namespace}/CA; one");
    println!(
        "# [[ca]] table per trusted prefix this device is the root of); copy the [[ca.challenge]]"
    );
    println!("# set of the old root device (token and device-approval):");
    println!("[security]");
    println!("identity = \"{}\"", recovered.device_identity);
    println!("pib_path = \"{}\"", pib_abs.display());
    println!("[[ca]]");
    println!("enabled  = true");
    println!("prefix   = \"{namespace}\"");
    println!("identity = \"{namespace}/CA\"");
    println!();
    println!("# Every other node adopts v{next} and v{settled} at its next refresh ([security]");
    println!(
        "# context_refresh_secs) or at once with `ndn-fwd context refresh`: v{next} is signed by"
    );
    println!(
        "# the recovery key, an anchor of v{}, and v{settled} by the new root, which v{next} made",
        recovered.previous_version
    );
    println!("# an anchor. A node that missed them follows them one by one, from any node that");
    println!("# holds them (every node keeps and serves the versions it held).");
    match root_taken {
        true => {
            println!(
                "# The namespace's expected fingerprint is the new root's now ({root_fp}): the"
            );
            println!("# anchor links above and every invite minted from now on carry it:");
            println!("#   ndn-fwd-tokens new -c <config> --namespace {namespace} --role member");
            println!(
                "# Links and invites minted before carry the old root's fingerprint: they no longer"
            );
            println!("# adopt the namespace on a device that holds nothing. Mint new ones.");
        }
        false => {
            println!(
                "# v{settled} is not known to be taken, so the newest version may be signed by the"
            );
            println!(
                "# recovery key, and no anchor link is printed. Once the daemon is reachable and"
            );
            println!(
                "# holds v{next} (`ndn-fwd recovery-kit list --pib {}`), run `ndn-fwd recovery-kit",
                pib_abs.display()
            );
            println!(
                "# create`: the root signs the newest version, and its fingerprint ({root_fp})"
            );
            println!(
                "# becomes the namespace's expected fingerprint for anchor links and invites."
            );
        }
    }
    println!("#");
    println!("# Revoked: the old root, CA and admin keys. Every device certificate the old CA");
    println!("# issued stops validating once a node holds v{next}. Each such device enrolls");
    println!("# again with a new invite from this device, once it holds v{next}:");
    println!("#   here:   ndn-fwd-tokens new -c <config> --namespace {namespace} --role member");
    println!("#   there:  ndn-fwd context refresh && ndn-fwd enroll <invite> --force");
    println!("# (admins and relays: by device approval from this device).");
    if !recovered.again.is_empty() {
        println!(
            "# Those certified above need none of it: each fetches its new certificate by itself"
        );
        println!("# (`ndn-fwd renew` at once), from this device once it is restarted.");
    }
    if v.root_device_keys_unrecorded {
        println!(
            "# v{} recorded no root-device keys (a namespace made before they were): the CA",
            recovered.previous_version
        );
        println!("# key init names was revoked; revoke the old root device's admin key too:");
        println!("#   ndn-fwd revoke {namespace}/admin/<old-device>/KEY/device");
    }
    println!("#");
    if !v.removed_kits.is_empty() {
        println!(
            "# Revoked recovery kits (whoever held the old root could have added them): any of"
        );
        println!("# them that was yours no longer recovers anything; create new ones.");
    }
    println!("# Create a new recovery kit now (`ndn-fwd recovery-kit create`); the kit used here");
    println!(
        "# stays a recovery anchor until `ndn-fwd recovery-kit revoke {}`.",
        v.recovery_key
    );
    Ok(())
}

/// The certificate in the file `path` (a certificate Data, as `ndn-fwd`
/// writes certificate files), for `recertify`'s refusal.
fn read_certificate(path: &str) -> Result<Certificate> {
    let wire = std::fs::read(path)
        .map_err(|e| anyhow::anyhow!("recertify refused: cannot read {path}: {e}"))?;
    Data::decode(bytes::Bytes::from(wire))
        .map_err(|e| e.to_string())
        .and_then(|data| Certificate::decode(&data).map_err(|e| e.to_string()))
        .map_err(|e| {
            anyhow::anyhow!(
                "recertify refused: {path} is not a certificate ({e}): give the certificate Data \
                 file of the revoked key (e.g. the device's own certificate file). Nothing was \
                 certified"
            )
        })
}

/// `ndn-fwd recertify [<cert-file>]... [--yes]`: on the root device, certify
/// again, by the namespace CA, each key the held version revokes with a cut
/// naming its public key that the CA has not certified yet, from a
/// certificate with exactly that public key given (or kept in the PIB) —
/// what a recovery listed as `not_recertified`. The cuts are
/// shown first and the operator confirms (`--yes` beforehand; without a
/// terminal and without `--yes`, nothing is certified). Only certificates
/// the operator holds are used, never ones fetched from the network:
/// whoever held the old root could have forged those.
pub(crate) async fn run_recertify(args: &[String]) -> Result<()> {
    let certificates = positionals(args)
        .into_iter()
        .map(read_certificate)
        .collect::<Result<Vec<_>>>()?;
    let pib_dir = pib_dir(args)?;
    let (namespace, cuts) = recover::cut_keys(
        &pib_dir,
        crate::keeper::process(),
        namespace_arg(args)?.as_ref(),
    )
    .map_err(render)?;
    println!("# ndn-fwd recertify");
    println!("namespace      = {namespace}");
    if cuts.is_empty() {
        println!("# The held version revokes no key with a cut; nothing to certify.");
        print_keys_to_end(&pib_dir);
        return Ok(());
    }
    for cut in &cuts {
        println!("cut            = {}: {}", cut.key(), cut_text(cut));
    }
    if !args.iter().any(|a| a == "--yes") {
        if !interactive() {
            bail!(
                "recertify refused: certifying these keys again lets the packets their cuts \
                 accept verify, and there is no terminal to confirm the cuts listed above: check \
                 that each is one you made, then run again with --yes. Nothing was certified"
            );
        }
        if !ask_recertify(&cuts, "Certify these keys again with the CA? [y/N]") {
            println!("# Not confirmed; nothing was certified.");
            return Ok(());
        }
    }
    let (namespace, done) = recover::recertify(
        &pib_dir,
        crate::keeper::process(),
        Some(&namespace),
        &certificates,
    )
    .await
    .map_err(render)?;
    print_recertified(&done, &pib_dir, "the CA");
    if done.issued.is_empty() && done.unheld.is_empty() && done.no_key_digest.is_empty() {
        println!("# Every key revoked with a cut is certified by the CA of {namespace} already;");
        println!("# nothing issued.");
    }
    if !done.issued.is_empty() {
        println!();
        println!("# Restart this device's daemon: its CA serves these certificates from its next");
        println!("# start, so the packets each key's cut accepts verify again. The keys stay");
        println!("# revoked for everything else (never enrolled or renewed).");
    }
    print_keys_to_end(&pib_dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(given: &[&str]) -> Vec<String> {
        given.iter().map(ToString::to_string).collect()
    }

    /// The devices in the person's hand, by name or key; one not offered is refused. A Hub is asked
    /// for by whether it is out of a thief's reach.
    #[test]
    fn the_devices_in_hand_are_those_named() {
        let ns: Name = "/home/bob".parse().unwrap();
        let known: Vec<InHand> = ["member/Phone/KEY/a", "node/hub/KEY/b"]
            .iter()
            .map(|at| InHand {
                key: format!("/home/bob/{at}").parse().unwrap(),
                public_key: Default::default(),
                role: match at.starts_with("node") {
                    true => ndn_cert::Role::Node,
                    false => ndn_cert::Role::Member,
                },
                first_seen_ms: 1,
                last_seen_ms: 1,
            })
            .collect();
        let (phone, hub) = (known[0].key.clone(), known[1].key.clone());
        assert!(kept_question(&ns, &known[0]).contains("Phone in your hand"));
        assert!(kept_question(&ns, &known[1]).contains("log in to it"));
        let by_key = hub.to_string();
        assert_eq!(
            chosen(&ns, &known, &["phone", &by_key]).unwrap(),
            [phone, hub]
        );
        assert!(chosen(&ns, &known, &["tablet"]).is_err());
    }

    /// `--kit-copy <version>` is the person's yes to the kit's own copy at
    /// that version: it recovers from the network, else from the kit at
    /// exactly that version; `--from held` beside it, or a non-number, is
    /// refused.
    #[test]
    fn kit_copy_names_the_version_said_yes_to() {
        assert_eq!(
            recover_from(&args(&["--kit-copy", "4"]), Vec::new()).unwrap(),
            recover::RecoverFrom::NetworkElseKit {
                endpoints: Vec::new(),
                kit_copy: Some(4),
            }
        );
        assert_eq!(
            recover_from(&args(&["--from-held"]), Vec::new()).unwrap(),
            recover::RecoverFrom::NetworkElseKit {
                endpoints: Vec::new(),
                kit_copy: None,
            }
        );
        assert_eq!(
            recover_from(&args(&[]), Vec::new()).unwrap(),
            recover::RecoverFrom::Network {
                endpoints: Vec::new()
            }
        );
        for refused in [
            &["--kit-copy", "four"][..],
            &["--from", "held", "--kit-copy", "4"],
        ] {
            assert!(
                recover_from(&args(refused), Vec::new()).is_err(),
                "{refused:?}"
            );
        }
    }

    /// Nothing answered and the kit's copy was not said yes to: the CLI
    /// names the kit's version and the date written in the file (readable,
    /// not Unix seconds) and how to say yes: `--kit-copy <version>`.
    #[test]
    fn unconfirmed_kit_copy_names_its_version_date_and_flag() {
        let e = RootError::new(code::NEWEST_UNCONFIRMED, "nothing answered")
            .with("namespace", "/home/bob")
            .with("v_kit", 4)
            .with("written_secs", 1_765_800_000);
        let said = refused(e).to_string();
        assert!(said.contains("--kit-copy 4"), "{said}");
        assert!(
            said.contains(&ndn_cert::kit_written_date(1_765_800_000)),
            "{said}"
        );
        assert!(!said.contains("--from-held"), "{said}");
        assert!(!said.contains("Unix"), "{said}");
    }
}
