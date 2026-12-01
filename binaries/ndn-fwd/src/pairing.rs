//! Pairing a device by a short code (`ndn-rs/docs/specs/pairing.md`):
//! `ndn-fwd pair [--role member|guest] [--device <name>] [--ttl <minutes>]
//! [--ca <namespace>]`, `ndn-fwd pair list`, `ndn-fwd pair withdraw <id>`
//! on the device running the namespace's CA, and `ndn-fwd pair <code>
//! [--device <name>]` on the device that joins; the daemon's side of the
//! mgmt verbs `ca/pair-make|pair-list|pair-withdraw` and `security/pair`.
//!
//! The CA side is [`ndn_namespace::pair::ca::Pairing`] of each running
//! [`ndn_namespace::ca_host::CaHost`]; the daemon gives its links the open
//! codes (`give_links`) so a code made without a relay reaches it on its
//! own network. The joiner side is [`ndn_namespace::pair::join::join`] over
//! the daemon's links (`DaemonPairLinks`) and its PIB: the mgmt answer
//! comes once the CA's device shows the request (the six digits to compare)
//! and the join goes on, waiting for the person's approval, in the daemon;
//! `ndn-fwd pair <code>` prints the digits and waits for the decision by
//! `security/enroll-status`. The person approves on the CA's device with
//! `ndn-fwd approvals approve <digits>` (its local operator).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use ndn_cert::report::{PairOutcome, PendingEnrollInfo, code};
use ndn_cert::{
    CaInviteListing, InviteEntry, MadePairCode, OutgoingRequest, OutgoingState, PairCodeRequest,
    PairJoinRequest,
};
use ndn_mgmt::TrustRefusal;
use ndn_namespace::pair::ca::{PairRequest, Pairing, SystemResolver};
use ndn_namespace::pair::join::Joined;
use ndn_packet::Name;
use tokio_util::sync::CancellationToken;

use crate::context_adopt::{TrustAdmin, render_refusal};

/// One running namespace CA's pairing codes.
pub(crate) struct CaPairing {
    /// The CA's prefix and namespace: what `--ca` names it by.
    pub(crate) prefix: Name,
    pub(crate) namespace: Name,
    pub(crate) pairing: Pairing,
}

/// The daemon's pairing: its CAs' codes, the links a join dials over, and
/// the daemon's lifetime, which ends the joins still waiting for a decision
/// (the status watch finishes those at the next start).
#[derive(Default)]
pub(crate) struct Pairings {
    pub(crate) cas: Vec<CaPairing>,
    #[cfg(feature = "quic")]
    pub(crate) links: Option<Arc<ndn_link::Links>>,
    pub(crate) cancel: CancellationToken,
}

impl Pairings {
    /// This device's link hint (its key and the addresses it listens on),
    /// for a code made with no relay advertised.
    pub(crate) fn own_hint(&self) -> Option<ndn_invite::LinkHint> {
        #[cfg(feature = "quic")]
        {
            self.links
                .as_ref()
                .and_then(|links| ndn_link::LinkHints::new(Arc::clone(links)).hint())
        }
        #[cfg(not(feature = "quic"))]
        None
    }
}

/// The open codes of every CA the daemon runs, as its links carry them on
/// an introduction link (ndn-link §8.6).
#[cfg(feature = "quic")]
struct OpenCodes(Vec<Pairing>);

#[cfg(feature = "quic")]
impl ndn_link::PairingCodes for OpenCodes {
    fn open_hints(&self) -> Vec<Name> {
        self.0
            .iter()
            .filter_map(Pairing::open_hint_prefix)
            .collect()
    }
}

/// Give `links` the pairing codes of `cas` (nothing when no CA runs).
#[cfg(feature = "quic")]
pub(crate) fn give_links(links: &ndn_link::Links, cas: &[CaPairing]) {
    if !cas.is_empty() {
        links.set_pairing_codes(Arc::new(OpenCodes(
            cas.iter().map(|c| c.pairing.clone()).collect(),
        )));
    }
}

/// The CA `ca` names (its namespace or prefix); with none named, the only
/// one.
fn select<'a>(cas: &'a [CaPairing], ca: Option<&Name>) -> Result<&'a CaPairing, TrustRefusal> {
    let held = || {
        cas.iter()
            .map(|c| c.namespace.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    match (ca, cas) {
        (_, []) => Err(TrustRefusal::new(
            code::INVITE_NO_CA,
            "this node runs no CA, so it makes no pairing codes",
        )),
        (None, [only]) => Ok(only),
        (None, several) => Err(TrustRefusal::new(
            code::INVITE_SEVERAL_CAS,
            format!(
                "this node runs the CAs of {}: name the namespace to pair into (--ca)",
                held()
            ),
        )
        .with("namespaces", held())
        .with("count", several.len())),
        (Some(name), cas) => cas
            .iter()
            .find(|c| &c.prefix == name || &c.namespace == name)
            .ok_or_else(|| {
                TrustRefusal::new(
                    code::INVITE_CA_UNKNOWN,
                    format!(
                        "this node runs no CA of {name}; it runs the CAs of {}",
                        held()
                    ),
                )
                .with("requested", name)
                .with("namespaces", held())
            }),
    }
}

/// `ca/pair-make`: a code at the CA `ca` names, made by `operator`; `own` is
/// this device's link hint (a first contact when no relay is advertised).
pub(crate) async fn make(
    cas: &[CaPairing],
    ca: Option<&Name>,
    request: &PairCodeRequest,
    operator: &str,
    own: Option<ndn_invite::LinkHint>,
) -> Result<MadePairCode, TrustRefusal> {
    let target = select(cas, ca)?;
    let role = request
        .role
        .as_deref()
        .map(|r| {
            r.parse().map_err(|_| {
                TrustRefusal::new(
                    code::INVITE_ROLE_UNKNOWN,
                    format!("{r:?} is no role: pair a member or a guest"),
                )
                .with("role", r)
            })
        })
        .transpose()?;
    let made = target
        .pairing
        .make(
            &PairRequest {
                role,
                device: request.device.clone(),
                ttl: request.ttl_secs.map(Duration::from_secs),
                created_by: operator.to_owned(),
                own,
            },
            &SystemResolver,
        )
        .await?;
    Ok(MadePairCode {
        id: made.id,
        ca: target.prefix.to_string(),
        namespace: target.namespace.to_string(),
        code: made.code,
        contact: made.contact.to_string(),
        until_secs: made.until,
        role: made.role.to_string(),
        mode: made.mode.as_str().to_owned(),
        warnings: made.warnings,
    })
}

/// `ca/pair-list`: the codes of the CA named, or of every CA.
pub(crate) fn list(
    cas: &[CaPairing],
    ca: Option<&Name>,
) -> Result<Vec<CaInviteListing>, TrustRefusal> {
    let chosen: Vec<&CaPairing> = match ca {
        None if !cas.is_empty() => cas.iter().collect(),
        _ => vec![select(cas, ca)?],
    };
    Ok(chosen
        .into_iter()
        .map(|c| CaInviteListing {
            ca: c.prefix.to_string(),
            namespace: c.namespace.to_string(),
            invites: c.pairing.list(),
        })
        .collect())
}

/// `ca/pair-withdraw`: withdraw the code `id`.
pub(crate) fn withdraw(
    cas: &[CaPairing],
    ca: Option<&Name>,
    id: &str,
) -> Result<InviteEntry, TrustRefusal> {
    select(cas, ca)?.pairing.withdraw(id)
}

/// `security/pair`: pair this daemon by `request.code`. A code that does
/// not read, or is no pairing code, is refused before any link is needed.
pub(crate) async fn pair(
    admin: &TrustAdmin,
    request: PairJoinRequest,
) -> Result<PairOutcome, TrustRefusal> {
    let read = ndn_namespace::pair::join::read_code(&request.code)?;
    #[cfg(feature = "quic")]
    if let Some(links) = admin.pairing.links.clone() {
        let hint = ndn_invite::hint_prefix(&read.code.device);
        return join_over(admin, links, request, hint).await;
    }
    #[cfg(not(feature = "quic"))]
    let _ = read;
    Err(TrustRefusal::new(
        code::LINKS_NOT_RUNNING,
        "this device runs no device links, so it cannot dial a pairing code's first contact: \
         add [[face]] kind = \"quic\" to its configuration and restart it",
    ))
}

/// What the join ended with, as `security/pair` answers it.
fn outcome(joined: Joined) -> PairOutcome {
    match joined {
        Joined::Enrolled {
            namespace,
            identity,
            key,
            certificate,
            adopted,
        } => PairOutcome::Enrolled {
            namespace: namespace.to_string(),
            identity: identity.to_string(),
            key: key.to_string(),
            certificate: certificate.to_string(),
            adopted_context: adopted,
        },
        Joined::Pending(pending) => PairOutcome::Pending(pending),
    }
}

/// The one answer of a join, sent once.
type Answer = Arc<Mutex<Option<tokio::sync::oneshot::Sender<Result<PairOutcome, TrustRefusal>>>>>;

fn send(answer: &Answer, value: Result<PairOutcome, TrustRefusal>) {
    if let Some(tx) = answer.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = tx.send(value);
    }
}

/// Run the join in the daemon, answering once the CA's device shows the
/// request or the join ended; the join goes on waiting for the decision.
#[cfg(feature = "quic")]
async fn join_over(
    admin: &TrustAdmin,
    links: Arc<ndn_link::Links>,
    request: PairJoinRequest,
    hint: Name,
) -> Result<PairOutcome, TrustRefusal> {
    // The record is signed by a namespace this daemon does not hold yet: its
    // prefix is carried in transit for the length of the join, as an
    // introduction's hint is (invite.md §12.1), and released when it ends.
    admin.transit.mark(None, hint.clone(), true)?;
    let transit = admin.transit.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let answer: Answer = Arc::new(Mutex::new(Some(tx)));
    let p = Arc::clone(&admin.ns);
    let vault = Arc::clone(&admin.vault);
    let cancel = admin.pairing.cancel.child_token();
    let join_request = ndn_namespace::pair::join::JoinRequest {
        code: request.code,
        device: request.device,
    };
    let on_pending = Arc::clone(&answer);
    tokio::spawn(async move {
        let on_code = move |pending: &PendingEnrollInfo| {
            tracing::info!(
                target: "security",
                identity = %pending.identity,
                request = %pending.request,
                code = %pending.code,
                "pairing: the request waits for the person's approval on the CA's device"
            );
            send(&on_pending, Ok(PairOutcome::Pending(pending.clone())));
        };
        let host = DaemonPairLinks {
            hints: ndn_link::LinkHints::new(Arc::clone(&links)),
            links,
        };
        let joined = ndn_namespace::pair::join::join(
            &p,
            vault.as_ref(),
            &host,
            &SystemResolver,
            &join_request,
            &on_code,
            &cancel,
        )
        .await
        .map(outcome);
        match &joined {
            Ok(PairOutcome::Enrolled { identity, .. }) => {
                tracing::info!(target: "security", %identity, "pairing: enrolled");
            }
            Ok(PairOutcome::Pending(_)) => {}
            Err(refusal) => tracing::warn!(
                target: "security",
                code = %refusal.code,
                "pairing refused: {}",
                render_refusal(refusal)
            ),
        }
        if let Err(refusal) = transit.mark(None, hint, false) {
            tracing::warn!(target: "security", "pairing: {}", render_refusal(&refusal));
        }
        send(&answer, joined);
    });
    rx.await.unwrap_or_else(|_| {
        Err(TrustRefusal::new(
            code::PAIR_UNREACHABLE,
            "the join stopped before it answered (the daemon is stopping): try again",
        ))
    })
}

/// [`ndn_namespace::pair::join::PairLinks`] over the daemon's links: the
/// first contact by `LinkHints::dial_first` (an empty hello, the
/// introduction prefixes of `/<ns>/CA` only), the relay by its expected key
/// (`Links::dial_by_key` routing `/<ns>`), the links made again once the
/// certificate is held.
#[cfg(feature = "quic")]
struct DaemonPairLinks {
    links: Arc<ndn_link::Links>,
    hints: ndn_link::LinkHints,
}

#[cfg(feature = "quic")]
impl ndn_namespace::pair::join::PairLinks for DaemonPairLinks {
    fn dial_first<'a>(
        &'a self,
        ca_prefix: &'a Name,
        addr: std::net::SocketAddr,
        within: Duration,
    ) -> ndn_namespace::pair::join::FirstDialing<'a> {
        self.hints.dial_first(ca_prefix, addr, within)
    }

    fn undial_first(&self, ca_prefix: &Name, key: [u8; 32]) {
        self.links.undial_by_key(
            ndn_face_quic::KeyFingerprint(key),
            &format!(
                "the first contact of {ca_prefix}'s pairing code is taken down: it proved nothing"
            ),
        );
    }

    fn dial_enrollment<'a>(
        &'a self,
        relay: &'a ndn_namespace::pair::join::RelayDial,
        within: Duration,
    ) -> ndn_namespace::pair::join::Dialing<'a> {
        Box::pin(async move {
            // A relay by the device name its context lists; the CA's own device (a code made on
            // one network) by the record's key alone: nothing names that device, and this device
            // holds the namespace already, so it is identified by the certificates it shows.
            self.links
                .dial_by_key(
                    ndn_face_quic::KeyFingerprint(relay.key),
                    relay.device.clone(),
                    relay.addrs.clone(),
                    within,
                    vec![relay.namespace.clone()],
                )
                .await
                .map_err(|detail| detail.text)
        })
    }

    fn relink(&self, _relay: &ndn_namespace::pair::join::RelayDial) {
        self.links.identities_changed();
    }

    fn undial_enrollment(&self, relay: &ndn_namespace::pair::join::RelayDial) {
        self.links.undial_by_key(
            ndn_face_quic::KeyFingerprint(relay.key),
            &format!(
                "the enrollment link for {} is taken down: the pairing failed",
                relay.namespace
            ),
        );
    }
}

/// What a `ndn-fwd pair` line asks.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    /// Make a code (the CA's device).
    Make,
    /// List the codes (the CA's device).
    List,
    /// Withdraw the code with this id (the CA's device).
    Withdraw(String),
    /// Pair this device by the code (its words joined as typed).
    Join(String),
}

const USAGE: &str = "usage: ndn-fwd pair [--role member|guest] [--device <name>] [--ttl \
                     <minutes>] [--ca <namespace>] | pair list | pair withdraw <id> | pair \
                     <code> [--device <name>] [-c <config>]";

impl Command {
    pub(crate) fn of(words: &[&str]) -> std::result::Result<Self, String> {
        match words {
            [] => Ok(Self::Make),
            ["list"] => Ok(Self::List),
            ["withdraw", id] => Ok(Self::Withdraw((*id).to_owned())),
            ["list", ..] => Err(format!("`ndn-fwd pair list` takes no argument; {USAGE}")),
            ["withdraw", ..] => Err(format!(
                "`ndn-fwd pair withdraw` takes one code id (`ndn-fwd pair list` shows them); \
                 {USAGE}"
            )),
            code => Ok(Self::Join(code.join(" "))),
        }
    }
}

/// `--ttl`: whole minutes, `5` or `5m`.
pub(crate) fn ttl_minutes(text: &str) -> std::result::Result<Duration, String> {
    text.strip_suffix('m')
        .unwrap_or(text)
        .parse::<u64>()
        .map(|m| Duration::from_secs(m * 60))
        .map_err(|_| format!("--ttl {text:?} is not a number of minutes (`5` or `5m`)"))
}

/// How long the CLI waits for a code to be made (a relay's DNS name is
/// resolved meanwhile) or for the daemon's list of requests.
const MAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the CLI waits for the join's first answer: the first contact,
/// the record's tries, the relay and the CA's NEW and CHALLENGE.
const JOIN_TIMEOUT: Duration = Duration::from_secs(120);
/// How often the CLI asks how a pending request stands.
const STATUS_EVERY: Duration = Duration::from_millis(500);

/// `ndn-fwd pair …` (see the module docs).
pub(crate) async fn run(args: &[String]) -> Result<()> {
    let positional = crate::onboard::positionals(args);
    match Command::of(&positional).map_err(|e| anyhow!(e))? {
        Command::Make => run_make(args).await,
        Command::List => run_list(args).await,
        Command::Withdraw(id) => run_withdraw(args, &id).await,
        Command::Join(code) => run_join(args, &code).await,
    }
}

/// `--ca`, the CA to act at.
fn ca_flag(args: &[String]) -> Result<Option<Name>> {
    crate::onboard::flag(args, &["--ca"])
        .map(|s| {
            s.parse()
                .map_err(|e| anyhow!("--ca {s:?} is not a name: {e:?}"))
        })
        .transpose()
}

/// The lines a refusal prints (stdout), its code and next step machine-
/// readable.
pub(crate) fn refusal_lines(refusal: &TrustRefusal) -> Vec<String> {
    let next = serde_json::to_value(refusal.next)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    vec![
        format!("refused  = {}", refusal.code),
        format!("next     = {next}"),
        format!("reason   = {}", render_refusal(refusal)),
    ]
}

/// The daemon's refusal of `what`, printed, as the command's error.
fn refused(what: &str, socket: &str, e: ndn_ipc::ForwarderError) -> anyhow::Error {
    match e {
        ndn_ipc::ForwarderError::Command { code, text } => {
            match ndn_ipc::trust_refusal_of(code, &text) {
                Some(refusal) => {
                    for line in refusal_lines(&refusal) {
                        println!("{line}");
                    }
                    anyhow!(
                        "{what} refused by the daemon ({}): {}",
                        refusal.code,
                        render_refusal(&refusal)
                    )
                }
                None => anyhow!("{what} refused by the daemon ({code}): {text}"),
            }
        }
        ndn_ipc::ForwarderError::Io(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            anyhow!("no answer from the daemon at {socket} ({what}); check its log and retry")
        }
        e => anyhow!("ask the daemon at {socket} ({what}): {e}"),
    }
}

/// The lines a made code prints.
pub(crate) fn made_lines(made: &MadePairCode) -> Vec<String> {
    let mut lines = vec![
        format!("code     = {}", made.code),
        format!("contact  = {}", made.contact),
        format!(
            "expires  = {}",
            ndn_cert::approval::iso_secs(made.until_secs)
        ),
        format!("until_secs = {}", made.until_secs),
        format!("role     = {}", made.role),
        format!("namespace = {}", made.namespace),
        format!("id       = {}", made.id),
    ];
    for warning in &made.warnings {
        lines.push(format!(
            "warning  = {}: {}",
            warning.code,
            render_refusal(warning)
        ));
    }
    lines
}

async fn run_make(args: &[String]) -> Result<()> {
    let flag = |names: &[&str]| crate::onboard::flag(args, names).map(str::to_owned);
    let request = PairCodeRequest {
        role: flag(&["--role"]),
        device: flag(&["--device"]),
        ttl_secs: flag(&["--ttl"])
            .map(|t| ttl_minutes(&t))
            .transpose()
            .map_err(|e| anyhow!(e))?
            .map(|d| d.as_secs()),
    };
    let ca = ca_flag(args)?;
    let (client, socket) = crate::onboard::daemon(args, "pair").await?;
    let made = client
        .ca_pair_make(ca.as_ref(), &request, MAKE_TIMEOUT)
        .await
        .map_err(|e| refused("pair", &socket, e))?;
    println!("# ndn-fwd pair (by the running daemon at {socket})");
    for line in made_lines(&made) {
        println!("{line}");
    }
    println!("# Type the code on the new device: `ndn-fwd pair <code>`. It shows six digits;");
    println!("# compare them with `ndn-fwd approvals list` here and approve only when they");
    println!("# match: `ndn-fwd approvals approve <digits>`. The code works once, until it");
    println!(
        "# expires; `ndn-fwd pair withdraw {}` ends it now.",
        made.id
    );
    Ok(())
}

async fn run_list(args: &[String]) -> Result<()> {
    let ca = ca_flag(args)?;
    let (client, socket) = crate::onboard::daemon(args, "pair list").await?;
    let listings = client
        .ca_pair_list(ca.as_ref())
        .await
        .map_err(|e| refused("pair list", &socket, e))?;
    println!("# ndn-fwd pair list (by the running daemon at {socket})");
    for listing in &listings {
        println!("# {} ({})", listing.namespace, listing.ca);
        if listing.invites.is_empty() {
            println!("# no pairing code");
        }
        for entry in &listing.invites {
            println!();
            println!("id       = {}", entry.id);
            println!("state    = {}", entry.info.state.as_str());
            if let Some(role) = &entry.info.role {
                println!("role     = {role}");
            }
            if let Some(device) = &entry.info.device {
                println!("device   = {device}");
            }
            if let Some(until) = entry.info.expires_secs {
                println!("expires  = {}", ndn_cert::approval::iso_secs(until));
            }
            println!("made_by  = {}", entry.info.created_by);
            if let Some(used) = &entry.info.redeemed_for {
                println!("used_by  = {used}");
            }
        }
    }
    Ok(())
}

async fn run_withdraw(args: &[String], id: &str) -> Result<()> {
    let ca = ca_flag(args)?;
    let (client, socket) = crate::onboard::daemon(args, "pair withdraw").await?;
    let entry = client
        .ca_pair_withdraw(ca.as_ref(), id)
        .await
        .map_err(|e| refused("pair withdraw", &socket, e))?;
    println!("# ndn-fwd pair withdraw (by the running daemon at {socket})");
    println!("id       = {}", entry.id);
    println!("state    = {}", entry.info.state.as_str());
    println!("# The code's record now answers that it was withdrawn.");
    Ok(())
}

async fn run_join(args: &[String], code: &str) -> Result<()> {
    let (client, socket) = crate::onboard::daemon(args, "pair").await?;
    println!("# ndn-fwd pair (by the running daemon at {socket})");
    let request = PairJoinRequest {
        code: code.to_owned(),
        device: crate::onboard::flag(args, &["--device"]).map(str::to_owned),
    };
    let pending = match client
        .security_pair(&request, JOIN_TIMEOUT)
        .await
        .map_err(|e| refused("pair", &socket, e))?
    {
        PairOutcome::Enrolled {
            identity,
            certificate,
            ..
        } => {
            println!("identity = {identity}");
            println!("certificate = {certificate}");
            return Ok(());
        }
        PairOutcome::Pending(pending) => pending,
    };
    println!("code     = {}", pending.code);
    println!("identity = {}", pending.identity);
    println!("request  = {}", pending.request);
    println!("expires  = {}", pending.expires);
    println!("# Compare these six digits with the ones the CA's device shows (`ndn-fwd approvals");
    println!("# list` there) and approve there. Waiting for the decision; stopping this leaves");
    println!("# the request to the daemon (`ndn-fwd enroll --status`).");
    let ended = wait_for_decision(&client, &socket, &pending.request).await?;
    match ended.state {
        OutgoingState::Issued { certificate } => {
            println!("identity = {}", ended.identity);
            println!("certificate = {certificate}");
            Ok(())
        }
        OutgoingState::Denied { reason } => fail(TrustRefusal::new(
            code::REQUEST_DENIED,
            format!("the person denied the request: {}", reason.text),
        )),
        OutgoingState::Expired { reason } => {
            fail(TrustRefusal::new(code::REQUEST_EXPIRED, reason.text))
        }
        OutgoingState::Failed { reason } => fail(TrustRefusal::new(code::CA_REFUSED, reason.text)),
        OutgoingState::Pending => unreachable!("waited until decided"),
    }
}

/// Print `refusal` and fail with it.
fn fail(refusal: TrustRefusal) -> Result<()> {
    for line in refusal_lines(&refusal) {
        println!("{line}");
    }
    bail!("pair: {}", render_refusal(&refusal))
}

/// The request `request` once it is decided (`security/enroll-status`).
async fn wait_for_decision(
    client: &ndn_ipc::MgmtClient,
    socket: &str,
    request: &str,
) -> Result<OutgoingRequest> {
    loop {
        let resp = client
            .security_enroll_status(MAKE_TIMEOUT)
            .await
            .map_err(|e| refused("enroll status", socket, e))?;
        if !resp.is_ok() {
            return Err(refused(
                "enroll status",
                socket,
                ndn_ipc::ForwarderError::Command {
                    code: resp.status_code,
                    text: resp.status_text,
                },
            ));
        }
        let requests: Vec<OutgoingRequest> = serde_json::from_str(&resp.status_text)
            .map_err(|e| anyhow!("the daemon's request list does not read: {e}"))?;
        match requests.into_iter().find(|r| r.request_id == request) {
            Some(r) if r.state != OutgoingState::Pending => return Ok(r),
            Some(_) => {}
            None => bail!(
                "the daemon keeps no record of request {request}: `ndn-fwd enroll --status` \
                 lists what it keeps"
            ),
        }
        tokio::time::sleep(STATUS_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use ndn_cert::report::code;
    use ndn_mgmt::TrustAdminMgmtBackend;
    use ndn_packet::Name;
    use tokio_util::sync::CancellationToken;

    use super::*;

    /// The command a `ndn-fwd pair` line names: no word makes a code, `list`
    /// and `withdraw <id>` manage them, and anything else is a code to pair
    /// by, its words joined as typed.
    #[test]
    fn the_words_after_pair_name_the_command() {
        assert_eq!(Command::of(&[]), Ok(Command::Make));
        assert_eq!(Command::of(&["list"]), Ok(Command::List));
        assert_eq!(
            Command::of(&["withdraw", "c1"]),
            Ok(Command::Withdraw("c1".into()))
        );
        assert!(Command::of(&["withdraw"]).is_err());
        assert_eq!(
            Command::of(&["/home/CA", "192.0.2.1:6367", "abandon", "ability"]),
            Ok(Command::Join(
                "/home/CA 192.0.2.1:6367 abandon ability".into()
            ))
        );
    }

    /// `--ttl` is minutes (`5` or `5m`); anything else is refused here, the
    /// bound (1 to 60) is the CA's.
    #[test]
    fn ttl_is_minutes() {
        assert_eq!(ttl_minutes("5"), Ok(Duration::from_secs(300)));
        assert_eq!(ttl_minutes("1m"), Ok(Duration::from_secs(60)));
        assert_eq!(ttl_minutes("60m"), Ok(Duration::from_secs(3600)));
        assert!(ttl_minutes("5h").is_err());
        assert!(ttl_minutes("").is_err());
    }

    /// A made code is printed with its contact, expiry and every warning by
    /// its code (`pair-lan-only`), so the person sees the code works only on
    /// this network.
    #[test]
    fn a_made_code_shows_its_warnings() {
        let made = ndn_cert::MadePairCode {
            id: "c1".into(),
            ca: "/home/CA".into(),
            namespace: "/home".into(),
            code: "/home/CA 192.168.1.2:6367 abandon ability".into(),
            contact: "192.168.1.2:6367".into(),
            until_secs: 1_800_000_000,
            role: "member".into(),
            mode: "token-then-approval".into(),
            warnings: vec![ndn_mgmt::TrustRefusal::new(
                code::PAIR_LAN_ONLY,
                "works only on this network",
            )],
        };
        let lines = made_lines(&made);
        assert!(lines.contains(&"code     = /home/CA 192.168.1.2:6367 abandon ability".to_owned()));
        assert!(
            lines.iter().any(|l| l.starts_with("expires  = 2027")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("warning  = pair-lan-only")),
            "{lines:?}"
        );
    }

    /// A refusal is printed by its code and the class of what to do next,
    /// beside its sentence.
    #[test]
    fn a_refusal_shows_its_code_and_next_step() {
        let refusal = ndn_mgmt::TrustRefusal::new(
            code::PAIR_USED,
            "the pairing code was used already: make a new code on the CA's device",
        );
        let lines = refusal_lines(&refusal);
        assert_eq!(lines[0], "refused  = pair-used");
        assert_eq!(lines[1], "next     = get-invite");
    }

    /// A running namespace CA makes a code over the daemon's backend: with no
    /// relay advertised and no address of its own it refuses
    /// (`pair-no-contact`); with its own address the code carries it, with
    /// `pair-lan-only`; the code is listed and withdrawn by its id.
    #[tokio::test]
    async fn a_running_ca_makes_lists_and_withdraws_codes() {
        let dir = tempfile::tempdir().unwrap();
        let pib = ndn_security::FilePib::new(dir.path()).unwrap();
        let ns: Name = "/home/bob".parse().unwrap();
        ndn_cert::init_namespace_in_pib(&pib, &ns, "desk", false, &ndn_cert::NewRootStore::File)
            .await
            .expect("namespace init");
        let cfg = ndn_config::CaTomlConfig {
            enabled: true,
            prefix: "/home/bob".into(),
            identity: "/home/bob/CA".into(),
            ..ndn_config::CaTomlConfig::default()
        };
        let prepared = crate::ca::prepare_all(std::slice::from_ref(&cfg), dir.path())
            .await
            .expect("CA prepares")
            .remove(0);
        let issuer = prepared.invites().issuer().clone();
        let (engine, shutdown) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .security_profile(ndn_security::SecurityProfile::Disabled)
                .security(Arc::new(ndn_security::SecurityManager::new()))
                .build()
                .await
                .expect("engine builds");
        let host = prepared
            .start(&engine, CancellationToken::new())
            .expect("CA starts");
        let cas = vec![CaPairing {
            prefix: issuer.ca_prefix.clone(),
            namespace: issuer.namespace.clone(),
            pairing: host.pairing().clone(),
        }];
        let request = ndn_cert::PairCodeRequest {
            device: Some("phone".into()),
            ..Default::default()
        };

        let refused = make(&cas, None, &request, "uid 1000 (bob)", None)
            .await
            .expect_err("no contact");
        assert_eq!(refused.code, code::PAIR_NO_CONTACT.code);

        let own = own_hint_at("192.168.1.2:6367".parse().unwrap());
        let made = make(&cas, Some(&ns), &request, "uid 1000 (bob)", Some(own))
            .await
            .expect("a code is made");
        assert!(
            made.code.starts_with("/home/bob/CA 192.168.1.2:6367 "),
            "{}",
            made.code
        );
        assert_eq!(made.role, "member");
        assert_eq!(made.mode, "token-then-approval");
        assert_eq!(
            made.warnings
                .iter()
                .map(|w| w.code.as_str())
                .collect::<Vec<_>>(),
            [code::PAIR_LAN_ONLY.code]
        );

        let listed = list(&cas, None).expect("listed");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].invites.len(), 1);
        assert_eq!(listed[0].invites[0].id, made.id);
        let other: Name = "/home/alice".parse().unwrap();
        assert_eq!(
            list(&cas, Some(&other)).expect_err("no such CA").code,
            code::INVITE_CA_UNKNOWN.code
        );

        let gone = withdraw(&cas, None, &made.id).expect("withdrawn");
        assert_eq!(gone.id, made.id);
        assert_eq!(
            withdraw(&cas, None, &made.id)
                .expect_err("withdrawn already")
                .code,
            code::INVITE_ALREADY_WITHDRAWN.code
        );
        assert_eq!(
            withdraw(&cas, None, "nope").expect_err("no such code").code,
            code::PAIR_UNKNOWN.code
        );
        assert_eq!(
            make(&[], None, &request, "uid 1000 (bob)", None)
                .await
                .expect_err("no CA")
                .code,
            code::INVITE_NO_CA.code
        );

        host.stop().await;
        drop(engine);
        shutdown.shutdown().await;
    }

    /// The daemon refuses a code that is not a pairing code (an introduction
    /// code names a device, not `/<ns>/CA`) or does not read before it
    /// needs any link; a pairing code on a daemon without links is refused
    /// saying so.
    #[tokio::test]
    async fn a_code_that_is_no_pairing_code_is_refused_before_any_dial() {
        let root_dev = tempfile::tempdir().unwrap();
        let device = tempfile::tempdir().unwrap();
        let node = crate::enroll::tests::node(root_dev.path(), device.path(), &[]).await;
        let pair = |code: &str| ndn_cert::PairJoinRequest {
            code: code.into(),
            device: None,
        };
        // An introduction code: a device name, a contact, the words.
        let contact = ndn_invite::Contact::Address("10.200.0.3:6367".parse().unwrap());
        let intro = ndn_invite::ShortCode {
            device: "/ia/admin/alice".parse().unwrap(),
            contact: Some(contact.clone()),
            secret: [7; ndn_invite::SECRET_LEN],
            fingerprint: vec![1; ndn_invite::SHORT_FINGERPRINT_LEN],
        }
        .encode()
        .unwrap();
        let refused = node
            .admin
            .pair(pair(&intro))
            .await
            .expect_err("not a pairing code");
        assert_eq!(refused.code, code::PAIR_NOT_A_PAIRING_CODE.code);
        let refused = node
            .admin
            .pair(pair("/home/bob/CA nowhere words"))
            .await
            .expect_err("unreadable");
        assert_eq!(refused.code, code::PAIR_CODE_UNREADABLE.code);
        let pairing = ndn_namespace::pair::pairing_code(
            "/home/bob/CA".parse().unwrap(),
            contact,
            [7; ndn_invite::SECRET_LEN],
            &[1; 32],
        )
        .encode()
        .unwrap();
        let refused = node.admin.pair(pair(&pairing)).await.expect_err("no links");
        assert_eq!(refused.code, code::LINKS_NOT_RUNNING.code);
        node.shutdown.shutdown().await;
    }

    /// This device's link hint with the one host address `addr`.
    fn own_hint_at(addr: std::net::SocketAddr) -> ndn_invite::LinkHint {
        ndn_invite::LinkHint {
            key: [9; 32],
            candidates: vec![ndn_invite::HintCandidate {
                kind: ndn_invite::HintKind::Host,
                addr,
            }],
        }
    }
}
