//! What the host does on a daemon for the data layer: follow the trust
//! contexts the daemon adopts, adopt another person's anchor through it
//! ([`DaemonHost`], the `ndn_invite::Host` of the introductions and the
//! `ndn_heap::Adopter` of the data layer) and carry names in transit on it
//! ([`Marks`]).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;

use ndn_app::{Connection, Consumer};
use ndn_cert::report::{NextStep, RefusalCode, TrustEvent, TrustRefusal, code};
use ndn_heap::{Adopter, Scoping};
use ndn_invite::{Adopting, Adoption, Anchor, Host};
use ndn_ipc::MgmtClient;
use ndn_ipc::events::{EventSubscription, Notice};
use ndn_packet::Name;
use ndn_security::{Keyring, ScopedContext};
use ndn_trust_envelope::TrustEnvelope;

/// How long one long-poll of the daemon's trust stream waits for an event.
const TRUST_POLL: Duration = Duration::from_secs(30);
/// How long before subscribing to the trust stream again after it failed
/// (a reconnect backoff: while subscribed, the host only waits for events).
const TRUST_RETRY: Duration = Duration::from_secs(3);

/// Follow the trust-context versions the daemon at `face_socket` adopts —
/// pulled, pushed, or signed there by `ndn-fwd revoke`/`readmit` — and the
/// namespaces it stops trusting, from its trust stream
/// (`/localhost/nfd/security/notifications`): each `context-updated` event
/// makes the host adopt the version the daemon stored in the PIB at
/// `pib_root` into `keyring`, and each `context-forgotten` (a forget, or a
/// fork the daemon found and dropped) makes it drop the namespace from
/// `keyring` once the PIB no longer stores it; the data layer re-checks what
/// it holds on each change. A resync (the first notice, and whenever the
/// host fell behind the stream or the daemon restarted) adopts every stored
/// version newer than the held one and drops every held namespace the PIB no
/// longer stores, so a change told of meanwhile is not missed. Re-adopting a
/// held version changes nothing; an older one is refused by the keyring (no
/// rollback).
pub async fn follow_contexts(face_socket: String, pib_root: PathBuf, keyring: Arc<Keyring>) {
    loop {
        let mut trust = match EventSubscription::<TrustEvent>::connect(&face_socket).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(
                    socket = %face_socket,
                    "the daemon's trust stream is not reachable: {e}; trust-context versions it \
                     adopts are not followed until it is (subscribing again)"
                );
                tokio::time::sleep(TRUST_RETRY).await;
                continue;
            }
        };
        loop {
            match trust.next(TRUST_POLL).await {
                Ok(None) => {}
                Ok(Some(Notice::Resync { .. })) => {
                    adopt_stored(&pib_root, &keyring);
                    forget_unstored(&pib_root, &keyring);
                }
                Ok(Some(Notice::Event {
                    event:
                        TrustEvent::ContextUpdated {
                            namespace, version, ..
                        },
                    ..
                })) => adopt_told(&pib_root, &keyring, &namespace, version),
                Ok(Some(Notice::Event {
                    event: TrustEvent::ContextForgotten { namespace, .. },
                    ..
                })) => forget_told(&pib_root, &keyring, &namespace),
                Ok(Some(Notice::Event { .. })) => {}
                Err(e) => {
                    tracing::warn!(
                        socket = %face_socket,
                        "the daemon's trust stream failed: {e}; subscribing again (a resync \
                         adopts what was stored meanwhile)"
                    );
                    tokio::time::sleep(TRUST_RETRY).await;
                    break;
                }
            }
        }
    }
}

/// Drop `namespace` from `keyring`, which the daemon told it no longer
/// trusts: the daemon removes the namespace's newest version from the PIB at
/// `pib_root` before it tells, so a PIB that still stores it (the daemon
/// adopted it again meanwhile, or the PIB is not the daemon's) keeps it held
/// here, and the next `context-updated` or resync settles it.
pub fn forget_told(pib_root: &Path, keyring: &Keyring, namespace: &str) {
    let ns: Name = match namespace.parse() {
        Ok(ns) => ns,
        Err(e) => {
            tracing::warn!(
                namespace,
                "the daemon told of a namespace that is no name: {e}"
            );
            return;
        }
    };
    match ndn_cert::read_stored_context(pib_root, &ns) {
        Ok(None) => {
            if keyring.forget(&ns) {
                tracing::info!(%ns, "the daemon no longer trusts this namespace: dropped here");
            }
        }
        Ok(Some(_)) => tracing::info!(
            %ns,
            "the daemon told it forgot this namespace, and the PIB still stores it: kept until \
             the daemon tells again"
        ),
        Err(e) => {
            keyring.forget(&ns);
            tracing::warn!(
                %ns,
                pib = %pib_root.display(),
                "the daemon told it forgot this namespace, and the PIB is not readable ({e}): \
                 dropped here (fail closed)"
            );
        }
    }
}

/// Drop from `keyring` every namespace it holds whose newest version the PIB
/// at `pib_root` no longer stores: what the daemon forgot or dropped as a
/// fork while this host was not listening.
pub fn forget_unstored(pib_root: &Path, keyring: &Keyring) {
    for ctx in keyring.contexts() {
        let ns = ctx.namespace();
        if matches!(ndn_cert::read_stored_context(pib_root, ns), Ok(None)) && keyring.forget(ns) {
            tracing::info!(%ns, "the daemon no longer stores this namespace: dropped here");
        }
    }
}

/// Adopt every trust context stored in the PIB at `pib_root` that is newer
/// than the one `keyring` holds of its namespace — a held namespace only by
/// the continuity rule ([`ndn_cert::adopt_stored_context`]).
pub fn adopt_stored(pib_root: &Path, keyring: &Keyring) {
    match ndn_cert::load_persisted_contexts(pib_root, keyring) {
        Ok(read) => {
            for (path, result) in read {
                if let Err(e) = result {
                    tracing::debug!(path = %path.display(), "stored trust context not adopted: {e}");
                }
            }
        }
        Err(e) => tracing::warn!(
            pib = %pib_root.display(),
            "trust contexts not read: {e}; newer versions the daemon stores are adopted at the \
             next one it tells of once the PIB is readable again"
        ),
    }
}

/// Adopt version `version` of `namespace`, which the daemon told of: the
/// daemon stores a version in the PIB at `pib_root` before it tells of it,
/// so the stored file holds it (or a newer one). When it does not — the
/// daemon could not store it — nothing is adopted now: the next version the
/// daemon stores and tells of, or the next resync, brings the host up to
/// date.
pub fn adopt_told(pib_root: &Path, keyring: &Keyring, namespace: &str, version: u64) {
    let ns: Name = match namespace.parse() {
        Ok(ns) => ns,
        Err(e) => {
            tracing::warn!(
                namespace,
                "the daemon told of a namespace that is no name: {e}"
            );
            return;
        }
    };
    if keyring.version_of(&ns).is_some_and(|held| held >= version) {
        return;
    }
    match ndn_cert::read_stored_context(pib_root, &ns) {
        Ok(Some((ctx, data))) if ctx.version() >= version => {
            let stored = ctx.version();
            if let Err(e) = ndn_cert::adopt_stored_context(pib_root, keyring, ctx, &data) {
                tracing::warn!(
                    %ns,
                    stored,
                    held = ?keyring.version_of(&ns),
                    "stored trust context not adopted: {e}; this host keeps the version it holds"
                );
            }
        }
        Ok(stored) => tracing::warn!(
            %ns,
            version,
            stored = ?stored.map(|(ctx, _)| ctx.version()),
            pib = %pib_root.display(),
            "the daemon told of this version but the PIB does not hold it (the daemon could \
             not store it: see its log); not adopted now — the next version it stores, or the \
             next resync, brings this host up to date"
        ),
        Err(e) => tracing::warn!(
            %ns,
            version,
            pib = %pib_root.display(),
            "the stored trust context is not readable: {e}; not adopted now — the next \
             version the daemon stores, or the next resync, brings this host up to date"
        ),
    }
}

/// How long the daemon may take to adopt an anchor link: an inline context
/// of another kind of namespace needs no fetch, but a self-certifying
/// namespace not held is adopted by name — version 1, the newest's name and
/// the newest, then a walk of at most `ndn_cert::MAX_CATCH_UP_TIME` (40 s)
/// when versions lie in between; the link's inline context is never taken
/// alone.
const ADOPT_LIMIT: Duration = Duration::from_secs(60);

/// The daemon's marks, as the host asks for them (`security/transit`, owned
/// by the connection that asks): a name carried in transit, or the sync
/// group of a space the host follows ([`FollowedGroups`]).
#[async_trait::async_trait]
pub trait Marks: Send + Sync {
    /// Ask the daemon to mark `name` (`carry`: one mark more, owned by this
    /// connection) or to take one mark back.
    async fn mark(&self, name: &Name, carry: bool) -> Result<(), String>;
}

/// [`Marks`] over one management connection the host holds for its whole
/// run: when the host ends — crashed or not — the daemon releases whatever
/// it still holds.
pub struct DaemonMarks(pub MgmtClient);

#[async_trait::async_trait]
impl Marks for DaemonMarks {
    async fn mark(&self, namespace: &Name, carry: bool) -> Result<(), String> {
        let what = if carry { "mark" } else { "take the mark off" };
        self.0
            .security_transit(namespace, carry)
            .await
            .map(|_| ())
            .map_err(|e| match ndn_ipc::trust_refusal_in(&e) {
                Some(refusal) if refusal.is(ndn_cert::report::code::TRANSIT_NOT_PERMITTED) => {
                    format!(
                        "the daemon refused to {what} {namespace}: {refusal} (run this host as a \
                         member of a group in the daemon's `[security] transit_groups`, which \
                         may mark namespaces and followed spaces and change nothing else of its \
                         trust, then start it again)"
                    )
                }
                Some(refusal) => {
                    format!("the daemon refused to {what} {namespace}: {refusal}")
                }
                None => format!(
                    "asking the daemon to {what} {namespace}: {e}; if the daemon restarted, \
                     start this host again (the daemon released this host's marks with its \
                     connection)"
                ),
            })
    }
}

/// The sync group of `space` when this device follows it: the group
/// `<owner>/32=sync/<rest>` ([`ndn_heap::wire::sync_group_of`]) of a space
/// whose owner is not `own`, this device's namespace. A space of the device's
/// own namespace is no following: its relays route the namespace's group
/// for the devices they serve (ndn-link.md §10), whatever the spaces.
pub fn followed_group(own: &Name, space: &Name) -> Option<Name> {
    let parsed = ndn_heap::wire::parse_space_name(space)?;
    if parsed.owner == *own {
        return None;
    }
    ndn_heap::wire::sync_group_of(space)
}

/// The groups of the spaces this host follows, told to the daemon as marks
/// over the connection that owns them ([`Marks`]), so the daemon's links tell
/// the relays this device uses to route exactly those groups to it
/// (ndn-link.md §5.10, mgmt-trust.md "Transit"): not the namespace of a
/// space followed, which would route every space of its owner.
pub struct FollowedGroups {
    marks: Arc<dyn Marks>,
    /// This device's namespace (empty: none governs its name).
    own: Name,
    /// The groups marked now. Held across the daemon's answers, so two
    /// syncs never mark one group twice.
    told: tokio::sync::Mutex<std::collections::BTreeSet<Name>>,
}

impl FollowedGroups {
    pub fn new(marks: Arc<dyn Marks>, own: Name) -> Self {
        Self {
            marks,
            own,
            told: tokio::sync::Mutex::default(),
        }
    }

    /// Make the daemon's marks the groups of `spaces` this device follows
    /// ([`followed_group`]): mark the ones not marked yet and take back the
    /// ones no longer wanted. The first refusal ends it, saying why and what
    /// to do; what was marked before stays marked, and a later call tries
    /// again.
    pub async fn sync(&self, spaces: impl IntoIterator<Item = Name>) -> Result<(), String> {
        let wanted: std::collections::BTreeSet<Name> = spaces
            .into_iter()
            .filter_map(|space| followed_group(&self.own, &space))
            .collect();
        let mut told = self.told.lock().await;
        let add: Vec<Name> = wanted.difference(&told).cloned().collect();
        let drop: Vec<Name> = told.difference(&wanted).cloned().collect();
        for group in add {
            self.marks.mark(&group, true).await?;
            told.insert(group);
        }
        for group in drop {
            self.marks.mark(&group, false).await?;
            told.remove(&group);
        }
        Ok(())
    }
}

/// An introduction's two prefixes, `introduction_prefixes(inviter)`
/// (`<D>/32=intro`, `<D>/32=hint`), carried in transit on the daemon for the
/// length of one join (invite.md §12.1): the offer and the hint record are
/// signed by a namespace the joiner's daemon does not hold until the join
/// ends, so it forwards Data under them unvalidated, to the pending Interests
/// only and uncached; the layer verifies every packet itself.
///
/// [`end`](Self::end) takes the marks back and waits for the daemon's answer;
/// a join that is dropped before it (its future cancelled) takes them back
/// from the runtime in the background, so a mark is never left behind but by
/// a host that ends — and the daemon releases those with its connection.
pub struct IntroTransit {
    marks: Arc<dyn Marks>,
    held: Vec<Name>,
}

impl IntroTransit {
    /// Take every mark back, whichever way the join went. A prefix leaves
    /// `held` only once the daemon has answered its release, so this future
    /// dropped at any await leaves every prefix not yet answered in `held`,
    /// and [`Drop`] takes those back. A request that was cancelled in flight
    /// may be sent twice: the daemon counts marks per connection, and a
    /// release with none held takes nothing, so the surplus is harmless
    /// unless another join of this host marks the same prefix (it then fails
    /// closed, as an unmarked prefix does).
    pub async fn end(mut self) {
        while let Some(prefix) = self.held.first().cloned() {
            let released = self.marks.mark(&prefix, false).await;
            self.held.remove(0);
            if let Err(why) = released {
                tracing::warn!(
                    %prefix,
                    "{why}; the daemon keeps carrying it in transit until this host ends"
                );
            }
        }
    }
}

impl Drop for IntroTransit {
    fn drop(&mut self) {
        if self.held.is_empty() {
            return;
        }
        let (marks, held) = (Arc::clone(&self.marks), std::mem::take(&mut self.held));
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!(
                prefixes = ?held.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "released with no runtime to tell the daemon on: its marks stay until this host \
                 ends"
            );
            return;
        };
        runtime.spawn(async move {
            for prefix in held {
                if let Err(why) = marks.mark(&prefix, false).await {
                    tracing::warn!(
                        %prefix,
                        "{why}; the daemon keeps carrying it in transit until this host ends"
                    );
                }
            }
        });
    }
}

/// Carry `ndn_pair_code::introduction_prefixes(inviter)` in transit over
/// `marks`: both prefixes, or none (one that is refused takes the other back
/// and says why).
pub async fn carry_introduction(
    marks: &Arc<dyn Marks>,
    inviter: &Name,
) -> Result<IntroTransit, String> {
    let mut transit = IntroTransit {
        marks: Arc::clone(marks),
        held: Vec::new(),
    };
    for prefix in ndn_pair_code::introduction_prefixes(inviter) {
        // Held before the daemon is asked: a cancel that lands while the
        // request is in flight (the daemon may already have taken the mark)
        // finds the prefix in `held` and takes it back. A refusal means
        // nothing was taken, so the prefix is dropped from `held` again.
        transit.held.push(prefix.clone());
        if let Err(why) = marks.mark(&prefix, true).await {
            transit.held.pop();
            transit.end().await;
            return Err(why);
        }
    }
    Ok(transit)
}

/// Run `join`, a join of the inviter's code, with the inviter's introduction
/// prefixes carried in transit meanwhile ([`carry_introduction`]) and taken
/// back whatever way it ends: it returns, or it is dropped (cancelled)
/// before it does.
pub async fn carrying_introduction<T>(
    marks: &Arc<dyn Marks>,
    inviter: &Name,
    join: impl Future<Output = T>,
) -> Result<T, String> {
    let transit = carry_introduction(marks, inviter).await?;
    let joined = join.await;
    transit.end().await;
    Ok(joined)
}

/// The data layer's and the introductions' host on a daemon: this device's
/// anchor is its namespace's trust context as the daemon stored it in the
/// PIB; another person's namespace from an introduction is adopted by the
/// daemon (`security/context-adopt` with the introduction's lineage), which
/// adopts it with no network (`ndn_namespace::keep::adopt_introduced`): a
/// self-certifying namespace not held is taken offline from the lineage,
/// checked against its name, under a durable offline mark that a refresh
/// confirms by name later — and a fork found then drops it on the daemon,
/// which tells this host (`context-forgotten`, [`follow_contexts`]) so it
/// drops it here too — and then by this host's keyring from the PIB, so the
/// layer's validator trusts it before `adopt` answers. A refusal is the
/// daemon's, with its code and next step.
///
/// A host with no link layer of its own: it dials nothing, holds no grants
/// and no departure marks (the defaults of [`Host`]: a join reaches the
/// inviter by the relays its code names, else by name; an offer admits a
/// person by the space's members alone). The introduction's own transit is
/// the host's `join` verb's ([`carry_introduction`]).
///
/// A writer's self-certifying namespace that a space's members list, which
/// the daemon does not hold, is adopted for the layer alone
/// (`adopt_scoped`, heap.md §6): the daemon is asked to carry it in transit
/// first (`security/transit`, one mark) unless this host has it carried
/// already — whether the layer adopts it anew or refreshes from a version it
/// held, one it kept across a restart included — since the daemon refuses
/// that namespace's Data as one not held, the adoption's own fetches of its
/// trust-context versions included; then the versions are fetched over this
/// host's own connection and checked here (`ndn_cert::adopt_scoped`), into no
/// keyring. A mark this adoption took is taken back if it fails, and the one
/// mark of a namespace when the layer releases it (`release_scoped`);
/// releasing one not carried does nothing. Every mark is asked over
/// [`marks`](Self::marks), the connection that owns it.
pub struct DaemonHost {
    pub face_socket: String,
    pub pib_root: PathBuf,
    /// This device's namespace (empty: none governs its name).
    pub namespace: Name,
    pub keyring: Arc<Keyring>,
    /// This host's own connection to the daemon, which a namespace adopted
    /// for a space is fetched over.
    pub connection: Arc<dyn Connection>,
    /// The transit marks, asked over the connection that owns them, open
    /// for the host's whole run.
    pub marks: Arc<dyn Marks>,
    /// The namespaces this host has the daemon carry in transit for the
    /// layer: one mark each.
    pub carried: Mutex<HashSet<Name>>,
}

impl DaemonHost {
    /// Whether the keyring holds `namespace` at `version` or newer, rooted
    /// in the anchor of `fingerprint`.
    fn holds(&self, namespace: &Name, fingerprint: &[u8; 32], version: u64) -> bool {
        let ctx = self.keyring.context_for(namespace);
        ctx.namespace() == namespace
            && ctx.version() >= version
            && ctx
                .anchors()
                .iter()
                .any(|a| ndn_security::anchor_fingerprint(a.value()) == *fingerprint)
    }

    async fn adopt_introduced(&self, adoption: &Adoption) -> Result<(), TrustRefusal> {
        /// The daemon answered what this host cannot use: its trouble, not
        /// the other side's.
        const DAEMON_ANSWER_UNUSABLE: RefusalCode =
            RefusalCode::new("daemon-answer-unusable", 502, false, NextStep::FixLocal);
        let invalid =
            |why: String| TrustRefusal::new(code::LINK_INVALID, why.clone()).with("error", why);
        let link = adoption.link();
        let TrustEnvelope::Anchor {
            namespace: Some(namespace),
            fingerprint: Some(fingerprint),
            version,
            ..
        } = link
        else {
            return Err(invalid(
                "not an anchor link naming its namespace and fingerprint".into(),
            ));
        };
        let ns: Name = namespace.parse().map_err(|e| {
            invalid(format!(
                "the anchor link's namespace {namespace:?} is no name: {e}"
            ))
        })?;
        let version = version.unwrap_or(0);
        // Asked again (the same key asks again after a lost answer): held.
        if self.holds(&ns, fingerprint, version) {
            return Ok(());
        }
        let unreachable = |why: String| {
            TrustRefusal::new(code::CONTEXT_UNREACHABLE, why.clone())
                .with("namespace", &ns)
                .with("error", why)
        };
        let client = MgmtClient::connect(&self.face_socket).await.map_err(|e| {
            unreachable(format!(
                "the daemon at {} is not reachable to adopt {ns}: {e}",
                self.face_socket
            ))
        })?;
        let resp = client
            .security_context_adopt(&link.to_uri(), Some(adoption.lineage()), ADOPT_LIMIT)
            .await
            .map_err(|e| unreachable(format!("asking the daemon to adopt {ns}: {e}")))?;
        if !resp.is_ok() {
            return Err(ndn_ipc::trust_refusal(&resp).unwrap_or_else(|| {
                TrustRefusal::new(
                    DAEMON_ANSWER_UNUSABLE,
                    format!(
                        "the daemon refused to adopt {ns} ({}): {}",
                        resp.status_code, resp.status_text
                    ),
                )
            }));
        }
        let info: ndn_cert::report::AdoptedContextInfo = serde_json::from_str(&resp.status_text)
            .map_err(|e| {
                TrustRefusal::new(
                    DAEMON_ANSWER_UNUSABLE,
                    format!(
                        "unreadable answer from the daemon ({e}): {}",
                        resp.status_text
                    ),
                )
            })?;
        adopt_told(&self.pib_root, &self.keyring, &info.namespace, info.version);
        if self.holds(&ns, fingerprint, version) {
            Ok(())
        } else {
            Err(TrustRefusal::new(
                DAEMON_ANSWER_UNUSABLE,
                format!(
                    "the daemon adopted {ns} v{}, but the PIB at {} gives this host no such \
                     version to adopt: check the PIB is the daemon's",
                    info.version,
                    self.pib_root.display()
                ),
            ))
        }
    }

    /// Adopt `namespace` for the layer alone, refreshed from `held` when the
    /// layer holds a version already; carried in transit once, whichever.
    async fn adopt_for_spaces(
        &self,
        namespace: &Name,
        held: Option<&ScopedContext>,
    ) -> Result<ScopedContext, String> {
        let newly = self
            .carried
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(namespace.clone());
        if newly && let Err(why) = self.marks.mark(namespace, true).await {
            self.carried
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(namespace);
            return Err(why);
        }
        let mut exchange = HostExchange(Consumer::new(Arc::clone(&self.connection)));
        match ndn_cert::adopt_scoped(None, &mut exchange, namespace, held).await {
            Ok(scoped) => Ok(scoped),
            Err(e) => {
                if newly {
                    self.carried
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(namespace);
                    if let Err(why) = self.marks.mark(namespace, false).await {
                        tracing::warn!(%namespace, "{why}");
                    }
                }
                Err(format!(
                    "adopting {namespace} by name for the spaces that list it as a writer \
                     failed: {e}; its entries there wait, and it is asked again (reach its \
                     devices, through a route to {namespace} on this device's daemon, for it to \
                     succeed)"
                ))
            }
        }
    }
}

/// Fetches over this host's own connection to the daemon, for an adoption
/// by name: each Interest asked once (the layer asks the adoption again).
struct HostExchange(Consumer);

impl ndn_cert::CaExchange for HostExchange {
    async fn express(&mut self, interest: Bytes) -> Result<ndn_packet::Data, ndn_cert::CertError> {
        self.0
            .fetch_wire(interest, ndn_app::DEFAULT_TIMEOUT)
            .await
            .map_err(|e| ndn_cert::CertError::Transport(e.to_string()))
    }
}

impl DaemonHost {
    /// The shortest lineage of this device's namespace up to `newest`, its
    /// presented context (`ndn_cert::shortest_lineage` of the versions the
    /// PIB keeps before it, oldest first, then `newest`), sent for a
    /// self-certifying namespace only (invite.md §8.2 step 5, §9.3 step 2,
    /// §12 `anchor`). The versions kept may skip some (a namespace itself
    /// adopted from a shortest lineage); each follows the one kept before it
    /// by continuity, so the shortest lineage of them reaches `newest`. A
    /// version that is not readable, or no version 1, gives no lineage at
    /// all: logged, and the introduction then presents the context alone.
    fn lineage(&self, newest: &ndn_packet::Data, newest_version: u64) -> Vec<Bytes> {
        if !matches!(
            ndn_security::self_certifying::self_certifying_digest(&self.namespace),
            Ok(Some(_))
        ) {
            return Vec::new();
        }
        let stored = match ndn_cert::read_stored_versions(&self.pib_root, &self.namespace) {
            Ok(stored) => stored,
            Err(e) => {
                tracing::warn!(
                    namespace = %self.namespace,
                    "the versions of this device's trust context are not readable from the \
                     PIB, so an introduction carries no lineage: {e}"
                );
                return Vec::new();
            }
        };
        let mut versions = Vec::new();
        for (path, read) in stored {
            match read {
                Ok((ctx, data)) if ctx.version() < newest_version => versions.push(data),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(
                        namespace = %self.namespace,
                        path = %path.display(),
                        "a version of this device's trust context is not readable, so an \
                         introduction carries no lineage: {e}"
                    );
                    return Vec::new();
                }
            }
        }
        let has_genesis = versions
            .first()
            .is_some_and(|v| v.name.components().last().and_then(|c| c.as_version()) == Some(1));
        if newest_version > 1 && !has_genesis {
            tracing::warn!(
                namespace = %self.namespace,
                "the PIB lacks version 1 of this device's trust context, so an introduction \
                 carries no lineage"
            );
            return Vec::new();
        }
        match ndn_packet::Data::decode(newest.raw().clone()) {
            Ok(newest) => versions.push(newest),
            Err(_) => return Vec::new(),
        }
        ndn_cert::shortest_lineage(&versions)
            .into_iter()
            .map(|data| data.raw().clone())
            .collect()
    }
}

impl Host for DaemonHost {
    fn anchor(&self) -> Option<Anchor> {
        if self.namespace.is_empty() {
            return None;
        }
        match ndn_cert::read_stored_context(&self.pib_root, &self.namespace) {
            Ok(Some((ctx, data))) => Some(Anchor {
                context: data.raw().clone(),
                lineage: self.lineage(&data, ctx.version()),
            }),
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(
                    namespace = %self.namespace,
                    "this device's trust context is not readable from the PIB: {e}"
                );
                None
            }
        }
    }

    fn adopt<'a>(&'a self, adoption: &'a Adoption) -> Adopting<'a> {
        Box::pin(self.adopt_introduced(adoption))
    }
}

impl Adopter for DaemonHost {
    fn adopt_scoped<'a>(
        &'a self,
        namespace: &'a Name,
        held: Option<&'a ScopedContext>,
    ) -> Scoping<'a> {
        Box::pin(self.adopt_for_spaces(namespace, held))
    }

    fn release_scoped(&self, namespace: &Name) {
        if !self
            .carried
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(namespace)
        {
            return;
        }
        let (marks, namespace) = (Arc::clone(&self.marks), namespace.clone());
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!(
                %namespace,
                "released with no runtime to tell the daemon on: its mark stays until this host \
                 ends"
            );
            return;
        };
        runtime.spawn(async move {
            if let Err(why) = marks.mark(&namespace, false).await {
                tracing::warn!(
                    %namespace,
                    "{why}; the daemon keeps carrying it in transit until this host ends"
                );
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// The daemon's marks, recorded; `refuse` names the one it refuses to
    /// carry; `stall` names the one request (a name and whether it carries)
    /// that the daemon receives and never answers, the first time it is asked.
    #[derive(Default)]
    struct FakeMarks {
        asked: Mutex<Vec<(Name, bool)>>,
        refuse: Option<Name>,
        stall: Mutex<Option<(Name, bool)>>,
    }

    impl FakeMarks {
        fn asked(&self) -> Vec<(Name, bool)> {
            self.asked.lock().unwrap().clone()
        }

        fn stalling(name: &Name, carry: bool) -> Self {
            Self {
                stall: Mutex::new(Some((name.clone(), carry))),
                ..Self::default()
            }
        }

        /// Wait until the marks taken back are exactly `released`, in
        /// whatever order the runtime tells them in.
        async fn released_eventually(&self, released: &[Name]) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let mut taken_back: Vec<Name> = self
                    .asked()
                    .into_iter()
                    .filter(|(_, carry)| !carry)
                    .map(|(name, _)| name)
                    .collect();
                taken_back.dedup();
                if released.iter().all(|name| taken_back.contains(name)) {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the marks were not taken back: {:?}",
                    self.asked()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    #[async_trait::async_trait]
    impl Marks for FakeMarks {
        async fn mark(&self, name: &Name, carry: bool) -> Result<(), String> {
            if carry && self.refuse.as_ref() == Some(name) {
                return Err(format!("the daemon refused to carry {name}"));
            }
            self.asked.lock().unwrap().push((name.clone(), carry));
            let stalled = {
                let mut stall = self.stall.lock().unwrap();
                if stall.as_ref() == Some(&(name.clone(), carry)) {
                    stall.take();
                    true
                } else {
                    false
                }
            };
            if stalled {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
    }

    fn n(s: &str) -> Name {
        s.parse().expect("a name")
    }

    /// The inviter's introduction prefixes, exactly, are carried from the
    /// start of a join and taken back when it ends: the offer and the hint
    /// record are signed by a namespace the joiner's daemon does not hold
    /// (invite.md §12.1), and a host that carries nothing fails the join at
    /// the offer fetch.
    #[tokio::test]
    async fn the_inviters_introduction_prefixes_are_carried_until_the_join_ends() {
        let inviter = n("/alice/member/laptop");
        let fake = Arc::new(FakeMarks::default());
        let marks: Arc<dyn Marks> = fake.clone();

        let transit = carry_introduction(&marks, &inviter).await.expect("carried");
        let prefixes = ndn_pair_code::introduction_prefixes(&inviter);
        assert_eq!(transit.held, prefixes);
        assert_eq!(
            fake.asked(),
            prefixes
                .iter()
                .map(|p| (p.clone(), true))
                .collect::<Vec<_>>(),
            "exactly the two introduction prefixes of the inviter are marked, and nothing else \
             of it"
        );

        transit.end().await;
        let mut taken_back = fake.asked();
        taken_back.drain(..2);
        assert_eq!(
            taken_back,
            prefixes
                .iter()
                .map(|p| (p.clone(), false))
                .collect::<Vec<_>>(),
            "every mark is taken back"
        );
    }

    /// A prefix the daemon refuses leaves nothing carried: the one it took
    /// is taken back, and the refusal's words are the error.
    #[tokio::test]
    async fn a_refused_prefix_leaves_no_mark_behind() {
        let inviter = n("/alice/member/laptop");
        let [intro, hint] = ndn_pair_code::introduction_prefixes(&inviter);
        let fake = Arc::new(FakeMarks {
            refuse: Some(hint.clone()),
            ..FakeMarks::default()
        });
        let marks: Arc<dyn Marks> = fake.clone();

        let why = carry_introduction(&marks, &inviter)
            .await
            .map(|_| ())
            .expect_err("the daemon refused one");
        assert!(why.contains(&hint.to_string()), "{why}");
        assert_eq!(fake.asked(), vec![(intro.clone(), true), (intro, false)]);
    }

    /// The marks are held while the join runs, whatever it answers, and taken
    /// back when it returns: what the daemon sees is exactly the inviter's
    /// two prefixes for the length of the join.
    #[tokio::test]
    async fn the_marks_are_held_for_the_length_of_the_join() {
        let inviter = n("/alice/member/laptop");
        let prefixes = ndn_pair_code::introduction_prefixes(&inviter);
        let fake = Arc::new(FakeMarks::default());
        let marks: Arc<dyn Marks> = fake.clone();

        let seen = carrying_introduction(&marks, &inviter, async { fake.asked() })
            .await
            .expect("carried");
        assert_eq!(
            seen,
            prefixes
                .iter()
                .map(|p| (p.clone(), true))
                .collect::<Vec<_>>(),
            "the join runs with both prefixes carried"
        );
        assert_eq!(fake.asked().len(), 4, "and they are taken back after it");

        let refused = Arc::new(FakeMarks {
            refuse: Some(prefixes[0].clone()),
            ..FakeMarks::default()
        });
        let marks: Arc<dyn Marks> = refused.clone();
        let joined = carrying_introduction(&marks, &inviter, async { 1 }).await;
        assert!(
            joined.is_err(),
            "a join is not started when the daemon refuses its marks"
        );
        assert!(refused.asked().is_empty());
    }

    /// A join that is dropped (cancelled) before it ended takes its marks
    /// back from the runtime: none outlives it but with a host that ends.
    #[tokio::test]
    async fn a_cancelled_join_takes_its_marks_back() {
        let inviter = n("/alice/member/laptop");
        let fake = Arc::new(FakeMarks::default());
        let marks: Arc<dyn Marks> = fake.clone();
        let cancelled = tokio::time::timeout(
            Duration::from_millis(50),
            carrying_introduction(&marks, &inviter, std::future::pending::<()>()),
        )
        .await;
        assert!(cancelled.is_err(), "the join never ends: it timed out");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while fake.asked().iter().filter(|(_, carry)| !carry).count() != 2 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the marks were not taken back: {:?}",
                fake.asked()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A cancel that lands while the second mark is in flight — the daemon
    /// has the request and may have taken the mark — takes both back: the
    /// prefix being asked for is held before the await, not after it.
    #[tokio::test]
    async fn a_cancel_while_the_second_mark_is_in_flight_leaves_no_mark() {
        let inviter = n("/alice/member/laptop");
        let [intro, hint] = ndn_pair_code::introduction_prefixes(&inviter);
        let fake = Arc::new(FakeMarks::stalling(&hint, true));
        let marks: Arc<dyn Marks> = fake.clone();
        let cancelled = tokio::time::timeout(
            Duration::from_millis(50),
            carrying_introduction(&marks, &inviter, std::future::pending::<()>()),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "the second mark never answers: it timed out"
        );
        fake.released_eventually(&[intro, hint]).await;
    }

    /// A cancel that lands while `end` waits for the daemon's answer to the
    /// first release takes back the second too: every prefix not yet
    /// released is still in `held` at each await.
    #[tokio::test]
    async fn a_cancel_while_ending_leaves_no_mark() {
        let inviter = n("/alice/member/laptop");
        let [intro, hint] = ndn_pair_code::introduction_prefixes(&inviter);
        let fake = Arc::new(FakeMarks::stalling(&intro, false));
        let marks: Arc<dyn Marks> = fake.clone();
        let transit = carry_introduction(&marks, &inviter).await.expect("carried");
        let cancelled = tokio::time::timeout(Duration::from_millis(50), transit.end()).await;
        assert!(
            cancelled.is_err(),
            "the first release never answers: it timed out"
        );
        fake.released_eventually(&[intro, hint]).await;
    }

    /// A space this device follows is a space of another owner: its group is
    /// `<owner>/32=sync/<rest>`, never the owner's namespace or whole group
    /// (`<owner>/32=sync` would have the relays route every space of the
    /// owner), and a space of the device's own namespace is no following.
    #[test]
    fn only_a_space_of_another_owner_is_followed_by_its_own_group() {
        let own = n("/bob");
        let doc = n("/alice/32=data/doc");
        assert_eq!(
            followed_group(&own, &doc),
            Some(n("/alice/32=sync/doc")),
            "the space's own group"
        );
        assert_eq!(
            followed_group(&own, &n("/alice/32=data/proj/plan")),
            Some(n("/alice/32=sync/proj/plan"))
        );
        assert_eq!(followed_group(&own, &n("/bob/32=data/mine")), None);
        assert_eq!(followed_group(&own, &n("/alice")), None, "no space");
        assert_eq!(followed_group(&own, &n("/alice/32=data")), None);
    }

    /// What the daemon is asked is exactly the groups of the spaces followed:
    /// each marked once however often the spaces are given, none for a space
    /// of the device's own namespace, a mark taken back when the space is no
    /// longer followed, and a refusal comes back as the daemon's words with
    /// nothing else marked, to be tried again by the next call.
    #[tokio::test]
    async fn the_daemon_is_told_the_groups_of_the_spaces_followed_and_no_more() {
        let (doc, chat) = (n("/alice/32=data/doc"), n("/alice/32=data/chat"));
        let mine = n("/bob/32=data/mine");
        let fake = Arc::new(FakeMarks::default());
        let follows = FollowedGroups::new(fake.clone(), n("/bob"));

        follows
            .sync([doc.clone(), mine.clone(), doc.clone()])
            .await
            .expect("marked");
        assert_eq!(fake.asked(), [(n("/alice/32=sync/doc"), true)]);
        follows.sync([doc.clone(), mine.clone()]).await.unwrap();
        assert_eq!(
            fake.asked().len(),
            1,
            "the same set asks the daemon nothing"
        );

        follows.sync([chat.clone(), mine.clone()]).await.unwrap();
        let asked = fake.asked();
        assert!(
            asked.contains(&(n("/alice/32=sync/chat"), true)),
            "{asked:?}"
        );
        assert!(
            asked.contains(&(n("/alice/32=sync/doc"), false)),
            "{asked:?}"
        );
        assert!(
            asked.iter().all(|(name, _)| name.has_prefix(&n("/alice"))),
            "a group of the device's own namespace was marked: {asked:?}"
        );

        let refusing = Arc::new(FakeMarks {
            refuse: Some(n("/alice/32=sync/doc")),
            ..FakeMarks::default()
        });
        let follows = FollowedGroups::new(refusing.clone(), n("/bob"));
        let why = follows.sync([doc.clone()]).await.unwrap_err();
        assert!(why.contains("the daemon refused"), "{why}");
        assert!(refusing.asked().is_empty(), "nothing was marked");
        let follows = FollowedGroups::new(fake.clone(), n("/bob"));
        follows.sync(Vec::new()).await.unwrap();
        assert_eq!(fake.asked().len(), asked.len(), "no spaces, no marks");
    }
}
