//! `join-device` — one device of the `joined` scenario: a process that is a forwarder, its QUIC
//! links and the collections of its person, driven by lines on stdin, answered by one JSON object
//! per line on stdout.
//!
//! What it adds to its parts is what a service does for a person with collections (`ndn-join`'s
//! `Host`, `ndn-notice`'s `Contexts`): it takes a person in and keeps them in its PIB, follows
//! collections, has its forwarder carry persons it doesn't hold, and fetches trust contexts. The
//! forwarder validates what its links bring, by what the device trusts. Everything it knows lies
//! under its directory: the PIB of an `ndn-fwd init`, and a store each for versions, policies,
//! notices, codes and links.
//!
//! | verb | answer |
//! |---|---|
//! | `create <id>` | a new collection only its owner reads and writes: `{collection}` |
//! | `code <collection> [relay]` | a code that lets one person write in it: `{code}`; with `relay` it names the relay this person's trust context advertises, not an address |
//! | `join <code>` | `{collection, inviter}` |
//! | `write <collection> <text>` | a new sealed value: `{version}` |
//! | `read <collection>` | the values that count and open here: `{values: [{writer, text}]}` |
//! | `let-go <collection> <person>` | `{version}` |
//! | `state <collection>` | `{writers, removed}` as this device sees them |
//! | `links` | the devices linked now, and what each path is |
//! | `quit` | ends |
//!
//! An error says why and whether to ask again (`{"error": {"message", "retry"}}`).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::{
    Access, HeldPersonKeys, KeyAnswer, LocalOpener, Opened, PersonKeys, Sealed, ValidatorPersonKeys,
};
use ndn_app::{EngineAppExt, ServeGuard};
use ndn_cert::{CertError, ContextRefresh, LinkAdoption, client::CaExchange};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine};
use ndn_face_quic::{KeyFingerprint, LinkEndpoint, LinkKey, LinkKeySource, LinkTransportConfig};
use ndn_join::{Adoption, Anchor, Host, Joins, Line, Offer, Parts, Stranger};
use ndn_link::{
    ConfiguredEndpoints, DeviceMemory, DirectOptions, EngineFaces, HostCandidates, LinkHints,
    LinkSetup, LinkTrust, Links, MemoryOptions, PeerSpec, RelayOptions, RelayService, RelaySource,
    RelayUse,
};
use ndn_namespace::publish::{OwnCertificates, PublishedContexts};
use ndn_namespace::{ContextStore as _, PibContextStore};
use ndn_notice::{Contexts, Notices, group_of};
use ndn_object::{
    Draft, KIND_DATA_MIN, LocalLedger, Net, ObjectRoot, Objects, Oid, SHARED, Store, VersionName,
    key_digest,
};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name, NameComponent};
use ndn_pair_code::{LinkHint, introduction_prefixes};
use ndn_policy::{
    ContextRevocations, CutBound, MarkRevocations, Policy, PolicyBody, PolicyId, ValidatorTrust,
    Verdict,
};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
use ndn_security::{
    Certificate, EncKeys, FilePib, KeyRole, Keyring, MemorySuspectStore, SecurityManager, Signer,
    SuspectMarks, SuspectStore, TrustError, Validator,
};
use ndn_signer::{BoxFuture, LocalSigner, PacketSigner, StreamKey, StreamLedger};
use ndn_surface::{Departure, Entry, Grant};
use ndn_sync::{DataStore, store::BackendStore};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Longest certificate chain the validator walks (device → CA → root).
const MAX_CHAIN: usize = 5;
/// How long one ask over the network waits for its answer.
const ASK_FOR: Duration = Duration::from_secs(4);

type Fail = Box<dyn std::error::Error + Send + Sync>;

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn keyword(word: &str) -> NameComponent {
    NameComponent::keyword(Bytes::copy_from_slice(word.as_bytes()))
}

/// Why this host doesn't do what it is asked.
fn no(next: NextStep, why: impl std::fmt::Display) -> Refused {
    Refused {
        reason: Reason::new(next, 255),
        why: why.to_string(),
        retry_after_ms: None,
    }
}

struct Relay {
    key: KeyFingerprint,
    device: Name,
    endpoint: String,
}

struct Args {
    device: Name,
    dir: PathBuf,
    bind: SocketAddr,
    listen: bool,
    relay: Option<Relay>,
}

fn args() -> Result<Args, String> {
    let (mut device, mut dir, mut bind, mut listen) = (None, None, None, false);
    let (mut relay_key, mut relay_device, mut relay_endpoint) = (None, None, None);
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or(format!("{arg} needs a value"));
        let bad = |e: &dyn std::fmt::Display| format!("{arg}: {e}");
        match arg.as_str() {
            "--device" => device = Some(value()?.parse().map_err(|e| bad(&e))?),
            "--dir" => dir = Some(PathBuf::from(value()?)),
            "--bind" => bind = Some(value()?.parse().map_err(|e| bad(&e))?),
            "--listen" => listen = true,
            "--relay-key" => {
                let hex = value()?;
                let key = KeyFingerprint::from_hex(&hex);
                relay_key = Some(key.ok_or_else(|| bad(&format!("{hex} is no fingerprint")))?);
            }
            "--relay-device" => relay_device = Some(value()?.parse().map_err(|e| bad(&e))?),
            "--relay-endpoint" => relay_endpoint = Some(value()?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let relay = match (relay_key, relay_device, relay_endpoint) {
        (Some(key), Some(device), Some(endpoint)) => Some(Relay {
            key,
            device,
            endpoint,
        }),
        (None, None, None) => None,
        _ => return Err("--relay-key, --relay-device and --relay-endpoint go together".into()),
    };
    Ok(Args {
        device: device.ok_or("--device is required")?,
        dir: dir.ok_or("--dir is required")?,
        bind: bind.ok_or("--bind is required")?,
        listen,
        relay,
    })
}

/// The device's key as `ndn-signer` takes it: the key store hands it out as a trait object.
struct DeviceKey(Arc<dyn Signer>);

impl Signer for DeviceKey {
    fn sig_type(&self) -> ndn_packet::SignatureType {
        self.0.sig_type()
    }
    fn key_name(&self) -> &Name {
        self.0.key_name()
    }
    fn cert_name(&self) -> Option<&Name> {
        self.0.cert_name()
    }
    fn public_key(&self) -> Option<Bytes> {
        self.0.public_key()
    }
    fn sign<'a>(&'a self, region: &'a [u8]) -> BoxFuture<'a, Result<Bytes, TrustError>> {
        self.0.sign(region)
    }
    fn sign_sync(&self, region: &[u8]) -> Result<Bytes, TrustError> {
        self.0.sign_sync(region)
    }
}

/// What the links show and judge by.
struct DeviceTrust {
    keyring: Arc<Keyring>,
    own_certs: Arc<OwnCertificates>,
    signing_key: Name,
}

impl LinkTrust for DeviceTrust {
    fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }
    fn own_chain(&self) -> Vec<Bytes> {
        self.own_certs.chain_of(&self.signing_key)
    }
    fn known_certificate(&self, name: &Name) -> Option<Certificate> {
        self.own_certs.certificate(name)
    }
    fn known_certificate_of_key(&self, _: &KeyFingerprint) -> Option<Certificate> {
        None
    }
}

/// The persons this device trusts, in memory and in its PIB, and what of them it fetches.
struct Persons {
    me: Weak<Persons>,
    engine: ForwarderEngine,
    keyring: Arc<Keyring>,
    pib: PathBuf,
    published: PublishedContexts,
    net: Net,
    /// Being adopted, and who may have their contexts.
    wanted: Mutex<Vec<(Name, Vec<Name>)>>,
}

/// A person's trust context as the device `holder` has it.
struct Copies<'a> {
    net: &'a Net,
    holder: Name,
    person: Name,
}

impl CaExchange for Copies<'_> {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let ask = Interest::decode(interest).map_err(|e| CertError::Transport(e.to_string()))?;
        let newest =
            self.person
                .clone()
                .append_component(NameComponent::keyword(Bytes::from_static(
                    TRUST_CONTEXT_KEYWORD,
                )));
        let last = ask.name.components().last();
        let by_name = last.is_some_and(|c| c.as_version().is_some());
        let of = if by_name { &*ask.name } else { &newest };
        let wire = self.net.fetch_held(&self.holder, of, None).await;
        let wire = wire.map_err(|e| CertError::Transport(e.why))?;
        let held = Data::decode(wire).map_err(|e| CertError::Transport(e.to_string()))?;
        if by_name {
            return Ok(held);
        }
        // Which version is the newest is asked under a name of its own; a digest signs the answer.
        let pointer = DataBuilder::new((*ask.name).clone(), &held.name.encode_to_tlv());
        Data::decode(pointer.sign_digest_sha256()).map_err(|e| CertError::Transport(e.to_string()))
    }
}

impl Persons {
    /// Keep an adoption in the PIB, give it to whoever asks, and have the forwarder carry the
    /// person's groups.
    fn keep(&self, a: &LinkAdoption) -> Result<(), String> {
        ndn_cert::persist_adoption(&self.pib, a).map_err(|e| e.to_string())?;
        for step in &a.earlier {
            self.published.publish(&step.context, &step.data);
        }
        self.published.publish(&a.context, &a.data);
        ndn_namespace::sync_group::carry(&self.engine, a.context.namespace());
        Ok(())
    }

    async fn take_in(&self, a: &Adoption) -> Result<(), String> {
        let mark = |m: &ndn_cert::OfflineMark| {
            let kept = ndn_cert::persist_offline_mark(&self.pib, m);
            kept.map(|_| ()).map_err(|e| e.to_string())
        };
        let taken = ndn_cert::adopt_introduced(&self.keyring, a.link(), a.lineage(), mark).await;
        self.keep(&taken.map_err(|e| e.to_string())?)
    }

    /// Adopt `person` from the copies the devices named meanwhile hold, until it is done.
    async fn adopt(self: Arc<Self>, person: Name) {
        while self.keyring.held(&person).is_none() {
            let sources = {
                let wanted = locked(&self.wanted);
                let of = wanted.iter().find(|(p, _)| *p == person);
                of.map_or_else(Vec::new, |(_, s)| s.clone())
            };
            for holder in sources {
                let mut from = Copies {
                    net: &self.net,
                    holder,
                    person: person.clone(),
                };
                let got = ndn_cert::adopt_by_name(&self.keyring, None, &mut from, &person, None);
                let kept = match got.await {
                    Ok(a) => self.keep(&a),
                    Err(e) => Err(e.to_string()),
                };
                match kept {
                    Ok(()) => break,
                    Err(why) => tracing::info!(%person, why, "not adopted from a copy"),
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        locked(&self.wanted).retain(|(p, _)| *p != person);
    }

    /// The version of `person`'s context the network has now, which is held from now on. Whoever
    /// has the root's key makes the versions, so the one held there is the newest.
    async fn refresh(&self, person: &Name) -> Result<u64, String> {
        if let Some(held) = self.keyring.held(person)
            && PibContextStore::new(&self.pib).holds_root_key(&held)
        {
            return Ok(held.version());
        }
        let (engine, own) = (&self.engine, Some(self.published.face()));
        let got = ndn_identity::refresh_context_via_engine(engine, &self.keyring, person, own);
        match got.await.map_err(|e| e.to_string())? {
            ContextRefresh::Current { version } => Ok(version),
            ContextRefresh::UpstreamOlder { offered, .. } => Ok(offered),
            ContextRefresh::Updated(u) => {
                ndn_cert::persist_context(&self.pib, &u.context, &u.data)
                    .map_err(|e| e.to_string())?;
                self.published.publish(&u.context, &u.data);
                Ok(u.context.version())
            }
        }
    }
}

impl Contexts for Persons {
    fn want(&self, name: &Name, sources: Vec<Name>) {
        let c = name.components();
        let at = c.iter().position(|x| x.value[..] == *TRUST_CONTEXT_KEYWORD);
        let (Some(at), Some(me)) = (at, self.me.upgrade()) else {
            return;
        };
        let person = Name::from_components(c[..at].iter().cloned());
        if self.keyring.held(&person).is_some() {
            return;
        }
        let mut wanted = locked(&self.wanted);
        if let Some((_, s)) = wanted.iter_mut().find(|(p, _)| *p == person) {
            *s = sources;
            return;
        }
        wanted.push((person.clone(), sources));
        tokio::spawn(me.adopt(person));
    }

    fn held(&self, person: &Name) -> Vec<Bytes> {
        let stored = ndn_cert::read_stored_versions(&self.pib, person).unwrap_or_default();
        let whole = stored.into_iter().filter_map(|(_, r)| r.ok());
        whole.map(|(_, data)| data.raw().clone()).collect()
    }
}

/// What the codes and joins ask of this service.
struct Service {
    person: Name,
    persons: Arc<Persons>,
    links: Arc<Links>,
    hints: LinkHints,
    /// The next code names the relay.
    by_relay: AtomicBool,
    objects: Arc<Objects>,
    policy: Arc<Policy>,
    access: Arc<Access>,
    keys: Arc<dyn PersonKeys>,
    notices: OnceLock<Weak<Notices>>,
    carried: Mutex<BTreeSet<Name>>,
    /// Whose introduction the forwarder carries, and the key that answered at their address.
    reached: Mutex<Vec<(Name, Option<[u8; 32]>)>>,
    followed: Mutex<BTreeSet<Name>>,
}

impl Service {
    /// Mark `p`'s group on the forwarder, tell the relays of it, and follow it.
    async fn join_group(&self, p: &PolicyId) -> Result<Arc<Notices>, Refused> {
        ndn_namespace::sync_group::carry(&self.persons.engine, &p.owner);
        let groups = {
            let mut followed = locked(&self.followed);
            followed.insert(group_of(p));
            followed.clone()
        };
        (self.links.set_followed_groups(groups)).map_err(|e| no(NextStep::FixLocal, e))?;
        let notices = self.notices.get().and_then(Weak::upgrade);
        let notices = notices.ok_or_else(|| no(NextStep::RetryLater, "the device stops"))?;
        notices.join(p).await?;
        Ok(notices)
    }

    /// The certificate of `person`'s encryption key, fetched by its name.
    async fn fetch_certificate(&self, want: &[Name]) -> Result<(), Refused> {
        for name in want {
            let ask = InterestBuilder::new(name.clone())
                .can_be_prefix()
                .lifetime(ASK_FOR);
            let cancel = CancellationToken::new();
            let mut consumer = self.persons.engine.app_consumer(cancel.child_token());
            let got = consumer.fetch_with(ask).await;
            let got = got.map_err(|e| no(NextStep::RetryLater, format!("{name}: {e}")))?;
            self.objects.store().insert(got.raw().clone())?;
            cancel.cancel();
        }
        Ok(())
    }
}

impl Host for Service {
    fn anchor(&self) -> Option<Anchor> {
        let mut own = self.persons.held(&self.person);
        let context = own.pop()?;
        let versions: Vec<Data> = (own.iter().chain([&context]))
            .map(|w| Data::decode(w.clone()).ok())
            .collect::<Option<_>>()?;
        let mut lineage: Vec<Bytes> = ndn_cert::shortest_lineage(&versions)
            .iter()
            .map(|d| d.raw().clone())
            .collect();
        if ndn_security::self_certifying::self_certifying_digest(&self.person) == Ok(None) {
            lineage.clear();
        }
        Some(Anchor { context, lineage })
    }

    fn adopt<'a>(&'a self, a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let taken = self.persons.take_in(a).await;
            taken.map_err(|why| no(NextStep::FixRequest, why))
        })
    }

    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let (policy, access) = (self.policy.fetching(), self.policy.fetching());
            let version = self.persons.refresh(person).await;
            let version = version.map_err(|why| no(NextStep::RetryLater, why))?;
            if let KeyAnswer::Unproven(want) = self.keys.current(person).await {
                self.fetch_certificate(&want).await?;
            }
            self.policy.refresh().await?;
            self.policy.refreshed(person, &policy, version);
            self.access.refreshed(person, &access, version);
            Ok(())
        })
    }

    /// This program has nobody to ask whether somebody is to be believed by another root key.
    fn line_of<'a>(&'a self, _: &'a Stranger) -> BoxFuture<'a, Result<Line, Refused>> {
        Box::pin(async { Err(no(NextStep::RetryLater, "this program reads no other line")) })
    }

    fn ask_about(&self, _: &Stranger, _: &Line) {}

    fn follow<'a>(
        &'a self,
        p: &'a PolicyId,
        want: &'a [Name],
        by: &'a Name,
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            self.join_group(p).await?.want_from(p, want, by);
            Ok(())
        })
    }

    fn carry(&self, persons: &BTreeSet<Name>) {
        let transit = self.persons.engine.transit();
        let mut now = locked(&self.carried);
        for new in persons.difference(&now) {
            transit.add(new, || ());
        }
        for gone in now.difference(persons) {
            transit.remove(gone, || ());
        }
        now.clone_from(persons);
    }

    fn addresses(&self) -> Option<LinkHint> {
        let by_relay = self.by_relay.load(Ordering::Relaxed);
        (!by_relay).then(|| self.hints.hint())?
    }

    fn reach<'a>(
        &'a self,
        inviter: &'a Name,
        at: Option<SocketAddr>,
        within: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            for prefix in introduction_prefixes(inviter) {
                self.persons.engine.transit().add(&prefix, || ());
            }
            locked(&self.reached).push((inviter.clone(), None));
            if let Some(at) = at {
                let key = self.hints.dial_first(inviter, at, within).await?;
                locked(&self.reached).push((inviter.clone(), Some(key)));
                for prefix in introduction_prefixes(inviter) {
                    self.persons.engine.transit().add(&prefix, || ());
                }
            }
            Ok(())
        })
    }

    fn release(&self, inviter: &Name) {
        let (ended, rest) = std::mem::take(&mut *locked(&self.reached))
            .into_iter()
            .partition::<Vec<_>, _>(|(d, _)| d == inviter);
        *locked(&self.reached) = rest;
        for (_, key) in ended {
            for prefix in introduction_prefixes(inviter) {
                self.persons.engine.transit().remove(&prefix, || ());
            }
            if let Some(key) = key {
                let candidates = Vec::new();
                self.hints.undial(&LinkHint { key, candidates }, inviter);
            }
        }
    }

    fn grant(&self, g: &Grant) {
        self.hints.collection_entry(&Entry::Grant(g.clone()));
    }
    fn revoke_grant(&self, key: &[u8; 32], folder: &Name) {
        let (key, folder) = (*key, folder.clone());
        self.hints.collection_entry(&Entry::Revoke { key, folder });
    }
    fn departure(&self, d: &Departure) {
        self.hints.collection_entry(&Entry::Departure(d.clone()));
    }
}

/// The certificate Data the PIB stores: those of each key and of each CA, and those of the issuers
/// kept beside it.
fn stored_certificates(pib: &FilePib) -> Vec<Bytes> {
    use ndn_cert::namespace::{CA_CERT_FILE, CA_DIR, DEVICE_CERT_FILE};
    let keys = pib.list_keys().unwrap_or_default();
    let mut certs: Vec<Bytes> = (keys.iter())
        .flat_map(|key| pib.valid_cert_wires(key).unwrap_or_default())
        .collect();
    let legacy = pib.root().join(CA_DIR);
    let below = std::fs::read_dir(&legacy).into_iter().flatten();
    let below = below.filter_map(|e| e.ok().map(|e| e.path()));
    let dirs: Vec<PathBuf> = below.chain([legacy.clone()]).collect();
    for dir in dirs {
        for file in [CA_CERT_FILE, DEVICE_CERT_FILE] {
            certs.extend(std::fs::read(dir.join(file)).ok().map(Bytes::from));
        }
    }
    certs.extend(ndn_cert::issuers::stored_issuer_certs(pib.root()));
    certs
}

struct Device {
    person: Name,
    digest: [u8; 32],
    /// Differs at each start, so that no stream is written by two runs.
    run: [u8; 16],
    host: Arc<Service>,
    links: Arc<Links>,
    objects: Arc<Objects>,
    policy: Arc<Policy>,
    access: Arc<Access>,
    notices: Arc<Notices>,
    joins: Arc<Joins>,
    cancel: CancellationToken,
    _serving: (ndn_app::Node, Vec<ServeGuard>),
}

fn failed(what: &'static str) -> impl Fn(Refused) -> Fail {
    move |e| format!("{what}: {}", e.why).into()
}

async fn start(a: &Args) -> Result<Device, Fail> {
    // The testbed's PIBs keep their keys in files: no keeper.
    let pib = FilePib::open(a.dir.join("pib"), None)?;
    let keys = SecurityManager::from_pib(&pib, &a.device)?;
    let keyring = Arc::clone(keys.keyring());
    ndn_cert::load_persisted_contexts(pib.root(), &keyring)?;
    let own = keyring.context_for(&a.device);
    let person = own.namespace().clone();
    let signer = keys.identity_signer(&a.device)?;
    let signing_key = signer.key_name().clone();
    let raw = signer
        .public_key()
        .ok_or("the device's key is no Ed25519")?;
    let raw: [u8; 32] = raw[..].try_into()?;

    let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
    let certs = keys.cert_cache_arc();
    let validator = Arc::new(Validator::with_keyring(
        Arc::clone(&keyring),
        Arc::clone(&certs),
        None,
        MAX_CHAIN,
    ));
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .validator(Arc::clone(&validator))
        .build()
        .await?;
    shutdown.detach();
    ndn_app::install_engine_cert_fetcher(&engine, cancel.child_token());
    let held = keyring.contexts();
    for context in held.iter().filter(|c| !c.namespace().is_empty()) {
        ndn_namespace::sync_group::carry(&engine, context.namespace());
    }

    let disk = |what: &str| -> Result<Arc<dyn DataStore>, Fail> {
        Ok(Arc::new(BackendStore::open_fjall(a.dir.join(what))?))
    };
    let store = Store::open(disk("objects")?)?;
    // The certificate of this person's encryption key, which others wrap keys to.
    let mut served = stored_certificates(&pib);
    for key in own.keys_with_role(KeyRole::PERSON_ENCRYPTION) {
        let cert = ndn_namespace::root::enc::certificate(pib.root(), &person, key)?;
        let cert = cert.ok_or_else(|| format!("{key} has no certificate in the PIB"))?;
        store.insert(cert.raw().clone())?;
        served.push(cert.raw().clone());
    }
    let own_certs = OwnCertificates::spawn(
        &engine,
        served,
        std::slice::from_ref(&signing_key),
        &keyring,
        cancel.child_token(),
        &tasks,
    );
    let contexts = PibContextStore::new(pib.root());
    let (face, publisher) = ndn_namespace::publish::prepare(&contexts, engine.faces().alloc_id());
    engine.add_face(face, cancel.child_token());
    let published = publisher.spawn(&engine, cancel.child_token(), &tasks);

    let link_key: Arc<dyn LinkKeySource> = Arc::new(LinkKey::from_signer(Arc::clone(&signer))?);
    let transport = LinkTransportConfig::default();
    let socket = LinkEndpoint::bind(a.bind, Arc::clone(&link_key), &transport, a.listen)?;
    let peers = a.relay.iter().map(|relay| PeerSpec {
        label: relay.device.to_string(),
        key: Some(relay.key),
        device: Some(relay.device.clone()),
        endpoints: vec![relay.endpoint.clone()],
        relay_use: Some(RelayUse {
            source: RelaySource::User,
            preference: 0,
        }),
        ..PeerSpec::default()
    });
    let links = Links::start(
        LinkSetup {
            peers: peers.collect(),
            key: link_key,
            trust: Arc::new(DeviceTrust {
                keyring: Arc::clone(&keyring),
                own_certs,
                signing_key: signing_key.clone(),
            }),
            faces: Arc::new(EngineFaces(engine.clone())),
            paths: Arc::new(ConfiguredEndpoints),
            candidates: vec![Arc::new(HostCandidates {
                include_local: false,
            })],
            socket: Some(Arc::new(socket)),
            transport,
            relays: RelayOptions::default(),
            service: RelayService::default(),
            // What isn't linked goes through the relay.
            direct: DirectOptions {
                membership: false,
                ..DirectOptions::default()
            },
            reliability: Default::default(),
        },
        cancel.child_token(),
        &tasks,
    );
    let hints = LinkHints::new(Arc::clone(&links));
    // Links dialled again carry nothing until the joins are served.
    hints.expect_joins();
    links.remember(DeviceMemory::new(disk("links")?), MemoryOptions::default());

    let packets: Arc<dyn PacketSigner> = Arc::new(LocalSigner::new(Arc::new(DeviceKey(signer))));
    let suspects: Arc<dyn SuspectStore> = Arc::new(MemorySuspectStore::new());
    let marks = SuspectMarks::open(suspects, vec![person.clone()], clock)?;
    validator
        .attach_suspect_marks(Arc::clone(&marks))
        .map_err(|_| "the validator has suspect marks already")?;
    let ledger = Arc::new(LocalLedger::open(store, &[raw])?);
    let objects = Objects::open_unreplayed(ledger, person.clone(), Arc::clone(&packets), raw)?;
    let objects = Arc::new(objects);
    let policy = Policy::open(
        Arc::clone(&objects),
        disk("policies")?,
        Arc::new(ValidatorTrust::new(
            Arc::clone(&validator),
            signing_key.clone(),
            clock,
        )),
        vec![
            Arc::new(MarkRevocations::new(
                marks,
                Arc::clone(&keyring),
                Arc::clone(&objects),
            )),
            Arc::new(ContextRevocations::new(Arc::clone(&keyring))),
        ],
    );
    let policy = Arc::new(policy.await.map_err(failed("the policies"))?);
    let person_keys: Arc<dyn PersonKeys> = Arc::new(ValidatorPersonKeys::new(
        Arc::clone(&validator),
        Arc::clone(&objects),
        clock,
    ));
    let held = HeldPersonKeys::new(
        Arc::new(EncKeys::open(Arc::new(pib.clone()))),
        Arc::clone(&keyring),
        person.clone(),
        signing_key,
    );
    let opener = LocalOpener::new(Arc::clone(&policy), Arc::clone(&objects), Arc::new(held));
    let access = Access::open(
        Arc::clone(&policy),
        Arc::clone(&objects),
        Arc::clone(&packets),
        Arc::clone(&person_keys),
        Arc::new(opener),
        *b"join-device list",
    );
    let access = Arc::new(access);

    let net = || Net::new(engine.app_node(cancel.child_token()), ASK_FOR);
    let persons = Arc::new_cyclic(|me| Persons {
        me: me.clone(),
        engine: engine.clone(),
        keyring: Arc::clone(&keyring),
        pib: pib.root().to_owned(),
        published,
        net: net(),
        wanted: Mutex::default(),
    });
    let notices = Notices::open(
        Arc::clone(&policy),
        Arc::clone(&objects),
        Arc::clone(&packets),
        Arc::clone(&validator),
        net(),
        engine.app_face(cancel.child_token()).connection,
        disk("notices")?,
        Arc::clone(&persons) as Arc<dyn Contexts>,
        a.device.clone(),
        ndn_notice::Config::default(),
    );
    let notices = notices.await.map_err(failed("the notices"))?;
    let host = Arc::new(Service {
        person: person.clone(),
        persons,
        links: Arc::clone(&links),
        hints: hints.clone(),
        by_relay: AtomicBool::new(false),
        objects: Arc::clone(&objects),
        policy: Arc::clone(&policy),
        access: Arc::clone(&access),
        keys: Arc::clone(&person_keys),
        notices: OnceLock::from(Arc::downgrade(&notices)),
        carried: Mutex::default(),
        reached: Mutex::default(),
        followed: Mutex::default(),
    });
    let serving = serve(&engine, &cancel, &a.device, &person, &objects, &notices).await?;
    let parts = Parts {
        policy: Arc::clone(&policy),
        access: Arc::clone(&access),
        objects: Arc::clone(&objects),
        signer: packets,
        notices: Arc::clone(&notices),
        validator,
        keys: person_keys,
        app: Arc::new(engine.app_node(cancel.child_token())),
        records: disk("joins")?,
        host: Arc::clone(&host) as Arc<dyn Host>,
        device: a.device.clone(),
        clock,
    };
    let joins = Joins::open(parts, ndn_join::Config::default()).await;
    let joins = joins.map_err(failed("the codes and joins"))?;
    hints.serve_collections(Arc::new(joins.surface()));
    // What it had before it stopped.
    let joined = joins.joined().into_iter().map(|j| j.joined.collection);
    for p in policy.policies().into_iter().chain(joined) {
        host.join_group(&p).await.map_err(failed("a collection"))?;
    }
    let mut run = [0; 16];
    run[..8].copy_from_slice(&clock().to_be_bytes());
    Ok(Device {
        person,
        digest: key_digest(&raw),
        run,
        host,
        links,
        objects,
        policy,
        access,
        notices,
        joins,
        cancel,
        _serving: serving,
    })
}

/// Answer for what lies in the store of this person's, and for the copies and notices.
async fn serve(
    engine: &ForwarderEngine,
    cancel: &CancellationToken,
    device: &Name,
    person: &Name,
    objects: &Arc<Objects>,
    notices: &Arc<Notices>,
) -> Result<(ndn_app::Node, Vec<ServeGuard>), Fail> {
    let node = engine.app_node(cancel.child_token());
    let mut guards = Vec::new();
    for word in ["obj", "pol", "acl", "key"] {
        let store = objects.store().clone();
        let prefix = person.clone().append_component(keyword(word));
        let guard = node.serve(prefix, move |i, reply| {
            let wire = store.fetch(&i.name).ok().flatten();
            async move {
                let _ = match wire {
                    Some(w) => reply.respond_bytes(w).await,
                    None => reply.nack(ndn_packet::NackReason::NoRoute).await,
                };
            }
        });
        guards.push(guard.await?);
    }
    for word in ["ntc", "held"] {
        let notices = Arc::downgrade(notices);
        let prefix = device.clone().append_component(keyword(word));
        let guard = node.serve(prefix, move |i, reply| {
            let wire = notices.upgrade().and_then(|n| n.answer(&i));
            async move {
                if let Some(w) = wire {
                    let _ = reply.respond_bytes(w).await;
                }
            }
        });
        guards.push(guard.await?);
    }
    Ok((node, guards))
}

impl Device {
    /// The collection the harness knows by its folder's name.
    fn collection(&self, folder: &str) -> Result<PolicyId, Refused> {
        let all = self.policy.policies();
        let of = all.into_iter().find(|p| p.prefix().to_string() == folder);
        of.ok_or_else(|| no(NextStep::RetryLater, format!("{folder} isn't here")))
    }

    async fn claim(&self, pid: &Name) -> Result<ndn_signer::Claim, Refused> {
        self.objects
            .ledger()
            .claim(self.digest, pid, self.run)
            .await
    }

    async fn create(&self, id: &str) -> Result<serde_json::Value, Refused> {
        let oid = Oid {
            root: ObjectRoot::derived(&self.person, id.as_bytes()),
            readable: vec![NameComponent::generic(Bytes::from_static(SHARED))],
        };
        let claim = self.claim(&oid.pid()).await?;
        let body = PolicyBody {
            scope: vec![Name::root()],
            ..PolicyBody::default()
        };
        let p = self.policy.create(&claim, oid, body).await?;
        self.host.join_group(&p).await?;
        self.access.create_list(&p, Vec::new()).await?;
        Ok(json!({"collection": p.prefix().to_string()}))
    }

    /// A head of `p` that lists this person as a writer. While a version between two is on its
    /// way, an older one that doesn't is a head too.
    async fn writes_under(&self, p: &PolicyId) -> Result<VersionName, Refused> {
        for h in self.policy.policy_heads(p).await? {
            let writes = self.policy.body(&h).await?.writers.contains(&self.person);
            if writes || self.person == p.owner {
                return Ok(h);
            }
        }
        Err(no(
            NextStep::RetryLater,
            "no version here lets this person write",
        ))
    }

    async fn write(&self, p: &PolicyId, text: &str) -> Result<serde_json::Value, Refused> {
        let head = self.writes_under(p).await?;
        let claim = self.claim(&p.pid).await?;
        let root = self.objects.reserve_sealed_root()?;
        let value = match self.access.seal(&head, root, text.as_bytes()).await? {
            Sealed::Value(v) => v,
            Sealed::Unproven { want } => {
                self.notices.want(p, &want);
                return Err(no(NextStep::RetryLater, format!("wants {want:?} first")));
            }
        };
        let v = self.objects.put(Draft {
            oid: Some(Oid {
                root,
                readable: Vec::new(),
            }),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(head),
            claim,
            value,
            path: None,
        });
        Ok(json!({"version": v.await?.name().to_string()}))
    }

    async fn read(&self, p: &PolicyId) -> Result<serde_json::Value, Refused> {
        self.policy.refresh().await?;
        let mut values = Vec::new();
        for (v, by) in self.policy.versions(p, None) {
            if v.keyword() != b"obj" || self.policy.judge(&v).await != Verdict::Valid {
                continue;
            }
            // One whose key isn't here yet is read the next time.
            if let Ok(Opened::Value(text)) = self.access.open_value(&v).await {
                values.push(json!({
                    "writer": by.person.to_string(),
                    "text": String::from_utf8_lossy(&text),
                }));
            }
        }
        Ok(json!({"values": values}))
    }

    async fn let_go(&self, p: &PolicyId, person: &Name) -> Result<serde_json::Value, Refused> {
        // What they wrote stays; a stream nobody has makes the bound one also where they wrote
        // nothing.
        let nobody = StreamKey {
            key_digest: [0; 32],
            pid: p.pid.clone(),
            lane: 0,
        };
        let written = self.policy.positions(p, person).into_iter();
        let bound = CutBound {
            held_before_ms: None,
            upto: written.chain([(nobody, 0)]).collect(),
        };
        self.host.refresh(&self.person).await?;
        let gone = self.access.let_go(p, person, bound, &[]).await?;
        Ok(json!({"version": gone.policy().name().to_string()}))
    }

    fn links(&self) -> serde_json::Value {
        let report = self.links.report();
        let links = report.links.iter().map(|l| {
            json!({
                "device": l.device.as_ref().map(ToString::to_string),
                "linked": !l.paths.is_empty(),
            })
        });
        json!({"links": links.collect::<Vec<_>>()})
    }

    async fn run(&self, line: &str) -> Result<serde_json::Value, Refused> {
        let bad = |why: &str| no(NextStep::FixRequest, format!("{why}: {line}"));
        let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
        let (first, more) = rest.split_once(' ').unwrap_or((rest, ""));
        match verb {
            "create" => self.create(first).await,
            "code" => {
                let p = self.collection(first)?;
                (self.host.by_relay).store(more == "relay", Ordering::Relaxed);
                let code = self.joins.invite(&p, Offer::default()).await?;
                Ok(json!({"code": code.text.clone()}))
            }
            "join" => {
                let joined = self.joins.join(rest).await?;
                Ok(json!({
                    "collection": joined.collection.prefix().to_string(),
                    "inviter": joined.inviter.to_string(),
                }))
            }
            "write" => self.write(&self.collection(first)?, more).await,
            "read" => self.read(&self.collection(first)?).await,
            "let-go" => {
                let person = more.parse().map_err(|_| bad("no person"))?;
                self.let_go(&self.collection(first)?, &person).await
            }
            "state" => {
                let m = self.policy.members(&self.collection(first)?).await?;
                let of = |x: Vec<Name>| x.iter().map(ToString::to_string).collect::<Vec<_>>();
                Ok(json!({"writers": of(m.writers), "removed": of(m.removed)}))
            }
            "links" => Ok(self.links()),
            _ => Err(bad("unknown verb")),
        }
    }

    async fn stop(self) {
        let _ = self.joins.close().await;
        let _ = self.links.shutdown().await;
        let _ = self.notices.close().await;
        self.cancel.cancel();
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = args().unwrap_or_else(|e| {
        eprintln!("join-device: {e}");
        std::process::exit(2);
    });
    let device = start(&args).await.unwrap_or_else(|e| {
        eprintln!("join-device: {e}");
        std::process::exit(1);
    });
    let ready = json!({"ready": {
        "device": args.device.to_string(),
        "writer": device.person.to_string(),
        "link_key": device.links.report().key.map(|k| k.to_string()),
    }});
    println!("{ready}");
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim();
        if line == "quit" {
            break;
        }
        let verb = line.split(' ').next().unwrap_or_default();
        let answer = match device.run(line).await {
            Ok(ok) => json!({"verb": verb, "ok": ok}),
            Err(e) => json!({"verb": verb, "error": {
                "message": format!("{} {}: {}", e.reason.next().text(), e.reason.n(), e.why),
                "retry": e.reason.next() == NextStep::RetryLater,
            }}),
        };
        println!("{answer}");
    }
    device.stop().await;
}
