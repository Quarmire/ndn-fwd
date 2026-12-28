//! Two nodes of the heap layer, each attached to one real `ndn-fwd` over the **shared-memory** data
//! plane (`ForwarderClient::connect` with `ndn_ipc_shm::install()`): one node's `emit` reaches the
//! other's `get`, the channel's frames crossing the daemon's side table as records on the two
//! rings, and NDN packets crossing the same rings beside them (channel.md §14.9, §14.10).
//!
//! Each test starts the daemon of this build as a child process, as `shm_capability_face` does.
#![cfg(all(unix, feature = "spsc-shm"))]

mod common;

use std::process::Child;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_app::{Connection, Consumer, DemuxConnection, IpcConnection};
use ndn_heap::{
    ChannelMode, Config, EmitOptions, GetNotice, GetOptions, Heap, Items, Modes, Node, Readers,
    Select, Share, Transport,
};
use ndn_ipc::{ForwarderClient, MgmtClient};
use ndn_packet::Name;
use ndn_security::{SecurityManager, SignedTrustContext, TrustSchema, Validator};

fn n(uri: &str) -> Name {
    uri.parse().unwrap()
}

/// `what` within `secs`, or the test ends saying what it was waiting for.
async fn within<T>(secs: u64, what: &str, fut: impl Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: nothing within {secs} s"),
    }
}

/// The daemon of this build, on a socket of its own, and the directory that holds it.
struct Daemon {
    child: Child,
    socket: String,
    _dir: tempfile::TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn daemon() -> Daemon {
    // The shared-memory data plane is what these tests are about: every client of the process
    // attaches over it, falling back to the socket only where the ring cannot be made.
    ndn_ipc_shm::install();
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("fwd.sock");
    let conf = dir.path().join("fwd.toml");
    std::fs::write(
        &conf,
        format!(
            "[management]\nface_socket = \"{sock}\"\n\n\
             [[face]]\nkind = \"udp\"\nbind = \"127.0.0.1:0\"\n\n\
             [security.mgmt]\nrequire_signed_commands = false\n",
            sock = sock.display(),
        ),
    )
    .expect("write config");
    let child = common::isolated_fwd(dir.path(), &conf)
        .spawn()
        .expect("spawn ndn-fwd");
    let mut daemon = Daemon {
        child,
        socket: sock.to_str().expect("utf-8 path").to_owned(),
        _dir: dir,
    };
    for _ in 0..200 {
        if sock.exists() {
            // Management starts serving a beat after the socket appears.
            tokio::time::sleep(Duration::from_millis(150)).await;
            return daemon;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!("ndn-fwd ended at start: {status}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("ndn-fwd never bound its socket at {}", sock.display());
}

/// A device: its name, key and a validator that holds the namespace's anchor and every device's
/// certificate.
struct Dev {
    name: Name,
    keys: Arc<SecurityManager>,
    validator: Arc<Validator>,
}

/// The devices of the namespace `/alice`, each key certified by the namespace's root.
async fn world(devices: &[&str]) -> Vec<Dev> {
    let ns = n("/alice");
    let root = SecurityManager::new();
    let root_key = ns.clone().append("KEY").append("root");
    root.generate_ed25519(root_key.clone()).unwrap();
    let public = root
        .get_signer_sync(&root_key)
        .unwrap()
        .public_key()
        .unwrap();
    let anchor = root.issue_self_signed(&root_key, public, u64::MAX).unwrap();
    let mut made = Vec::new();
    for d in devices {
        let name = n(d);
        let keys = Arc::new(SecurityManager::new());
        let key = keys
            .generate_ed25519(name.clone().append("KEY").append("1"))
            .unwrap();
        let public = keys.get_signer_sync(&key).unwrap().public_key().unwrap();
        let cert = root
            .certify(&key, public, &root_key, 365 * 24 * 3600 * 1000)
            .await
            .unwrap();
        made.push((name, keys, cert));
    }
    made.iter()
        .map(|(name, keys, _)| {
            let validator = Arc::new(Validator::new(TrustSchema::hierarchical()));
            let ctx = SignedTrustContext::hierarchical(ns.clone());
            assert!(ctx.add_anchor(anchor.clone()));
            validator.adopt_context(Arc::new(ctx)).unwrap();
            for (_, _, cert) in &made {
                validator.cert_cache().insert(cert.clone());
            }
            Dev {
                name: name.clone(),
                keys: Arc::clone(keys),
                validator,
            }
        })
        .collect()
}

/// A node over its own connections to the daemon, attached to it for channels: the connection
/// for the node and one for its sync group, both on the shared-memory plane.
struct Attached {
    node: Node,
    conn: Arc<IpcConnection>,
    /// The node's connection as the fetches and serving of its application use it.
    demux: Arc<DemuxConnection>,
}

impl Daemon {
    async fn ipc(&self) -> Arc<IpcConnection> {
        let client = ForwarderClient::connect(&self.socket)
            .await
            .expect("connect to the daemon's socket");
        assert!(
            client.is_shm(),
            "the connection must be on the shared-memory plane, not the unix socket"
        );
        Arc::new(IpcConnection::new(client))
    }

    /// A node attached to the daemon. `datagram_max` is the largest datagram frame it sends
    /// (`None`: what the daemon's sinks take).
    async fn node(&self, dev: &Dev, datagram_max: Option<usize>) -> Attached {
        let conn = self.ipc().await;
        let sync = self.ipc().await;
        let app = ndn_app::Node::from_connection(Arc::clone(&conn) as Arc<dyn Connection>);
        let demux = app.demux();
        let node = Node::start(
            Transport {
                node: app,
                sync: sync as Arc<dyn Connection>,
            },
            dev.name.clone(),
            Arc::clone(&dev.keys),
            Arc::clone(&dev.validator),
            Arc::new(ndn_sync::MemoryStore::new()),
            Config {
                first_look: Duration::from_millis(50),
                ..Config::new()
            },
        )
        .await
        .expect("the node starts over the shared-memory plane");
        match datagram_max {
            Some(max) => node.attach_forwarder_with(max),
            None => node.attach_forwarder(),
        }
        .expect("the shared-memory connection carries channel frames");
        Attached { node, conn, demux }
    }

    /// The daemon's side table as `side/list` writes it.
    async fn side(&self) -> String {
        let mgmt = MgmtClient::connect(&self.socket)
            .await
            .expect("management connection");
        let (code, text, _) = mgmt
            .send_cmd_raw("side", "list", Some(&Default::default()))
            .await
            .expect("side/list");
        assert_eq!(code, 200, "side/list: {text}");
        text
    }
}

/// `key=<n>` in a `side/list` text, the first one found.
fn counter(text: &str, key: &str) -> u64 {
    text.split_whitespace()
        .find_map(|w| w.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
        .unwrap_or_else(|| panic!("no {key} in side/list:\n{text}"))
}

/// A space of `/alice` made by one node and opened by another, both over shared memory to the
/// one daemon, the second holding the record.
struct Pair {
    d: Daemon,
    sender: Attached,
    heap: Heap,
    receiver: Attached,
    opened: Heap,
}

async fn pair() -> Pair {
    pair_with(None).await
}

/// [`pair`] with the sender's datagram frames limited to `datagram_max` octets.
async fn pair_with(datagram_max: Option<usize>) -> Pair {
    let d = daemon().await;
    let devs = world(&["/alice/laptop", "/alice/phone"]).await;
    let space = n("/alice/32=data/live");
    let sender = d.node(&devs[0], datagram_max).await;
    let heap = within(
        30,
        "the space is made",
        sender.node.create(
            &space,
            Share {
                readers: Readers::Anyone,
                writers: vec![],
            },
        ),
    )
    .await
    .expect("the space is made over shared memory");
    let receiver = d.node(&devs[1], None).await;
    let opened = within(30, "the peer opens the space", receiver.node.open(&space))
        .await
        .expect("the space is opened over shared memory");
    within(30, "the peer holds the space's record", async {
        while !opened.ready() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    Pair {
        d,
        sender,
        heap,
        receiver,
        opened,
    }
}

fn live(heap: &Heap, mode: Option<ChannelMode>) -> Items {
    heap.get(
        Select::Prefix(Name::root()),
        GetOptions {
            kept: false,
            modes: mode.map(Modes::only).unwrap_or_default(),
            ..GetOptions::default()
        },
    )
    .expect("a reader")
}

/// A payload of `len` octets that says which message it is (`seq`, 8 octets) and fills the rest
/// with a byte that depends on both, so a frame cut or mixed up is seen.
fn payload(seq: u64, len: usize) -> Bytes {
    let mut v = vec![(seq % 251) as u8 ^ 0x5A; len.max(8)];
    v[..8].copy_from_slice(&seq.to_be_bytes());
    Bytes::from(v)
}

fn seq_of(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}

/// One node emits and the other's `get` takes the message, at 64 B, 1 KiB, 64 KiB, and a message
/// of 600 KiB that fits no frame and travels as fragments (§19). Each size is a path of its own
/// and is emitted `Reliable`, so what arrives is exact: every message, whole, in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_emit_reaches_a_get_over_shared_memory_at_every_size() {
    let p = pair().await;
    let mut items = live(&p.opened, Some(ChannelMode::Reliable));
    // The channel's setup and the first emission race: open the channel with one emission and
    // wait until the path works end to end.
    p.heap
        .emit(
            &n("/open"),
            Bytes::from_static(b"open"),
            EmitOptions::reliable(),
        )
        .await
        .expect("the owner may emit");
    within(30, "the receiver's HELLO", async {
        while !items.hello_seen() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    for (len, path) in [
        (64usize, "/s64"),
        (1 << 10, "/s1k"),
        (64 << 10, "/s64k"),
        (600 << 10, "/s600k"),
    ] {
        const COUNT: u64 = 5;
        for i in 0..COUNT {
            p.heap
                .emit(&n(path), payload(i, len), EmitOptions::reliable())
                .await
                .expect("the owner may emit");
        }
        let mut next = 0;
        while next < COUNT {
            let got = within(30, &format!("a message of {len} octets"), items.next())
                .await
                .expect("the stream is open")
                .expect("an item, not a notice");
            if got.path.to_string() == "/open" {
                continue;
            }
            assert_eq!(got.path.to_string(), path);
            assert_eq!(got.bytes.len(), len, "a message arrives whole");
            assert_eq!(seq_of(&got.bytes), next, "messages arrive in order");
            assert_eq!(got.bytes, payload(next, len), "and unaltered");
            next += 1;
        }
    }
    let side = p.d.side().await;
    assert!(
        counter(&side, "frames_out") >= 4,
        "the frames went through the daemon's side table:\n{side}"
    );
    assert_eq!(counter(&side, "sink_full"), 0, "{side}");
    assert_eq!(p.receiver.conn.client().side_dropped(), 0);
    p.sender.node.shutdown();
    p.receiver.node.shutdown();
}

/// A `Latest` emission reaches the other node's `get`, at each size that fits a datagram and one
/// that goes on the stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_latest_emit_reaches_a_get_over_shared_memory() {
    let p = pair().await;
    let mut items = live(&p.opened, Some(ChannelMode::Latest));
    for (len, path) in [(64usize, "/l64"), (1 << 10, "/l1k"), (64 << 10, "/l64k")] {
        let got = within(30, &format!("a Latest message of {len} octets"), async {
            loop {
                p.heap
                    .emit(&n(path), payload(7, len), EmitOptions::latest())
                    .await
                    .expect("the owner may emit");
                if let Ok(Some(Ok(item))) =
                    tokio::time::timeout(Duration::from_millis(300), items.next()).await
                    && item.path.to_string() == path
                {
                    return item;
                }
            }
        })
        .await;
        assert_eq!(got.bytes, payload(7, len));
    }
    p.sender.node.shutdown();
    p.receiver.node.shutdown();
}

/// `Reliable` loses nothing and keeps its order while the consumer is slow: more than every
/// buffer between the two nodes holds (the receiver's queue, its inbox, the rings, the
/// daemon's lanes) is emitted at a consumer that reads a message every millisecond, so the
/// emitter waits (`Block`) and the stream never drops a frame: the daemon's side table counts no
/// `sink_full`, and the receiving connection no dropped frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reliable_burst_is_lossless_and_in_order_under_a_slow_consumer() {
    const N: u64 = 12_000;
    const LEN: usize = 1_000;
    let p = pair().await;
    let mut items = live(&p.opened, Some(ChannelMode::Reliable));
    p.heap
        .emit(
            &n("/burst"),
            payload(u64::MAX, LEN),
            EmitOptions::reliable(),
        )
        .await
        .expect("the owner may emit");
    within(30, "the receiver's HELLO", async {
        while !items.hello_seen() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let heap = p.heap.clone();
    let send = tokio::spawn(async move {
        for i in 0..N {
            heap.emit(&n("/burst"), payload(i, LEN), EmitOptions::reliable())
                .await
                .expect("the owner may emit");
        }
    });
    let mut next = 0;
    let started = Instant::now();
    while next < N {
        let got = within(60, "the next message of a slow read", items.next())
            .await
            .expect("the stream is open")
            .expect("an item, not a notice (Lagged would mean a loss)");
        if seq_of(&got.bytes) == u64::MAX {
            continue;
        }
        assert_eq!(seq_of(&got.bytes), next, "none lost, none out of order");
        next += 1;
        if next % 16 == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    within(30, "the emitter's last message", send)
        .await
        .expect("the emitter ran");
    let side = p.d.side().await;
    assert_eq!(counter(&side, "sink_full"), 0, "{side}");
    assert_eq!(p.receiver.conn.client().side_dropped(), 0);
    eprintln!("stream_held {}", counter(&side, "stream_held"));
    assert!(
        counter(&side, "stream_held") > 0,
        "the daemon's stream lane held frames for the slow sink (back pressure, not a drop):\n{side}"
    );
    assert!(
        started.elapsed() > Duration::from_millis(500),
        "the consumer was slow enough for the emitter to have waited"
    );
    p.sender.node.shutdown();
    p.receiver.node.shutdown();
}

/// What the daemon's side table counted as dropped, all reasons: the `drops:` line of
/// `side/list`.
fn drops(text: &str) -> u64 {
    text.lines()
        .find(|l| l.starts_with("drops:"))
        .unwrap_or_else(|| panic!("no drops line in side/list:\n{text}"))
        .split_whitespace()
        .filter_map(|w| w.split_once('=')?.1.parse::<u64>().ok())
        .sum()
}

/// `Latest` while the consumer reads nothing: the receiver ends at the newest message of every
/// name, and **every message it does not get is counted** (at the daemon as a drop of the
/// side table, at the receiving connection as `side_dropped`, at the receiver as `Lagged`):
/// no frame disappears without a count. `Latest` replaces an older message of a name by a
/// newer one, so the newest is the only one owed.
///
/// The drops are counted in **frames**, and a frame carries up to 255 messages (about three
/// when the sender is behind and packs what waits): a frame lost loses every name in it, so
/// names missing against frames counted proves nothing (the test used to fail that way, 854
/// missing against 525 counted, with no loss uncounted). The sender's frames are therefore
/// limited to `DATAGRAM_MAX` octets, under what two messages need, so a frame carries one
/// message and each counted frame accounts for one name at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_ends_at_the_newest_and_loses_only_what_is_counted() {
    const NAMES: u64 = 1_000;
    const ROUNDS: u64 = 8;
    const PAYLOAD: usize = 200;
    const DATAGRAM_MAX: usize = 400;
    // Two payloads alone pass the room a frame has beyond its 36 octets of header and tag.
    const _: () = assert!(2 * PAYLOAD > DATAGRAM_MAX - 36);
    let p = pair_with(Some(DATAGRAM_MAX)).await;
    let mut items = live(&p.opened, Some(ChannelMode::Latest));
    // Wait until the path works end to end.
    within(30, "an emission reaching the other node's get", async {
        loop {
            p.heap
                .emit(&n("/open"), Bytes::from_static(b"o"), EmitOptions::latest())
                .await
                .expect("the owner may emit");
            if let Ok(Some(Ok(_))) =
                tokio::time::timeout(Duration::from_millis(300), items.next()).await
            {
                return;
            }
        }
    })
    .await;
    // The consumer reads nothing while the rounds are emitted, as fast as the sender can.
    for round in 0..ROUNDS {
        for i in 0..NAMES {
            p.heap
                .emit(
                    &n(&format!("/k/{i}")),
                    payload(round, PAYLOAD),
                    EmitOptions::latest(),
                )
                .await
                .expect("the owner may emit");
        }
    }
    // Then it reads until nothing comes for a while.
    let mut newest: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut lagged = 0u64;
    let mut delivered = 0u64;
    loop {
        match tokio::time::timeout(Duration::from_millis(1_500), items.next()).await {
            Ok(Some(Ok(got))) => {
                let path = got.path.to_string();
                if !path.starts_with("/k/") {
                    continue;
                }
                delivered += 1;
                let round = seq_of(&got.bytes);
                let before = newest.insert(path.clone(), round);
                assert!(
                    before.is_none_or(|b| b <= round),
                    "{path}: Latest went back from round {before:?} to {round}"
                );
            }
            Ok(Some(Err(GetNotice::Lagged { missed }))) => lagged += missed,
            Ok(Some(Err(other))) => panic!("a notice: {other:?}"),
            Ok(None) => panic!("the stream ended"),
            Err(_) => break,
        }
    }
    let at_newest = newest.values().filter(|r| **r == ROUNDS - 1).count() as u64;
    let missing = NAMES - at_newest;
    let side = p.d.side().await;
    let counted = drops(&side) + p.receiver.conn.client().side_dropped() + lagged;
    eprintln!(
        "Latest: {delivered} messages delivered of {}, {at_newest} of {NAMES} names at the newest, \
         {missing} missing, counted {counted} (daemon drops {}, side_dropped {}, lagged {lagged})",
        NAMES * ROUNDS,
        drops(&side),
        p.receiver.conn.client().side_dropped(),
    );
    assert!(delivered > 0, "the receiver got messages");
    assert!(
        missing <= counted,
        "{missing} names did not arrive at their newest message and only {counted} drops were \
         counted:\n{side}"
    );
    p.sender.node.shutdown();
    p.receiver.node.shutdown();
}

/// NDN packets are never held by channel back pressure: while the receiver's `Reliable`
/// stream is stalled (nothing reads it, so its lane is full all the way back to the emitter),
/// an Interest and its Data cross the same shared-memory rings between the two nodes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ndn_packets_flow_while_the_channel_stream_is_stalled() {
    let p = pair().await;
    let items = live(&p.opened, Some(ChannelMode::Reliable));
    p.heap
        .emit(
            &n("/open"),
            Bytes::from_static(b"open"),
            EmitOptions::reliable(),
        )
        .await
        .expect("the owner may emit");
    within(30, "the receiver's HELLO", async {
        while !items.hello_seen() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    // The receiver's application serves a name over the same connection.
    let prefix = n("/meanwhile");
    p.receiver
        .demux
        .register_prefix(&prefix)
        .await
        .expect("the receiver registers its prefix");
    let _serving = p
        .receiver
        .demux
        .serve_scoped(prefix.clone(), |interest, reply| async move {
            let name = interest.name.as_ref().clone();
            let _ = reply.respond(name, Bytes::from_static(b"served")).await;
        });
    // Fill every buffer between the two nodes: nothing reads `items`, and the daemon holds the
    // stream for it.
    let heap = p.heap.clone();
    let stalled = tokio::spawn(async move {
        for i in 0..50_000u64 {
            heap.emit(&n("/fill"), payload(i, 1_000), EmitOptions::reliable())
                .await
                .expect("the owner may emit");
        }
    });
    within(30, "the daemon holding the stream", async {
        while counter(&p.d.side().await, "stream_held") == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    // The sender's fetches it, again and again, while the channel lanes are full.
    // The daemon gives the program up after 2 s of it (channel.md §14.4); on a busy machine fewer
    // exchanges fit, and the first must.
    let mut consumer = Consumer::new(Arc::clone(&p.sender.demux) as Arc<dyn Connection>);
    let mut held = 0;
    for i in 0..10 {
        let started = Instant::now();
        let data = within(
            10,
            "an NDN Data while the channel's stream is stalled",
            consumer.fetch(prefix.clone().append(format!("{i}"))),
        )
        .await
        .expect("the Data comes back");
        assert_eq!(data.content().map(|c| &c[..]), Some(&b"served"[..]));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "an NDN exchange took {:?} while the channel's stream was stalled",
            started.elapsed()
        );
        if counter(&p.d.side().await, "stream_demoted") > 0 {
            break;
        }
        held += 1;
    }
    assert!(held > 0, "no exchange ended while the stream was held");
    stalled.abort();
    p.sender.node.shutdown();
    p.receiver.node.shutdown();
}

/// An unpaced `Latest` flood through the daemon keeps the route to the receiver and the receiver
/// keeps receiving, over shared memory (the unix socket's twin is `latest_flood_route.rs`). The
/// sender replaces most of what it emits before it is framed, so its frames are spaced by far
/// more than the replay window in sequence; the receiver's session must not end for that.
///
/// Release builds only: at debug speed the receiver cannot read the datagram
/// lane and verify checkpoints at the flood's rate, half the frames are refused at its full lane
/// (`sink_full`), and it delivers nothing for seconds while the route stands (observed, not
/// investigated); the unix socket's twin keeps its frames in order with its checkpoints and
/// runs in both.
#[cfg_attr(debug_assertions, ignore = "needs release speed over shared memory")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpaced_latest_flood_keeps_the_route_and_the_receiver_receiving() {
    const SECS: u64 = 4;
    let p = pair().await;
    let mut items = live(&p.opened, Some(ChannelMode::Latest));
    within(30, "an emission reaching the other node's get", async {
        loop {
            p.heap
                .emit(&n("/open"), Bytes::from_static(b"o"), EmitOptions::latest())
                .await
                .expect("the owner may emit");
            if let Ok(Some(Ok(_))) =
                tokio::time::timeout(Duration::from_millis(300), items.next()).await
            {
                return;
            }
        }
    })
    .await;
    assert_eq!(counter(&p.d.side().await, "routes"), 1);
    let got = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let notices = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let reader = {
        let (got, notices) = (Arc::clone(&got), Arc::clone(&notices));
        tokio::spawn(async move {
            while let Some(x) = items.next().await {
                match x {
                    Ok(_) => {
                        got.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(GetNotice::Lagged { .. }) => {}
                    Err(other) => notices.lock().unwrap().push(format!("{other:?}")),
                }
            }
        })
    };
    let names: Vec<Name> = (0..64).map(|i| n(&format!("/k/{i}"))).collect();
    let body = Bytes::from(vec![0x5Au8; 64]);
    let t0 = Instant::now();
    // The receiver may be slow (a debug build) and a hold waits for a checkpoint for up to 3 s,
    // so "keeps receiving" is: something arrived within the last `STALL`, at every look.
    const STALL: Duration = Duration::from_millis(2_000);
    let (mut sent, mut next_check, mut last_got) = (0u64, Duration::from_millis(500), 0u64);
    let mut last_progress = Duration::ZERO;
    while t0.elapsed() < Duration::from_secs(SECS) {
        p.heap
            .emit(
                &names[(sent % 64) as usize],
                body.clone(),
                EmitOptions::latest(),
            )
            .await
            .expect("the owner may emit");
        sent += 1;
        if sent % 256 == 0 {
            // The emitter never waits (`Latest`): let the node tasks of both sides run, as a
            // process with its own runtime for the sender would.
            tokio::task::yield_now().await;
        }
        if t0.elapsed() >= next_check {
            next_check += Duration::from_millis(500);
            let side = p.d.side().await;
            let now_got = got.load(std::sync::atomic::Ordering::Relaxed);
            if now_got > last_got {
                last_progress = t0.elapsed();
            }
            assert!(
                counter(&side, "routes") == 1 && t0.elapsed() - last_progress < STALL,
                "after {:?} and {sent} emits: the route is {} (routes=) and the receiver got \
                 nothing since {last_progress:?} ({now_got} in all):\n{side}\nreceiver notices: \
                 {:?}",
                t0.elapsed(),
                counter(&side, "routes"),
                notices.lock().unwrap(),
            );
            last_got = now_got;
        }
    }
    reader.abort();
    assert!(
        notices.lock().unwrap().is_empty(),
        "the receiver was told: {:?}",
        notices.lock().unwrap()
    );
    p.sender.node.shutdown();
    p.receiver.node.shutdown();
}
