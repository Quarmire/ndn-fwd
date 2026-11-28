//! An unpaced `Latest` flood through one real `ndn-fwd` keeps the route to the receiver and the
//! receiver keeps receiving, over the unix socket (the shared-memory plane's twin is in
//! `shm_channels.rs`).
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_app::{Connection, DemuxConnection, IpcConnection};
use ndn_heap::{
    ChannelMode, Config, EmitOptions, GetOptions, Heap, Items, Modes, Node, Readers, Select, Share,
    Transport,
};
use ndn_ipc::{ForwarderClient, MgmtClient};
use ndn_packet::Name;
use ndn_security::{SecurityManager, SignedTrustContext, TrustSchema, Validator};

fn n(uri: &str) -> Name {
    uri.parse().unwrap()
}

async fn within<T>(secs: u64, what: &str, fut: impl Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: nothing within {secs} s"),
    }
}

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
    let child = Command::new(env!("CARGO_BIN_EXE_ndn-fwd"))
        .arg("-c")
        .arg(&conf)
        .spawn()
        .expect("spawn ndn-fwd");
    let mut daemon = Daemon {
        child,
        socket: sock.to_str().expect("utf-8 path").to_owned(),
        _dir: dir,
    };
    for _ in 0..200 {
        if sock.exists() {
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

struct Dev {
    name: Name,
    keys: Arc<SecurityManager>,
    validator: Arc<Validator>,
}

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

struct Attached {
    node: Node,
    _conn: Arc<IpcConnection>,
    _demux: Arc<DemuxConnection>,
}

impl Daemon {
    async fn ipc(&self) -> Arc<IpcConnection> {
        let client = ForwarderClient::connect(&self.socket)
            .await
            .expect("connect to the daemon's socket");
        assert!(!client.is_shm(), "this test is the unix socket's");
        Arc::new(IpcConnection::new(client))
    }

    async fn node(&self, dev: &Dev) -> Attached {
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
        .expect("the node starts");
        node.attach_forwarder()
            .expect("the connection carries channel frames");
        Attached {
            node,
            _conn: conn,
            _demux: demux,
        }
    }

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

fn counter(text: &str, key: &str) -> u64 {
    text.split_whitespace()
        .find_map(|w| w.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
        .unwrap_or_else(|| panic!("no {key} in side/list:\n{text}"))
}

fn live(heap: &Heap) -> Items {
    heap.get(
        Select::Prefix(Name::root()),
        GetOptions {
            kept: false,
            modes: Modes::only(ChannelMode::Latest),
            ..GetOptions::default()
        },
    )
    .expect("a reader")
}

/// The sender floods `Latest` messages over 64 names as fast as it can for `SECS`; the route to
/// the receiver stands the whole time, and the receiver's `get` keeps delivering in every
/// window of half a second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpaced_latest_flood_keeps_the_route_and_the_receiver_receiving() {
    const SECS: u64 = 4;
    let d = daemon().await;
    let devs = world(&["/alice/laptop", "/alice/phone"]).await;
    let space = n("/alice/32=data/flood");
    let sender = d.node(&devs[0]).await;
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
    .expect("the space is made");
    let receiver = d.node(&devs[1]).await;
    let opened = within(30, "the peer opens the space", receiver.node.open(&space))
        .await
        .expect("the space is opened");
    within(30, "the peer holds the record", async {
        while !opened.ready() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let mut items = live(&opened);
    within(30, "an emission reaching the receiver", async {
        loop {
            heap.emit(&n("/open"), Bytes::from_static(b"o"), EmitOptions::latest())
                .await
                .expect("emit");
            if let Ok(Some(Ok(_))) =
                tokio::time::timeout(Duration::from_millis(300), items.next()).await
            {
                return;
            }
        }
    })
    .await;
    let side0 = d.side().await;
    assert_eq!(counter(&side0, "routes"), 1, "{side0}");

    let got = Arc::new(AtomicU64::new(0));
    let notices = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let reader = {
        let (got, notices) = (Arc::clone(&got), Arc::clone(&notices));
        tokio::spawn(async move {
            while let Some(x) = items.next().await {
                match x {
                    Ok(_) => {
                        got.fetch_add(1, Ordering::Relaxed);
                    }
                    // A `Lagged` is a counted loss; any other notice (the live part ended) is kept
                    // to say why a receiver stopped.
                    Err(ndn_heap::GetNotice::Lagged { .. }) => {}
                    Err(other) => notices.lock().unwrap().push(format!("{other:?}")),
                }
            }
        })
    };
    let names: Vec<Name> = (0..64).map(|i| n(&format!("/k/{i}"))).collect();
    let payload = Bytes::from(vec![0x5Au8; 64]);
    let t0 = Instant::now();
    // The receiver may be slow (a debug build) and a hold waits for a checkpoint for up to 3 s,
    // so "keeps receiving" is: something arrived within the last `STALL`, at every look.
    const STALL: Duration = Duration::from_millis(2_000);
    let (mut sent, mut next_check, mut last_got) = (0u64, Duration::from_millis(500), 0u64);
    let mut last_progress = Duration::ZERO;
    while t0.elapsed() < Duration::from_secs(SECS) {
        heap.emit(
            &names[(sent % 64) as usize],
            payload.clone(),
            EmitOptions::latest(),
        )
        .await
        .expect("emit");
        sent += 1;
        if sent % 256 == 0 {
            // The emitter never waits (`Latest`): let the node tasks of both sides run, as a
            // process with its own runtime for the sender would.
            tokio::task::yield_now().await;
        }
        if t0.elapsed() >= next_check {
            next_check += Duration::from_millis(500);
            let side = d.side().await;
            let now_got = got.load(Ordering::Relaxed);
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
    // The receiver's session never ended: a notice other than `Lagged` says one did (and why).
    assert!(
        notices.lock().unwrap().is_empty(),
        "the receiver was told: {:?}",
        notices.lock().unwrap()
    );
    sender.node.shutdown();
    receiver.node.shutdown();
}
