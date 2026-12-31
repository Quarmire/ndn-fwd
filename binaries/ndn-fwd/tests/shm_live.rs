//! Live data (`ndn-channel`) between programs on one real `ndn-fwd` over shared memory: every mode
//! and size, a reader that is slow, stopped or killed, a sender that is killed, the forwarder that
//! is killed, and who is made a shared-memory face at all.
//!
//! The daemon is a child process. So is a program that must be stopped or killed: this test binary
//! again, running [`program`] as `SHM_LIVE` says. What the data core would say is fixed: `/bob`
//! writes, `/carol` reads.
#![cfg(all(target_os = "linux", feature = "spsc-shm"))]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::StreamExt;
use ndn_app::{Connection, Consumer, DemuxConnection, IpcConnection};
use ndn_channel::{
    Channels, Core, CoreFuture, Epoch, Found, Got, Items, Live, Mode, Notice, Parties, Select,
    Standing,
};
use ndn_ipc::{ForwarderClient, ForwarderError, MgmtClient};
use ndn_object::VersionName;
use ndn_packet::{Data, Interest, Name};
use ndn_policy::{Changed, PolicyId, Signer as Who};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::Ed25519Signer;
use ndn_signer::LocalSigner;
use tokio::sync::{mpsc, watch};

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

// ---- the daemon ---------------------------------------------------------------------------------

struct Daemon {
    child: Child,
    dir: tempfile::TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.kill();
    }
}

impl Daemon {
    async fn start() -> Daemon {
        ndn_ipc_shm::install();
        let dir = tempfile::tempdir().unwrap();
        let conf = format!(
            "[management]\nface_socket = \"{}\"\n\n\
             [[face]]\nkind = \"udp\"\nbind = \"127.0.0.1:0\"\n\n\
             [security.mgmt]\nrequire_signed_commands = false\n",
            dir.path().join("fwd.sock").display(),
        );
        std::fs::write(dir.path().join("fwd.toml"), conf).unwrap();
        let child = Self::spawn(&dir);
        let daemon = Daemon { child, dir };
        daemon.up().await;
        daemon
    }

    fn spawn(dir: &tempfile::TempDir) -> Child {
        let conf = dir.path().join("fwd.toml");
        let mut cmd = common::isolated_fwd(dir.path(), &conf);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        cmd.spawn().expect("ndn-fwd starts")
    }

    /// Its management answers, and the collection's group goes to every program of it.
    async fn up(&self) {
        within(30, "the daemon serves", async {
            loop {
                if let Ok(mgmt) = MgmtClient::connect(&self.socket()).await {
                    let group = n("/bob/32=sync");
                    let multicast = n("/localhost/nfd/strategy/multicast");
                    let set = mgmt.strategy_set(&group, &multicast);
                    if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(1), set).await {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Started again after [`kill`](Self::kill), on the same socket.
    async fn again(&mut self) {
        self.child = Self::spawn(&self.dir);
        self.up().await;
    }

    fn socket(&self) -> String {
        let socket = self.dir.path().join("fwd.sock");
        socket.to_str().unwrap().to_owned()
    }

    async fn mgmt(&self) -> MgmtClient {
        MgmtClient::connect(&self.socket()).await.unwrap()
    }

    /// `side/list`.
    async fn side(&self) -> String {
        let mgmt = self.mgmt().await;
        let nothing = Default::default();
        let asks = mgmt.send_cmd_raw("side", "list", Some(&nothing));
        let (code, text, _) = asks.await.unwrap();
        assert_eq!(code, 200, "{text}");
        text
    }
}

/// `key=<n>` in a `side/list` text.
fn counter(text: &str, key: &str) -> u64 {
    text.split_whitespace()
        .find_map(|w| w.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
        .unwrap_or_else(|| panic!("no {key} in side/list:\n{text}"))
}

// ---- a program ----------------------------------------------------------------------------------

struct Fixed {
    me: Who,
    ticks: watch::Sender<u64>,
}

fn who(key: &Name) -> Who {
    let first = |k: usize| Name::from_components(key.components()[..k].iter().cloned());
    Who {
        key: key.clone(),
        key_digest: [0; 32],
        device: first(2),
        person: first(1),
    }
}

impl Core for Fixed {
    fn epoch_of(&self, _: &PolicyId) -> Epoch {
        Arc::new(|| 0)
    }
    fn moved(&self) -> watch::Receiver<u64> {
        self.ticks.subscribe()
    }
    fn parties<'a>(&'a self, _: &'a PolicyId) -> CoreFuture<'a, Result<(Parties, u64), Refused>> {
        let parties = Parties {
            writers: BTreeSet::from([n("/bob")]),
            readers: BTreeSet::from([n("/carol")]),
        };
        Box::pin(async move { Ok((parties, 0)) })
    }
    fn me(&self) -> Result<Who, Refused> {
        Ok(self.me.clone())
    }
    fn stands(&self, _: &Who) -> Result<u64, Refused> {
        Ok(u64::MAX)
    }
    fn authenticate<'a>(
        &'a self,
        wire: &'a Bytes,
        _: &'a [Bytes],
    ) -> CoreFuture<'a, Result<Who, Refused>> {
        let key = match Interest::decode(wire.clone()) {
            Ok(i) => i.sig_info().and_then(|s| s.key_locator_name()),
            Err(_) => Data::decode(wire.clone())
                .ok()
                .and_then(|d| d.sig_info().and_then(|s| s.key_locator_name())),
        };
        let signer = key.map(|key| who(&key)).ok_or_else(|| Refused {
            reason: Reason::new(NextStep::FixRequest, 1),
            why: "it names no key".into(),
            retry_after_ms: None,
        });
        Box::pin(async move { signer })
    }
    fn chain(&self) -> Vec<Bytes> {
        Vec::new()
    }
    fn may_read<'a>(&'a self, _: &'a PolicyId) -> CoreFuture<'a, Result<(), Refused>> {
        Box::pin(async { Ok(()) })
    }
    fn take_changed(&self) -> Changed {
        Changed::These(Vec::new())
    }
    fn objects<'a>(
        &'a self,
        _: &'a PolicyId,
        _: Option<&'a [Name]>,
    ) -> CoreFuture<'a, Result<Option<Found>, Refused>> {
        let nothing = Found {
            objects: Vec::new(),
            later: Vec::new(),
        };
        Box::pin(async { Ok(Some(nothing)) })
    }
    fn together<'a>(
        &'a self,
        _: &'a PolicyId,
        _: &'a [Name],
    ) -> CoreFuture<'a, Result<Option<Standing>, Refused>> {
        Box::pin(async { Ok(None) })
    }
    fn value<'a>(
        &'a self,
        _: &'a PolicyId,
        _: &'a VersionName,
        _: bool,
    ) -> CoreFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async { Ok(Bytes::new()) })
    }
}

fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.unwrap().as_millis() as u64
}

/// A shared-memory connection.
async fn connection(socket: &str) -> Arc<dyn Connection> {
    let client = ForwarderClient::connect_unix_only(socket).await.unwrap();
    let client = client.require_shm().await.expect("shared memory");
    assert!(client.is_shm());
    Arc::new(IpcConnection::new(client))
}

/// The channels of `device` over a shared-memory connection of its own.
async fn channels(socket: &str, device: &str) -> Arc<Channels> {
    channels_over(connection(socket).await, device).await
}

/// The channels of `device` over `conn`.
async fn channels_over(conn: Arc<dyn Connection>, device: &str) -> Arc<Channels> {
    let device = n(device);
    let key = device.clone().append("KEY").append("1");
    let signer = Ed25519Signer::from_seed(&[7; 32], key.clone());
    let signer = Arc::new(LocalSigner::new(Arc::new(signer)));
    let core = Arc::new(Fixed {
        me: who(&key),
        ticks: watch::Sender::new(0),
    });
    Channels::open(core, signer, conn, device, now_ms)
        .await
        .expect("the connection carries channel frames")
}

const SENDER: &str = "/bob/phone";

/// The collection number `i`.
fn collection(of: &Arc<Channels>, i: usize) -> Live {
    of.at(&PolicyId {
        owner: n("/bob"),
        pid: n(&format!("/live{i}")),
    })
}

async fn everything(live: &Live) -> Items {
    live.get(Select::Prefix(Name::root())).await.unwrap()
}

/// A message: its number, a byte repeated that depends on it, `len` octets in all.
fn message(seq: u64, len: usize) -> Bytes {
    let mut v = vec![(seq % 251) as u8 ^ 0x5A; len.max(8)];
    v[..8].copy_from_slice(&seq.to_be_bytes());
    Bytes::from(v)
}

/// The number of a message that is whole.
fn number(bytes: &Bytes) -> u64 {
    let seq = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    assert_eq!(
        *bytes,
        message(seq, bytes.len()),
        "the message is cut or mixed up"
    );
    seq
}

/// The path that only shows a reader that it is heard.
const HELLO: &str = "/hello";

/// Emit at [`HELLO`] until `items` gives one of them.
async fn heard(live: &Live, items: &mut Items, mode: Mode) {
    within(30, "the reader hears the sender", async {
        loop {
            live.emit(&n(HELLO), message(0, 8), mode).await.unwrap();
            let wait = tokio::time::timeout(Duration::from_millis(50), items.next());
            if let Ok(Some(Ok(Got::Live(m)))) = wait.await {
                assert_eq!(m.path, n(HELLO));
                return;
            }
        }
    })
    .await;
}

/// The next message that is no hello.
async fn next(items: &mut Items, what: &str) -> (Name, Bytes) {
    within(30, what, async {
        loop {
            match items.next().await {
                Some(Ok(Got::Live(m))) if m.path == n(HELLO) => {}
                Some(Ok(Got::Live(m))) => return (m.path, m.bytes),
                other => panic!("{what}: {other:?}"),
            }
        }
    })
    .await
}

/// What a reader was given of one collection.
#[derive(Default)]
struct Heard {
    first: Option<u64>,
    last: Option<u64>,
    got: u64,
    /// The longest time between two messages.
    pause: Duration,
    /// How often each notice was told.
    notices: BTreeMap<&'static str, u64>,
    /// Something came out of order or twice.
    wrong: bool,
}

impl Heard {
    fn notice(&mut self, notice: &Notice) {
        let word = match notice {
            Notice::Lagged { .. } => "Lagged",
            Notice::Retracted { .. } => "Retracted",
            Notice::SenderEnded { .. } => "SenderEnded",
            _ => "KeptEnded",
        };
        *self.notices.entry(word).or_default() += 1;
    }

    fn whole(&self) -> bool {
        let span = |(a, b): (u64, u64)| b - a + 1;
        !self.wrong && self.first.zip(self.last).map_or(0, span) == self.got
    }
}

/// Read `items` until `done`, and then what there is.
async fn hear(mut items: Items, mut done: watch::Receiver<bool>) -> Heard {
    let mut heard = Heard::default();
    let mut at = Instant::now();
    loop {
        let item = tokio::select! {
            biased;
            item = items.next() => item,
            _ = done.wait_for(|done| *done) => return heard,
        };
        match item {
            Some(Ok(Got::Live(m))) if m.path != n(HELLO) => {
                let seq = number(&m.bytes);
                if heard.got > 0 {
                    heard.pause = heard.pause.max(at.elapsed());
                }
                at = Instant::now();
                heard.wrong |= heard.last.is_some_and(|last| seq <= last);
                heard.first.get_or_insert(seq);
                heard.last = Some(seq);
                heard.got += 1;
            }
            Some(Ok(_)) => {}
            Some(Err(notice)) => heard.notice(&notice),
            None => return heard,
        }
    }
}

// ---- a program that is stopped or killed --------------------------------------------------------

/// Not a test: what the child processes of the others run.
#[test]
#[ignore = "a program the other tests start"]
fn program() {
    let Ok(what) = std::env::var("SHM_LIVE") else {
        return;
    };
    // It ends with the test that started it.
    std::thread::spawn(|| {
        let _ = std::io::stdin().lock().lines().last();
        std::process::exit(0);
    });
    let words: Vec<&str> = what.split(' ').collect();
    ndn_ipc_shm::install();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        match words[..] {
            ["sends", socket] => {
                let mine = channels(socket, SENDER).await;
                let live = collection(&mine, 0);
                println!("@ up");
                for seq in 0.. {
                    let bytes = message(seq, 1_024);
                    live.emit(&n("/a"), bytes, Mode::Reliable).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            // Its messages one by one, `ms` for each: its own first so many seconds.
            ["reads", socket, ms, secs] => {
                let (ms, secs) = (ms.parse().unwrap(), secs.parse().unwrap());
                let mine = channels(socket, "/carol/watch").await;
                let mut items = everything(&collection(&mine, 0)).await;
                println!("@ up");
                let mut began = None;
                while let Some(item) = items.next().await {
                    match item {
                        Ok(Got::Live(m)) if m.path == n(HELLO) => println!("@ hello"),
                        Ok(Got::Live(m)) => {
                            println!("@ got {}", number(&m.bytes));
                            let since: Instant = *began.get_or_insert_with(Instant::now);
                            if since.elapsed() < Duration::from_secs(secs) {
                                tokio::time::sleep(Duration::from_millis(ms)).await;
                            }
                        }
                        Ok(_) => {}
                        Err(notice) => println!("@ told {notice:?}"),
                    }
                }
                println!("@ over");
            }
            _ => panic!("no program {what}"),
        }
    });
}

struct Kid {
    child: Child,
    lines: mpsc::UnboundedReceiver<String>,
}

impl Drop for Kid {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Kid {
    async fn start(what: &str) -> Kid {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["program", "--exact", "--ignored", "--nocapture"])
            .env("SHM_LIVE", what)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, lines) = mpsc::unbounded_channel();
        let out = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                // The first follows the harness's own words on one line.
                if let Some((_, line)) = line.split_once("@ ") {
                    let _ = tx.send(line.to_owned());
                }
            }
        });
        let mut kid = Kid { child, lines };
        assert_eq!(kid.line("it starts").await, "up");
        kid
    }

    async fn line(&mut self, what: &str) -> String {
        let line = within(30, what, self.lines.recv()).await;
        line.unwrap_or_else(|| panic!("{what}: it ended"))
    }

    fn signal(&self, signal: &str) {
        let kill = format!("kill -{signal} {}", self.child.id());
        let done = Command::new("sh").args(["-c", &kill]).status().unwrap();
        assert!(done.success(), "{kill}");
    }

    /// Until `live`, which emits hellos, is heard there.
    async fn hears(&mut self, live: &Live) {
        within(30, "the program hears the sender", async {
            loop {
                live.emit(&n(HELLO), message(0, 8), Mode::Reliable)
                    .await
                    .unwrap();
                let wait = tokio::time::timeout(Duration::from_millis(50), self.lines.recv());
                if wait
                    .await
                    .is_ok_and(|line| line.as_deref() == Some("hello"))
                {
                    return;
                }
            }
        })
        .await;
    }
}

// ---- the cases ----------------------------------------------------------------------------------

/// `pl1`: every size in every mode, the largest in fragments, and what a `Window` gives a reader
/// that comes later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_of_every_size_arrives_in_every_mode() {
    let d = Daemon::start().await;
    let (bob, carol) = (
        channels(&d.socket(), SENDER).await,
        channels(&d.socket(), "/carol/tablet").await,
    );
    let (live, reads) = (collection(&bob, 0), collection(&carol, 0));
    for (mode, word) in [
        (Mode::Latest, "latest"),
        (Mode::Reliable, "reliable"),
        (Mode::Window(4), "window"),
    ] {
        let mut items = everything(&reads).await;
        heard(&live, &mut items, mode).await;
        for len in [64, 1 << 10, 64 << 10, 600 << 10] {
            let path = n(&format!("/{word}/{len}"));
            for seq in 0..5 {
                live.emit(&path, message(seq, len), mode).await.unwrap();
                let what = format!("a {word} message of {len} octets");
                let (at, bytes) = next(&mut items, &what).await;
                assert_eq!((&at, number(&bytes), bytes.len()), (&path, seq, len));
            }
        }
    }

    // What a new reader is given of the window: the last ones, in order.
    let path = n("/window/kept");
    for seq in 0..10 {
        live.emit(&path, message(seq, 64), Mode::Window(4))
            .await
            .unwrap();
    }
    let late = channels(&d.socket(), "/carol/laptop").await;
    let mut items = everything(&collection(&late, 0)).await;
    for seq in 6..10 {
        let (at, bytes) = next(&mut items, "the window").await;
        assert_eq!((&at, number(&bytes)), (&path, seq));
    }
    assert!(
        counter(&d.side().await, "frames_out") > 0,
        "over the daemon"
    );
}

/// `pl2`: a reader that is slow but reads is given every message of `Reliable`, in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_is_given_everything_in_order() {
    const COUNT: u64 = 20_000;
    let d = Daemon::start().await;
    let (bob, carol) = (
        channels(&d.socket(), SENDER).await,
        channels(&d.socket(), "/carol/tablet").await,
    );
    let live = collection(&bob, 0);
    let mut items = everything(&collection(&carol, 0)).await;
    heard(&live, &mut items, Mode::Reliable).await;
    let sends = tokio::spawn(async move {
        for seq in 0..COUNT {
            let bytes = message(seq, 1_024);
            live.emit(&n("/a"), bytes, Mode::Reliable).await.unwrap();
        }
        live
    });
    for seq in 0..COUNT {
        let (_, bytes) = next(&mut items, "every message").await;
        assert_eq!(number(&bytes), seq);
        if seq % 100 == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    sends.await.unwrap();
    let side = d.side().await;
    assert_eq!(counter(&side, "sink_full"), 0, "{side}");
    assert_eq!(counter(&side, "stream_demoted"), 0, "{side}");
}

/// `pl2`: `Latest` as fast as it goes. Each path ends at its newest, and never goes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_the_latest_ends_at_the_newest() {
    const PATHS: u64 = 20;
    const ROUNDS: u64 = 5_000;
    let d = Daemon::start().await;
    let (bob, carol) = (
        channels(&d.socket(), SENDER).await,
        channels(&d.socket(), "/carol/tablet").await,
    );
    let live = collection(&bob, 0);
    let mut items = everything(&collection(&carol, 0)).await;
    heard(&live, &mut items, Mode::Latest).await;
    let paths: Vec<Name> = (0..PATHS).map(|i| n(&format!("/p/{i}"))).collect();
    let sends = tokio::spawn(async move {
        for round in 0..ROUNDS {
            for path in &paths {
                let bytes = message(round, 64);
                live.emit(path, bytes, Mode::Latest).await.unwrap();
            }
            tokio::task::yield_now().await;
        }
        live
    });
    let mut newest: BTreeMap<Name, u64> = BTreeMap::new();
    let mut lagged = 0;
    while let Ok(item) = tokio::time::timeout(Duration::from_secs(3), items.next()).await {
        match item {
            Some(Ok(Got::Live(m))) if m.path != n(HELLO) => {
                let round = number(&m.bytes);
                let before = newest.insert(m.path.clone(), round);
                assert!(before.is_none_or(|b| b < round), "{} went back", m.path);
            }
            Some(Ok(_)) => {}
            Some(Err(Notice::Lagged { missed })) => lagged += missed,
            // One that could not be proven is counted by those that are missing.
            Some(Err(Notice::Retracted { .. })) => {}
            other => panic!("{other:?}"),
        }
    }
    let _live = sends.await.unwrap();
    let side = d.side().await;
    let missing = PATHS - newest.values().filter(|r| **r == ROUNDS - 1).count() as u64;
    let counted = counter(&side, "sink_full") + lagged;
    assert!(
        missing <= counted,
        "{missing} paths are not at their newest and {counted} losses are counted:\n{side}"
    );
    assert!(!newest.is_empty());
}

/// `pl2`: packets go on between two programs while a stream between them stands still, over the
/// same two connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packets_go_on_while_a_stream_stands_still() {
    let d = Daemon::start().await;
    let sender = DemuxConnection::new(connection(&d.socket()).await);
    let reader = DemuxConnection::new(connection(&d.socket()).await);
    let bob = channels_over(sender.clone(), SENDER).await;
    let carol = channels_over(reader.clone(), "/carol/tablet").await;
    let live = collection(&bob, 0);
    let mut items = everything(&collection(&carol, 0)).await;
    heard(&live, &mut items, Mode::Reliable).await;

    let prefix = n("/meanwhile");
    reader.register_prefix(&prefix).await.unwrap();
    let _serving = reader.serve_scoped(prefix.clone(), |interest, reply| async move {
        let name = interest.name.as_ref().clone();
        let _ = reply.respond(name, Bytes::from_static(b"served")).await;
    });

    // Nobody reads `items` any more: every buffer on the way fills, and the daemon holds the stream.
    let fills = tokio::spawn(async move {
        for seq in 0.. {
            let bytes = message(seq, 1_024);
            live.emit(&n("/a"), bytes, Mode::Reliable).await.unwrap();
        }
    });
    within(30, "the daemon holds the stream", async {
        while counter(&d.side().await, "stream_held") == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    // The daemon gives the reader up after 2 s of it. On a busy machine fewer exchanges fit in
    // that, and one must.
    let mut consumer = Consumer::new(sender);
    let mut held = 0;
    for i in 0..10 {
        let name = prefix.clone().append(format!("{i}"));
        let asked = Instant::now();
        let data = within(10, "a packet beside the stream", consumer.fetch(name)).await;
        assert_eq!(&data.unwrap().content().unwrap()[..], b"served");
        assert!(asked.elapsed() < Duration::from_secs(1), "it waited");
        if counter(&d.side().await, "stream_demoted") > 0 {
            break;
        }
        held += 1;
    }
    assert!(held > 0, "no exchange ended while the stream stood still");
    fills.abort();
}

/// `pl2`: `Latest` as fast as it goes, for longer than a sender may be silent: the route to the
/// reader stays, and the reader keeps hearing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_keeps_its_route() {
    const FOR: Duration = Duration::from_secs(5);
    /// A reader that waits for what lets it prove a message waits less than this.
    const SILENCE: Duration = Duration::from_secs(2);
    let d = Daemon::start().await;
    let (bob, carol) = (
        channels(&d.socket(), SENDER).await,
        channels(&d.socket(), "/carol/tablet").await,
    );
    let live = collection(&bob, 0);
    let mut items = everything(&collection(&carol, 0)).await;
    heard(&live, &mut items, Mode::Latest).await;
    let routes = counter(&d.side().await, "routes");
    assert!(routes > 0);

    let (over, done) = watch::channel(false);
    let hears = tokio::spawn(async move {
        let (mut got, mut at, mut silence) = (0u64, Instant::now(), Duration::ZERO);
        while !*done.borrow() {
            let next = tokio::time::timeout(Duration::from_millis(100), items.next()).await;
            silence = silence.max(at.elapsed());
            match next {
                Ok(Some(Ok(_))) => (got, at) = (got + 1, Instant::now()),
                // What a flood loses is told.
                Ok(Some(Err(Notice::Lagged { .. } | Notice::Retracted { .. }))) | Err(_) => {}
                Ok(other) => panic!("the reader is told {other:?}"),
            }
        }
        (got, silence)
    });
    let paths: Vec<Name> = (0..64).map(|i| n(&format!("/k/{i}"))).collect();
    let began = Instant::now();
    let mut look = Duration::from_millis(500);
    for round in 0.. {
        for path in &paths {
            let bytes = message(round, 64);
            live.emit(path, bytes, Mode::Latest).await.unwrap();
        }
        tokio::task::yield_now().await;
        if began.elapsed() >= look {
            look += Duration::from_millis(500);
            let side = d.side().await;
            assert_eq!(counter(&side, "routes"), routes, "{side}");
        }
        if began.elapsed() >= FOR {
            break;
        }
    }
    over.send(true).unwrap();
    let (got, silence) = hears.await.unwrap();
    println!("{got} messages, the longest silence {silence:?}");
    assert!(silence < SILENCE, "nothing for {silence:?}, {got} in all");
}

/// `pl3`: a program that is stopped holds up the others for less than the 3 s after which they give
/// the sender up. Running again it is told what it missed, and hears new messages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_program_does_not_silence_the_others() {
    let d = Daemon::start().await;
    let (bob, carol) = (
        channels(&d.socket(), SENDER).await,
        channels(&d.socket(), "/carol/tablet").await,
    );
    let live = collection(&bob, 0);
    let mut stopped = Kid::start(&format!("reads {} 0 0", d.socket())).await;
    stopped.hears(&live).await;
    let mut items = everything(&collection(&carol, 0)).await;
    heard(&live, &mut items, Mode::Reliable).await;
    let (end, done) = watch::channel(false);
    let hears = tokio::spawn(hear(items, done.clone()));
    let sends = tokio::spawn(async move {
        let mut seq = 0;
        while !*done.borrow() {
            let bytes = message(seq, 4_096);
            live.emit(&n("/a"), bytes, Mode::Reliable).await.unwrap();
            seq += 1;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        (seq, live)
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    stopped.signal("STOP");
    within(10, "the stopped program is demoted", async {
        loop {
            let side = d.side().await;
            if counter(&side, "stream_demoted") == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    // Keep sending past demotion so Carol's continuity and throughput are proven.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let side = d.side().await;
    assert_eq!(counter(&side, "stream_demoted"), 1, "{side}");
    stopped.signal("CONT");

    within(30, "it is told, and hears again", async {
        let (mut told, mut last) = (false, 0);
        loop {
            let line = stopped.line("the program that runs again").await;
            match line.split_once(' ') {
                Some(("got", seq)) => {
                    let seq = seq.parse::<u64>().unwrap();
                    if told && seq > last + 1_000 {
                        return;
                    }
                    if !told {
                        last = seq;
                    }
                }
                Some(("told", _)) => told = true,
                _ => {}
            }
        }
    })
    .await;
    end.send(true).unwrap();
    let (sent, _live) = sends.await.unwrap();
    let heard = hears.await.unwrap();
    assert!(heard.notices.is_empty(), "{:?}", heard.notices);
    assert!(heard.whole() && heard.first == Some(0), "{}", heard.got);
    assert!(
        // How many go out depends on the machine; silence for the 8 s would leave far fewer.
        sent > 500 && heard.got + 600 > sent,
        "{} of {sent}",
        heard.got
    );
    assert!(heard.pause < Duration::from_secs(3), "{:?}", heard.pause);
}

/// `pl3b`: a program that takes a message each 1.5 s holds up the others once and no more, those of
/// another collection of the same sender too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_program_that_reads_now_and_then_does_not_slow_the_others() {
    let d = Daemon::start().await;
    let (bob, carol) = (
        channels(&d.socket(), SENDER).await,
        channels(&d.socket(), "/carol/tablet").await,
    );
    let live = [collection(&bob, 0), collection(&bob, 1)];
    let mut slow = Kid::start(&format!("reads {} 1500 20", d.socket())).await;
    slow.hears(&live[0]).await;
    let (end, done) = watch::channel(false);
    let mut hears = Vec::new();
    for (i, live) in live.iter().enumerate() {
        let mut items = everything(&collection(&carol, i)).await;
        heard(live, &mut items, Mode::Reliable).await;
        hears.push(tokio::spawn(hear(items, done.clone())));
    }
    let began = Instant::now();
    let mut seq = 0;
    let mut due = tokio::time::Instant::now();
    while began.elapsed() < Duration::from_secs(20) {
        for live in &live {
            let bytes = message(seq, 64 << 10);
            live.emit(&n("/a"), bytes, Mode::Reliable).await.unwrap();
        }
        seq += 1;
        due += Duration::from_millis(10);
        tokio::time::sleep_until(due).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    end.send(true).unwrap();
    for hears in hears {
        let heard = hears.await.unwrap();
        assert!(heard.notices.is_empty(), "{:?}", heard.notices);
        assert!(heard.whole() && heard.got == seq, "{} of {seq}", heard.got);
        assert!(heard.pause < Duration::from_secs(3), "{:?}", heard.pause);
    }
    // A hundred a second but for the one pause.
    assert!(seq > 1_600, "{seq} messages were sent in 20 s");
    let side = d.side().await;
    assert_eq!(counter(&side, "stream_demoted"), 1, "{side}");
    within(30, "the slow one is told", async {
        while !slow
            .line("the slow program")
            .await
            .starts_with("told Lagged")
        {}
    })
    .await;
}

/// `pl5`: a program is killed while it sends. Its routes go, its reader is told and was given
/// nothing false; started again, it is heard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sender_that_is_killed_leaves_nothing() {
    let d = Daemon::start().await;
    let carol = channels(&d.socket(), "/carol/tablet").await;
    let mut items = everything(&collection(&carol, 0)).await;
    let sends = Kid::start(&format!("sends {}", d.socket())).await;
    let mut last = None;
    while last < Some(200) {
        let (_, bytes) = next(&mut items, "its messages").await;
        let seq = number(&bytes);
        assert!(
            last.is_none_or(|last| seq == last + 1),
            "{seq} after {last:?}"
        );
        last = Some(seq);
    }
    assert_eq!(counter(&d.side().await, "routes"), 1);
    drop(sends);
    within(2, "its route goes", async {
        while counter(&d.side().await, "routes") > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    within(10, "its end is told", async {
        loop {
            match items.next().await.expect("the stream goes on") {
                Ok(Got::Live(m)) => {
                    let seq = number(&m.bytes);
                    assert_eq!(Some(seq), last.map(|last| last + 1));
                    last = Some(seq);
                }
                Err(Notice::SenderEnded { device, .. }) => {
                    assert_eq!(device, n(SENDER));
                    return;
                }
                Err(Notice::Retracted { .. } | Notice::Lagged { .. }) => {}
                other => panic!("{other:?}"),
            }
        }
    })
    .await;
    let _again = Kid::start(&format!("sends {}", d.socket())).await;
    let (path, _) = next(&mut items, "it is heard again").await;
    assert_eq!(path, n("/a"));
}

/// `pl6`: the forwarder is killed. The stream says so and ends, whoever waits is refused, and a new
/// connection is heard again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn when_the_forwarder_is_killed_everyone_is_told() {
    let mut d = Daemon::start().await;
    let (bob, carol) = (
        channels(&d.socket(), SENDER).await,
        channels(&d.socket(), "/carol/tablet").await,
    );
    let live = collection(&bob, 0);
    let mut items = everything(&collection(&carol, 0)).await;
    heard(&live, &mut items, Mode::Reliable).await;
    // Nobody reads: it comes to wait for room.
    let sends = tokio::spawn({
        let live = live.clone();
        async move {
            let path = n("/a");
            loop {
                let sent = live.emit(&path, message(0, 60_000), Mode::Reliable);
                if let Err(why) = sent.await {
                    return why;
                }
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!sends.is_finished());
    d.kill();

    let ended = |why: &Refused| (why.next(), why.reason.n()) == (NextStep::RetryLater, 134);
    let why = within(10, "who waits to send is told", sends)
        .await
        .unwrap();
    assert!(ended(&why), "{why:?}");
    let mut before = 0;
    within(10, "the stream ends", async {
        loop {
            match items.next().await {
                Some(Ok(_)) => before += 1,
                Some(Err(Notice::KeptEnded { why })) if ended(&why) => break,
                Some(Err(Notice::Retracted { .. } | Notice::Lagged { .. })) => {}
                other => panic!("{other:?}"),
            }
        }
        assert!(items.next().await.is_none());
    })
    .await;
    assert!(before > 0, "what was queued comes first");
    let refused = collection(&carol, 0)
        .get(Select::Prefix(Name::root()))
        .await
        .unwrap_err();
    assert!(ended(&refused), "{refused:?}");

    d.again().await;
    let (bob, carol) = (
        channels(&d.socket(), SENDER).await,
        channels(&d.socket(), "/carol/tablet").await,
    );
    let mut items = everything(&collection(&carol, 0)).await;
    heard(&collection(&bob, 0), &mut items, Mode::Reliable).await;
}

fn code<T>(got: Result<T, ForwarderError>) -> (u64, String) {
    match got {
        Ok(_) => panic!("a face was made"),
        Err(ForwarderError::Command { code, text }) => (code, text),
        Err(e) => panic!("{e}"),
    }
}

/// `pl7`: one shared-memory face for a connection, 64 on the daemon, none without a token, and one
/// that nobody fetches makes room after 10 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_daemon_makes_so_many_shared_memory_faces_and_no_more() {
    let d = Daemon::start().await;
    async fn asks(mgmt: &MgmtClient) -> Result<(), ForwarderError> {
        let token = ndn_face_shm::mint_token().unwrap();
        let made = mgmt.face_create_shm("shm://asks", None, Bytes::copy_from_slice(&token));
        made.await.map(drop)
    }
    let first = d.mgmt().await;
    let (status, why) = code(first.face_create("shm://asks").await);
    assert_eq!(status, 400);
    assert!(why.contains("ndn_ipc_shm::install()"), "{why}");

    asks(&first).await.unwrap();
    let (status, why) = code(asks(&first).await);
    assert_eq!(status, 409, "{why}");

    let mut others = Vec::new();
    for _ in 1..64 {
        let mgmt = d.mgmt().await;
        asks(&mgmt).await.unwrap();
        others.push(mgmt);
    }
    let last = || ForwarderClient::connect_unix_only(d.socket());
    match last().await.unwrap().require_shm().await {
        Err(ForwarderError::NoSharedMemory(why)) => {
            assert!(why.contains("its 64 shared-memory connections"), "{why}");
        }
        Err(e) => panic!("{e}"),
        Ok(client) => panic!("a client, over shared memory: {}", client.is_shm()),
    }
    // Nobody fetched the 64.
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(last().await.unwrap().require_shm().await.unwrap().is_shm());
}
