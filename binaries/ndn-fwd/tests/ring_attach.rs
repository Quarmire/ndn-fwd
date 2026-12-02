//! A real `ndn-fwd` reads a ring pair that a test writes by hand (SHAPES-RING §5, stage 3): the
//! test offers the ring (`RingFace::offer_with`, with a relay secret), a client of the daemon
//! sends the signed-command `side/ring-attach` over its own face and is the registrant that
//! answers the session Data, two readers (a local one on the shared-memory data plane and one
//! on the unix socket's record plane) become the route's sinks, and **one write into the ring
//! reaches both**, a datagram frame and a stream frame alike, each counted in `side/list`.
//! The daemon of this build is started as a child process, as `shm_channels` does; the ring's
//! control socket is in the user's `$XDG_RUNTIME_DIR/ndn/ring/`, where the daemon (the same
//! user) finds it.
//!
//! Not here: a QUIC link as the second sink. A link between two daemons needs both devices'
//! keys and trust contexts; the table's rules for a link's frames (`stream_room`, the bound, the
//! demotion) are the engine suite's `side_ring` tests, with faces made to behave as links do, and
//! the ring to a link is stage 4's `ndn-ring-host` end-to-end. The unix-socket reader below is
//! the second kind of sink the table has: a face that is not a lane of shared memory but a
//! stream socket carrying records, with a bounded queue as a link has.
#![cfg(all(target_os = "linux", feature = "spsc-shm"))]

mod common;

use std::process::Child;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_face_shm::{RingConfig, RingFace};
use ndn_ipc::{ForwarderClient, MgmtClient};
use ndn_mgmt_wire::{ControlParameters, ControlResponse};
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::{LpHeaders, SideRoute, encode_lp_with_headers};
use ndn_transport::side_header::{SideHeader, SideKind, UpOp, UpRecord};
use ndn_transport::{FaceId, SideClass, Transport};

const ROUTE: u64 = 0x7E57_0000_0000_0042;
const SECRET: [u8; 32] = [0x5a; 32];
const RELAY_SECRET: [u8; 32] = [0x33; 32];

async fn within<T>(secs: u64, what: &str, fut: impl Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: nothing within {secs} s"),
    }
}

/// The daemon of this build, on a socket of its own.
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
    // The reader on the shared-memory plane is what `ForwarderClient::connect` attaches over.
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
    // The ring's control socket is under this process's `$XDG_RUNTIME_DIR`,
    // so the daemon shares it; its PIB stays the isolated one (`file`
    // recorded, no kept key: no keeper is ever asked).
    let mut fwd = common::isolated_fwd(dir.path(), &conf);
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        fwd.env("XDG_RUNTIME_DIR", runtime);
    }
    let child = fwd.spawn().expect("spawn ndn-fwd");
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

impl Daemon {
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

    /// Wait for a `side/list` that holds every one of `want`.
    async fn side_has(&self, what: &str, want: &[&str]) -> String {
        let end = Instant::now() + Duration::from_secs(15);
        loop {
            let text = self.side().await;
            if want.iter().all(|w| text.contains(w)) {
                return text;
            }
            assert!(
                Instant::now() < end,
                "{what}: side/list never held {want:?}:\n{text}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn frame(class: SideClass, id: u64, tag: u8) -> Bytes {
    let mut v = SideHeader::new(class, SideKind::Data, id)
        .expect("DATA on its class")
        .encode()
        .to_vec();
    v.resize(64, tag);
    Bytes::from(v)
}

fn attach_params(route: u64, ring: &Name) -> ControlParameters {
    ControlParameters {
        ring_name: Some(ring.encode_to_tlv()),
        ring_secret: Some(Bytes::copy_from_slice(&SECRET)),
        ring_relay_secret: Some(Bytes::copy_from_slice(&RELAY_SECRET)),
        route_id: Some(Bytes::copy_from_slice(&route.to_be_bytes())),
        ..Default::default()
    }
}

/// `module/verb` as `client` sends it: the status, and the answer.
async fn command(
    client: &ForwarderClient,
    verb: &str,
    params: &ControlParameters,
) -> (u64, String, ControlParameters) {
    let (code, text, content) = client
        .mgmt
        .send_cmd_raw("side", verb, Some(params))
        .await
        .expect("the command is answered");
    let body = ControlResponse::decode(content)
        .ok()
        .and_then(|r| r.body)
        .unwrap_or_default();
    (code, text, body)
}

/// A reader asks for `/chan/sess/<tail>`, the registrant answers with the session Data labelled
/// `ROUTE` (the route is installed with the ring as its source, the reader as its sink).
async fn session(reader: &ForwarderClient, registrant: &ForwarderClient, tail: &str) {
    let name: Name = format!("/chan/sess/{tail}").parse().unwrap();
    let interest = InterestBuilder::new(name.clone())
        .lifetime(Duration::from_secs(4))
        .build();
    reader.send(interest).await.expect("the reader asks");
    within(10, "the Interest reaches the registrant", registrant.recv())
        .await
        .expect("the registrant's face is open");
    let data = encode_lp_with_headers(
        &DataBuilder::new(name, b"session").sign_digest_sha256(),
        &LpHeaders {
            side_route: Some(SideRoute {
                id: ROUTE,
                ttl_secs: 300,
            }),
            ..LpHeaders::default()
        },
    );
    registrant.send(data).await.expect("the registrant answers");
    within(10, "the Data reaches the reader", reader.recv())
        .await
        .expect("the reader's face is open");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_write_into_a_ring_reaches_a_local_reader_and_a_second_sink_and_both_are_counted() {
    let daemon = daemon().await;
    let ring_name: Name = format!("/ndn-ring/e2e/{}", std::process::id())
        .parse()
        .unwrap();

    // The ring's owner: a pair of lanes in this process, with a relay slot.
    let owner = RingFace::offer_with(
        FaceId(9_000),
        &ring_name,
        &SECRET,
        1_200,
        &RingConfig {
            relay_secret: Some(RELAY_SECRET),
            ..RingConfig::default()
        },
    )
    .await
    .expect("the ring is offered");
    let view = owner.relay_view().expect("a ring with a relay slot");

    // The registrant: one face of the daemon (the unix socket) that sends the command and answers
    // the session Data, so the command arrives on the face the Data comes from.
    let registrant = ForwarderClient::connect_unix_only(&daemon.socket)
        .await
        .expect("the registrant connects");
    registrant
        .register_prefix(&"/chan".parse().unwrap())
        .await
        .expect("the registrant serves /chan");

    // A ring that is not served here is 404; the ring that is served attaches.
    let nowhere: Name = "/ndn-ring/e2e/nowhere".parse().unwrap();
    let (code, text, _) =
        command(&registrant, "ring-attach", &attach_params(ROUTE, &nowhere)).await;
    assert_eq!(code, 404, "{text}");
    let (code, text, answer) = command(
        &registrant,
        "ring-attach",
        &attach_params(ROUTE, &ring_name),
    )
    .await;
    assert_eq!(code, 200, "{text}");
    let ring_face = answer.face_id.expect("the answer names the new face");
    assert!(view.attached(), "the daemon holds the ring's relay slot");

    // The id is bound: a second binding of it, by another face, is 409 and costs the ring nothing.
    let other = ForwarderClient::connect_unix_only(&daemon.socket)
        .await
        .expect("another connection");
    let (code, text, _) = command(&other, "ring-attach", &attach_params(ROUTE, &ring_name)).await;
    assert_eq!(code, 409, "{text}");
    let (code, text, _) = command(&other, "ring-detach", &attach_params(ROUTE, &ring_name)).await;
    assert_eq!(code, 409, "another face cannot detach it: {text}");
    daemon
        .side_has("the binding", &["rings=1", &format!("face={ring_face}")])
        .await;

    // Two readers of the daemon: one on the shared-memory data plane, one on the unix socket.
    let local = ForwarderClient::connect(&daemon.socket)
        .await
        .expect("the local reader connects");
    assert!(
        local.is_shm(),
        "the local reader is on the shared-memory plane"
    );
    let linked = ForwarderClient::connect_unix_only(&daemon.socket)
        .await
        .expect("the second reader connects");
    for (name, r) in [("local", &local), ("second", &linked)] {
        r.open_side();
        assert!(r.side_open(), "the {name} reader carries channel frames");
    }
    session(&local, &registrant, "local").await;
    session(&linked, &registrant, "second").await;
    let text = daemon
        .side_has("both sinks", &["ring=yes", "rings=1"])
        .await;
    let route_line = text
        .lines()
        .find(|l| l.starts_with("route id=7e57000000000042"))
        .unwrap_or_else(|| panic!("no route line:\n{text}"));
    assert!(
        route_line.contains(&format!("source={ring_face}")),
        "the ring is the source, not the registrant: {route_line}"
    );
    assert_eq!(
        route_line.matches('(').count(),
        2,
        "two sinks: {route_line}"
    );

    // A Keep of a sink goes up to the ring face: the owner reads it as a word in the relay's page,
    // with the datagram limit of the sinks.
    let keep = Bytes::copy_from_slice(
        &UpRecord {
            id: ROUTE,
            op: UpOp::Keep,
        }
        .encode(),
    );
    local
        .send_side(keep, SideClass::Datagram)
        .await
        .expect("the reader keeps the route");
    let end = Instant::now() + Duration::from_secs(10);
    while view.keeps() == 0 || view.sink_limit() == 0 {
        assert!(
            Instant::now() < end,
            "the Keep never reached the ring's page (keeps {}, sink_limit {})",
            view.keeps(),
            view.sink_limit()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // One write of each class into the ring reaches both readers.
    let datagram = frame(SideClass::Datagram, ROUTE, 0xD1);
    let stream = frame(SideClass::Stream, ROUTE, 0x51);
    owner
        .forward_side(datagram.clone(), SideClass::Datagram)
        .expect("the datagram is written");
    owner
        .forward_side(stream.clone(), SideClass::Stream)
        .expect("the stream frame is written");
    for (name, reader) in [("local", &local), ("second", &linked)] {
        let mut got = Vec::new();
        for _ in 0..2 {
            let (frame, from) = within(
                10,
                &format!("the {name} reader's frame"),
                reader.recv_side(),
            )
            .await
            .expect("the reader's face is open");
            assert_eq!(
                from.0, ring_face,
                "the frame arrived over the ring's face: {from}"
            );
            got.push(frame);
        }
        got.sort();
        let mut want = vec![datagram.clone(), stream.clone()];
        want.sort();
        assert_eq!(got, want, "the {name} reader got both frames, each once");
    }

    // A frame of another id from the ring is another channel's: wrong_source, and no sink sees it.
    owner
        .forward_side(
            frame(SideClass::Datagram, ROUTE + 1, 0xEE),
            SideClass::Datagram,
        )
        .expect("the stray frame is written");

    // The counters of both lanes and both sinks: the Keep, the two frames and the stray one came
    // in; the two frames went out to each of the two sinks.
    let text = daemon
        .side_has(
            "the counters",
            &[
                "frames_in=4",
                "frames_out=4",
                "wrong_source=1",
                "stream_held=0",
            ],
        )
        .await;
    assert!(
        text.contains(&format!("frames=2 bytes={}", 2 * 64)),
        "the route counted the two frames of its id: {text}"
    );

    // Detach by the registrant: the binding, the route and the face go, and the relay slot is free.
    let (code, text, answer) = command(
        &registrant,
        "ring-detach",
        &attach_params(ROUTE, &ring_name),
    )
    .await;
    assert_eq!(code, 200, "{text}");
    assert_eq!(answer.face_id, Some(ring_face));
    let text = daemon.side_has("the detach", &["rings=0"]).await;
    assert!(
        !text.contains("route id=7e57000000000042"),
        "the ring's route went with it:\n{text}"
    );
    let end = Instant::now() + Duration::from_secs(10);
    while view.attached() {
        assert!(Instant::now() < end, "the relay slot is never freed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
