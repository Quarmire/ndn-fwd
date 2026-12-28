//! A program that sends and never reads: what it does not take is lost to it, and nobody else waits
//! for it. On one real `ndn-fwd`, with one pipeline thread (as on a phone and in ndn-agent) and with
//! several.
#![cfg(unix)]

mod common;

use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_app::{Connection, Consumer, DemuxConnection, IpcConnection};
use ndn_ipc::ForwarderClient;
use ndn_packet::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_transport::{FaceId, Transport};

fn n(uri: &str) -> Name {
    uri.parse().unwrap()
}

struct Daemon {
    child: Child,
    dir: tempfile::TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    /// With so many pipeline threads (0: as many as the machine has).
    async fn start(threads: usize) -> Daemon {
        let dir = tempfile::tempdir().unwrap();
        let (sock, conf) = (dir.path().join("fwd.sock"), dir.path().join("fwd.toml"));
        let text = format!(
            "[engine]\npipeline_threads = {threads}\n\n\
             [management]\nface_socket = \"{}\"\n\n\
             [[face]]\nkind = \"udp\"\nbind = \"127.0.0.1:0\"\n\n\
             [security.mgmt]\nrequire_signed_commands = false\n",
            sock.display(),
        );
        std::fs::write(&conf, text).unwrap();
        let mut cmd = common::isolated_fwd(dir.path(), &conf);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let child = cmd.spawn().expect("ndn-fwd starts");
        let daemon = Daemon { child, dir };
        for _ in 0..200 {
            if sock.exists() {
                tokio::time::sleep(Duration::from_millis(150)).await;
                return daemon;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("ndn-fwd never bound its socket");
    }

    fn socket(&self) -> String {
        let socket = self.dir.path().join("fwd.sock");
        socket.to_str().unwrap().to_owned()
    }

    async fn program(&self) -> Arc<DemuxConnection> {
        let client = ForwarderClient::connect_unix_only(self.socket()).await;
        let conn = Arc::new(IpcConnection::new(client.unwrap()));
        DemuxConnection::new(conn as Arc<dyn Connection>)
    }

    /// A program that serves `/echo`, for as long as the result is kept.
    async fn echo(&self) -> impl Sized + use<> {
        let program = self.program().await;
        program.register_prefix(&n("/echo")).await.unwrap();
        let serves = program.serve_scoped(n("/echo"), |interest, reply| async move {
            let name = interest.name.as_ref().clone();
            let _ = reply.respond(name, Bytes::from_static(b"here")).await;
        });
        (program, serves)
    }
}

/// An Interest nobody answers: a Nack comes back.
fn nobodys(i: u64) -> Bytes {
    InterestBuilder::new(n("/nobody").append(format!("{i}"))).build()
}

/// How the program that never reads is connected.
#[derive(Clone, Copy, Debug)]
enum By {
    Socket,
    #[cfg(feature = "spsc-shm")]
    SharedMemory,
}

enum Mute {
    Socket(ndn_face::local::IpcFace),
    SharedMemory(ForwarderClient),
}

impl Mute {
    async fn connect(d: &Daemon, by: By) -> Mute {
        match by {
            By::Socket => {
                let face = ndn_face::local::ipc_face_connect(FaceId(0), &d.socket()).await;
                Mute::Socket(face.unwrap())
            }
            #[cfg(feature = "spsc-shm")]
            By::SharedMemory => {
                ndn_ipc_shm::install();
                let client = ForwarderClient::connect_unix_only(d.socket()).await;
                Mute::SharedMemory(client.unwrap().require_shm().await.unwrap())
            }
        }
    }

    async fn send(&self, packet: Bytes) {
        match self {
            Mute::Socket(face) => face.send_bytes(packet).await.unwrap(),
            Mute::SharedMemory(client) => client.send(packet).await.unwrap(),
        }
    }
}

/// While a program floods the daemon and reads nothing, another makes its round trips. (Each further
/// packet to the first cost everybody 100 ms once: none of these came back.)
async fn others_go_on(threads: usize, by: By) {
    let d = Daemon::start(threads).await;
    let _echo = d.echo().await;
    let mut asks = Consumer::new(d.program().await as Arc<dyn Connection>);
    let mute = Mute::connect(&d, by).await;
    let floods = tokio::spawn(async move {
        for i in 0.. {
            mute.send(nobodys(i)).await;
            // More than its face, its socket and its queue hold, and then 2,000 a second.
            if i > 20_000 {
                tokio::time::sleep(Duration::from_micros(500)).await;
            }
        }
    });
    tokio::time::sleep(Duration::from_secs(2)).await;

    let (began, mut worst) = (Instant::now(), Duration::ZERO);
    for i in 0..300 {
        let asked = Instant::now();
        let name = n("/echo").append(format!("{i}"));
        let data = tokio::time::timeout(Duration::from_secs(10), asks.fetch(name)).await;
        data.expect("within 10 s").expect("an answer");
        worst = worst.max(asked.elapsed());
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let took = began.elapsed();
    eprintln!("{by:?}, {threads} threads: 300 round trips in {took:?}, the worst {worst:?}");
    assert!(!floods.is_finished());
    floods.abort();
    assert!(
        took < Duration::from_secs(20),
        "{took:?}, the worst {worst:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_waits_for_a_program_that_does_not_read_its_socket() {
    others_go_on(1, By::Socket).await;
    others_go_on(0, By::Socket).await;
}

#[cfg(feature = "spsc-shm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_waits_for_a_program_that_does_not_read_its_shared_memory() {
    others_go_on(1, By::SharedMemory).await;
    others_go_on(0, By::SharedMemory).await;
}

/// A program that reads loses nothing of 2,000 answers that come at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_to_a_program_that_reads_arrives() {
    const BURST: u64 = 2_000;
    for threads in [1, 0] {
        let d = Daemon::start(threads).await;
        let client = ForwarderClient::connect_unix_only(d.socket()).await;
        let client = Arc::new(client.unwrap());
        let sends = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                for i in 0..BURST {
                    client.send(nobodys(i)).await.unwrap();
                }
            }
        });
        for got in 0..BURST {
            let next = tokio::time::timeout(Duration::from_secs(10), client.recv()).await;
            assert!(next.is_ok_and(|p| p.is_some()), "{got} of {BURST}");
        }
        sends.await.unwrap();
    }
}
