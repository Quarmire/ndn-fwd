//! A name a received packet chose never commands a running `ndn-fwd`: neither
//! through the daemon's own certificate fetcher (a neighbour answers with a
//! KeyLocator under `/localhost/nfd`, on a forwarder that takes unsigned
//! commands), nor through a program on the operator's own socket, whose
//! unsigned commands the daemon always takes, under the shipped
//! configuration.
mod common;

use std::process::Child;
use std::time::Duration;

use ndn_app::{Consumer, Node};
use ndn_config::ControlParameters;
use ndn_ipc::MgmtClient;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::lp::{LpPacket, is_lp_packet};
use ndn_packet::{Data, Interest, Name, SignatureType};
use ndn_security::{Ed25519Signer, Signer, TrustSchema, Validator};

fn n(uri: &str) -> Name {
    uri.parse().unwrap()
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

/// `ndn-fwd` with a UDP listener and `security` in its configuration.
async fn daemon(security: &str) -> Daemon {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("fwd.sock");
    let conf = dir.path().join("fwd.toml");
    std::fs::write(
        &conf,
        format!(
            "[management]\nface_socket = \"{sock}\"\n\n\
             [[face]]\nkind = \"udp\"\nbind = \"127.0.0.1:0\"\n\n{security}",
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
    async fn management(&self) -> MgmtClient {
        MgmtClient::connect(&self.socket)
            .await
            .expect("management connection")
    }

    async fn assert_untouched(&self) {
        let mgmt = self.management().await;
        mgmt.status().await.expect("management still answers");
        let routes = mgmt.rib_list().await.expect("rib/list");
        assert!(
            routes.iter().all(|r| r.name != n("/x")),
            "a packet's name registered /x on this forwarder"
        );
    }
}

/// `/localhost/nfd/rib/register/<name=/x>` and `/localhost/nfd/status/shutdown`,
/// bare and in a key's shape.
fn commands() -> Vec<Name> {
    let x = ControlParameters {
        name: Some(n("/x")),
        ..Default::default()
    };
    vec![
        n("/localhost/nfd/rib/register").append(x.encode().as_ref()),
        n("/localhost/nfd/rib/register")
            .append(x.encode().as_ref())
            .append("KEY")
            .append("k"),
        n("/localhost/nfd/status/shutdown"),
        n("/localhost/nfd/status/shutdown/KEY/k"),
    ]
}

/// `name`'s Data, signed by a key it says is named `locator`.
fn data_naming(name: Name, locator: &Name) -> bytes::Bytes {
    let signer = Ed25519Signer::from_seed(&[66; 32], locator.clone());
    DataBuilder::new(name, b"photo").sign_sync(
        SignatureType::SignatureEd25519,
        Some(locator),
        |region| signer.sign_sync(region).unwrap(),
    )
}

#[tokio::test]
async fn a_neighbours_key_locator_commands_nothing() {
    let daemon = daemon(
        "[security]\nprofile = \"accept-signed\"\n\n\
         [security.mgmt]\nrequire_signed_commands = false\n",
    )
    .await;
    let neighbour = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mgmt = daemon.management().await;
    let face = mgmt
        .face_create(&format!("udp4://{}", neighbour.local_addr().unwrap()))
        .await
        .expect("a face to the neighbour")
        .face_id;
    mgmt.route_add(&n("/home"), face, 0)
        .await
        .expect("a route to the neighbour");
    let mut consumer = Consumer::connect(&daemon.socket).await.expect("consumer");

    for (i, locator) in commands().into_iter().enumerate() {
        let asks = consumer.fetch_with(
            InterestBuilder::new(n(&format!("/home/photo/{i}"))).lifetime(Duration::from_secs(1)),
        );
        let answers = async {
            let mut buf = vec![0u8; 9000];
            loop {
                let (len, from) = neighbour.recv_from(&mut buf).await.unwrap();
                let mut wire = bytes::Bytes::copy_from_slice(&buf[..len]);
                if is_lp_packet(&wire) {
                    let Some(fragment) = LpPacket::decode(wire).unwrap().fragment else {
                        continue;
                    };
                    wire = fragment;
                }
                let Ok(asked) = Interest::decode(wire) else {
                    continue;
                };
                if asked.name.has_prefix(&n("/home/photo")) {
                    let data = data_naming((*asked.name).clone(), &locator);
                    neighbour.send_to(&data, from).await.unwrap();
                    return;
                }
            }
        };
        let (told, ()) = tokio::join!(asks, answers);
        assert!(told.is_err(), "Data signed under {locator} is not taken");
        tokio::time::sleep(Duration::from_millis(300)).await;
        daemon.assert_untouched().await;
    }
}

#[tokio::test]
async fn a_key_locator_commands_nothing_through_the_operators_program() {
    let daemon = daemon("").await;
    let node = Node::connect(&daemon.socket).await.expect("a program");
    for locator in commands() {
        let validator = Validator::new(TrustSchema::accept_all());
        let fetcher = ndn_app::demux_cert_fetcher(node.demux(), validator.cert_cache_arc());
        assert!(validator.set_cert_fetcher(fetcher).is_ok());
        let data = Data::decode(data_naming(n("/home/photo"), &locator)).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), validator.validate_chain(&data)).await;
        daemon.assert_untouched().await;
    }
}
