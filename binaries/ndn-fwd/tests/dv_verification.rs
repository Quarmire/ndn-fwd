//! `[routing.dv.trust]` does what it says, on real daemons: DV starts only
//! with a mode the operator chose and everything that mode needs, and says
//! all that is missing at once; `static` and `lvs` daemons that have it
//! converge. (What a forger can and cannot do is ndn-routing's
//! `tests/dv_verification.rs`.)

mod common;

use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

use ndn_ipc::MgmtClient;
use ndn_packet::Name;
use ndn_security::cert_name::new_key_name;
use ndn_security::{Ed25519Signer, FilePib, KeyStore, SecurityManager, spki};

const YEAR_MS: u64 = 365 * 24 * 3600 * 1000;
/// RIB origin of DV routes.
const ORIGIN_DVR: u64 = 127;

fn name(s: &str) -> Name {
    s.parse().expect("valid name")
}

/// Kills the forwarder when the test ends, pass or fail.
struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An empty PIB at `<dir>/pib`.
fn empty_pib(dir: &Path) -> FilePib {
    FilePib::create(dir.join("pib"), None, KeyStore::File).unwrap()
}

/// What `ndn-sec keygen <identity>` leaves in `pib`: a key and its
/// self-signed certificate. The key's name and its raw public key.
fn keygen(pib: &FilePib, identity: &str) -> (Name, [u8; 32]) {
    let key = new_key_name(&name(identity)).unwrap();
    let signer = pib.generate_ed25519(&key).unwrap();
    let public = signer.public_key_bytes();
    let mgr = SecurityManager::new();
    mgr.install_signer(signer);
    let cert = mgr
        .issue_self_signed(&key, spki::wrap_ed25519(&public), YEAR_MS)
        .unwrap();
    pib.store_cert(&key, &cert).unwrap();
    (key, public)
}

/// A `[[routing.dv.trust.trusted_key]]` whose file holds `content`.
fn trusted_key(dir: &Path, key: &str, content: &[u8]) -> String {
    let file = dir.join("peer.pub");
    std::fs::write(&file, content).expect("write key");
    format!(
        "[[routing.dv.trust.trusted_key]]\nname = \"{key}\"\npublic_key_file = \"{}\"\n",
        file.display()
    )
}

/// A daemon's config: DV router `/net/<id>` with `dv` ending it.
fn config(dir: &Path, id: &str, dv: &str) -> PathBuf {
    config_on(dir, id, "127.0.0.1:0", dv)
}

/// [`config`], listening on `address`.
fn config_on(dir: &Path, id: &str, address: &str, dv: &str) -> PathBuf {
    let conf = dir.join("fwd.toml");
    std::fs::write(
        &conf,
        format!(
            "[management]\nface_socket = \"{sock}\"\n\n\
             [[face]]\nkind = \"udp\"\nbind = \"{address}\"\n\n\
             [security]\npib_path = \"{pib}\"\nprofile = \"default\"\n\n\
             [routing.dv]\nenabled = true\nnetwork = \"/net\"\nrouter = \"/net/{id}\"\n\
             adv_sync_secs = 1\npfx_sync_secs = 1\n{dv}",
            sock = dir.join("fwd.sock").display(),
            pib = dir.join("pib").display(),
        ),
    )
    .expect("write config");
    conf
}

/// The daemon, all it says going to `<dir>/log`.
fn start(dir: &Path, conf: &Path) -> Reap {
    let log = std::fs::File::create(dir.join("log")).expect("log file");
    Reap(
        common::isolated_fwd(dir, conf)
            .env("RUST_LOG", "info,routing.dv=debug")
            .stdout(log.try_clone().expect("log file"))
            .stderr(log)
            .spawn()
            .expect("spawn ndn-fwd"),
    )
}

/// What the daemon said as it refused to start.
fn refusal(dir: &Path, conf: &Path) -> String {
    let mut daemon = start(dir, conf);
    let sock = dir.join("fwd.sock");
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = daemon.0.try_wait().expect("wait") {
            break status;
        }
        assert!(
            Instant::now() < deadline && std::os::unix::net::UnixStream::connect(&sock).is_err(),
            "the daemon started"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
    said(dir)
}

fn said(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("log")).expect("log")
}

async fn client(dir: &Path) -> MgmtClient {
    let sock = dir.join("fwd.sock");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(client) = MgmtClient::connect(sock.to_str().unwrap()).await {
            return client;
        }
        assert!(Instant::now() < deadline, "no daemon at {}", sock.display());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The reference demands a choice too (`KeyChainUri` is "undefined" unless
/// set, `ndnd/dv/config/config.go`).
#[test]
fn without_a_trust_mode_dv_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    empty_pib(dir.path());
    let said = refusal(dir.path(), &config(dir.path(), "a", ""));
    assert!(
        said.contains("[routing.dv.trust] mode is not set"),
        "{said}"
    );
    for mode in ["static", "lvs", "insecure"] {
        assert!(said.contains(&format!("mode = \"{mode}\"")), "{said}");
    }
}

#[test]
fn an_unknown_trust_mode_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    empty_pib(dir.path());
    let conf = config(dir.path(), "a", "[routing.dv.trust]\nmode = \"statik\"\n");
    let said = refusal(dir.path(), &conf);
    assert!(said.contains("mode = \"statik\" is none of"), "{said}");
}

/// One refusal names all that is missing, and how to come by it.
#[test]
fn static_without_keys_is_refused_with_all_that_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    empty_pib(dir.path());
    let conf = config(dir.path(), "a", "[routing.dv.trust]\nmode = \"static\"\n");
    let said = refusal(dir.path(), &conf);
    assert!(said.contains("no key of /net/a/32=DV"), "{said}");
    assert!(said.contains("keygen /net/a/32=DV"), "{said}");
    assert!(said.contains("no trusted key"), "{said}");
    assert!(said.contains("[[routing.dv.trust.trusted_key]]"), "{said}");
}

/// A trusted key that is not there, is no key, or names no router is not
/// skipped.
#[test]
fn a_bad_trusted_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let pib = empty_pib(dir.path());
    keygen(&pib, "/net/a/32=DV");
    let mode = "[routing.dv.trust]\nmode = \"static\"\n";
    let refused = |keys: &str| {
        refusal(
            dir.path(),
            &config(dir.path(), "a", &format!("{mode}{keys}")),
        )
    };
    let peer = "/net/b/32=DV/KEY/k";

    let absent = refused(&format!(
        "[[routing.dv.trust.trusted_key]]\nname = \"{peer}\"\npublic_key_file = \"/nowhere\"\n"
    ));
    assert!(absent.contains("/nowhere"), "{absent}");
    let garbled = refused(&trusted_key(dir.path(), peer, b"not a key"));
    assert!(garbled.contains("holds no public key"), "{garbled}");
    let nameless = refused(&trusted_key(dir.path(), "no slash", &[7; 32]));
    assert!(nameless.contains("`no slash`"), "{nameless}");
    // Whom would it speak for?
    let nobody = refused(&trusted_key(dir.path(), "/net/b/KEY/k", &[7; 32]));
    assert!(nobody.contains("<router>/32=DV/KEY/<key-id>"), "{nobody}");
    // This router's own key verifies no other.
    let (own, public) = keygen(&pib, "/net/a/32=DV");
    let own = refused(&trusted_key(dir.path(), &own.to_string(), &public));
    assert!(own.contains("no trusted key"), "{own}");
}

/// `lvs` does not fall back to verifying nothing.
#[test]
fn lvs_without_a_usable_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let pib = empty_pib(dir.path());
    keygen(&pib, "/net/a/32=DV");
    let key = trusted_key(dir.path(), "/net/b/32=DV/KEY/k", &{
        let other = tempfile::tempdir().unwrap();
        keygen(&empty_pib(other.path()), "/net/b/32=DV").1
    });
    let refused = |schema: &str| {
        let dv = format!("[routing.dv.trust]\nmode = \"lvs\"\n{schema}{key}");
        refusal(dir.path(), &config(dir.path(), "a", &dv))
    };

    let unset = refused("");
    assert!(unset.contains("schema_file is not set"), "{unset}");
    let absent = refused("schema_file = \"/nowhere.tlv\"\n");
    assert!(absent.contains("/nowhere.tlv"), "{absent}");
    let garbled = dir.path().join("schema.tlv");
    std::fs::write(&garbled, b"no schema").unwrap();
    let garbled = refused(&format!("schema_file = \"{}\"\n", garbled.display()));
    assert!(garbled.contains("is no LVS schema"), "{garbled}");
}

/// The reference's own schema (`ndnd/dv/config/schema.tlv`, commit fcb26af)
/// ties each key to its router: over UDP, `b` with its key is a neighbour,
/// and `c`, though its key is listed too, is not `b`.
#[test]
fn by_the_references_schema_a_key_signs_as_its_own_router_only() {
    use base64::Engine as _;
    use ndn_packet::encode::{DataBuilder, InterestBuilder};
    use ndn_security::SignWith as _;

    let dir = tempfile::tempdir().unwrap();
    keygen(&empty_pib(dir.path()), "/net/a/32=DV");
    let schema = dir.path().join("schema.tlv");
    let text = include_str!("fixtures/ndnd-dv-schema.b64").replace('\n', "");
    let binary = base64::engine::general_purpose::STANDARD.decode(text);
    std::fs::write(&schema, binary.unwrap()).unwrap();
    let mut dv = format!(
        "[routing.dv.trust]\nmode = \"lvs\"\nschema_file = \"{}\"\n",
        schema.display()
    );
    let mut key = |id: &str, seed: u8| {
        // The schema names keys by their certificates.
        let cert = format!("/net/{id}/32=DV/KEY/k/NA/v=1");
        let key = Ed25519Signer::from_seed(&[seed; 32], name(&cert));
        let file = dir.path().join(format!("{id}.pub"));
        std::fs::write(&file, key.public_key_bytes()).unwrap();
        dv.push_str(&format!(
            "[[routing.dv.trust.trusted_key]]\nname = \"{cert}\"\npublic_key_file = \"{}\"\n",
            file.display()
        ));
        key
    };
    let (b, c) = (key("b", 2), key("c", 3));
    let address = std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .expect("a free port");
    let conf = config_on(dir.path(), "a", &address.to_string(), &dv);
    let _daemon = start(dir.path(), &conf);

    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    // Until the daemon says `expected` `times` times, what `signer` has to
    // say as `/net/b`, started at `boot`.
    let as_b_since = |boot: u64, signer: &Ed25519Signer, expected: &str, times: usize| {
        let state = ndn_sync::StateEntry {
            name: name("/net/b"),
            boot,
            seq: 1,
        };
        let state = ndn_sync::encode_svs_data(&[state]);
        let deadline = Instant::now() + Duration::from_secs(30);
        while said(dir.path()).matches(expected).count() < times {
            assert!(Instant::now() < deadline, "{}", said(dir.path()));
            let data = DataBuilder::new(name("/localhop/net/b/32=DV/32=ADV/32=SYNC"), &state)
                .sign_with_sync(signer)
                .unwrap();
            let sync = InterestBuilder::new(name("/localhop/net/32=DV/32=ADS/32=ACT"))
                .hop_limit(2)
                .app_parameters(data.to_vec())
                .build();
            let _ = peer.send_to(&sync, address);
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let as_b = |signer, expected| as_b_since(5, signer, expected, 1);
    as_b(&c, "may not sign for /net/b");
    const HEARD: &str = "neighbour face binding changed";
    assert!(!said(dir.path()).contains(HEARD), "c passed for b");
    // If it is this router's clock that is wrong, it hears nobody: that is
    // said aloud, once.
    let ahead = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 2 * 86_400;
    as_b_since(ahead, &b, "err=refused: it says", 3);
    let warned = said(dir.path())
        .lines()
        .filter(|line| line.contains("WARN") && line.contains("more than a day ahead"))
        .count();
    assert_eq!(warned, 1, "{}", said(dir.path()));
    as_b(&b, HEARD);
}

/// The explicit opt-out needs no key, and is warned of.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn insecure_starts_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    empty_pib(dir.path());
    let conf = config(dir.path(), "a", "[routing.dv.trust]\nmode = \"insecure\"\n");
    let _daemon = start(dir.path(), &conf);
    let status = client(dir.path()).await.routing_dvr_status().await;
    assert!(status.expect("DV runs").is_ok());
    let said = said(dir.path());
    assert!(
        said.contains("WARN") && said.contains("anyone who can reach this router"),
        "{said}"
    );
}

/// Three daemons in a line, each trusting the DV keys of the others: `a`
/// learns the prefix an application of `c` serves, whose Prefix Data comes
/// through `b`'s forwarder, which itself trusts none of these keys. Each has
/// an address of its own, or `b` would take the other two for one node and
/// forward nothing between them; only Linux has all of 127/8 on its loopback.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_static_daemons_in_a_line_converge() {
    struct Node {
        id: &'static str,
        address: std::net::SocketAddr,
        dir: tempfile::TempDir,
        key: Name,
        public: [u8; 32],
    }
    let nodes: Vec<Node> = ["a", "b", "c"]
        .into_iter()
        .zip(["127.0.0.2:0", "127.0.0.3:0", "127.0.0.4:0"])
        .map(|(id, any_port)| {
            let dir = tempfile::tempdir().unwrap();
            let (key, public) = keygen(&empty_pib(dir.path()), &format!("/net/{id}/32=DV"));
            Node {
                id,
                address: std::net::UdpSocket::bind(any_port)
                    .and_then(|s| s.local_addr())
                    .expect("a free port"),
                dir,
                key,
                public,
            }
        })
        .collect();
    let mut running = Vec::new();
    for (own, node) in nodes.iter().enumerate() {
        let mut dv = String::from("[routing.dv.trust]\nmode = \"static\"\n");
        for (other, peer) in nodes.iter().enumerate().filter(|(i, _)| *i != own) {
            let file = node.dir.path().join(format!("{}.pub", peer.id));
            std::fs::write(&file, peer.public).unwrap();
            dv.push_str(&format!(
                "[[routing.dv.trust.trusted_key]]\nname = \"{}\"\npublic_key_file = \"{}\"\n",
                peer.key,
                file.display()
            ));
            if own.abs_diff(other) == 1 {
                dv.push_str(&format!(
                    "[[routing.dv.neighbor]]\nname = \"/net/{}\"\n\
                     face_uri = \"udp4://{}\"\n",
                    peer.id, peer.address
                ));
            }
        }
        running.push(start(
            node.dir.path(),
            &config_on(node.dir.path(), node.id, &node.address.to_string(), &dv),
        ));
    }

    let served = name("/shop");
    let app = client(nodes[2].dir.path()).await;
    app.route_add(&served, None, 0)
        .await
        .expect("register the prefix");
    let a = client(nodes[0].dir.path()).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let rib = a.rib_list().await.expect("rib/list");
        if rib
            .iter()
            .any(|e| e.name == served && e.routes.iter().any(|r| r.origin == ORIGIN_DVR))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a has no DV route for {served}; a: {}\nb: {}",
            said(nodes[0].dir.path()),
            said(nodes[1].dir.path())
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
