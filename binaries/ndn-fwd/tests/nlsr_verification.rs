//! `[routing.nlsr] permissive_validation` does what it says, on real
//! daemons: unset, NLSR starts only with a router key and an anchor in the
//! PIB, and two daemons that have them converge; set, it starts with
//! nothing. (What a forger can and cannot do is ndn-routing's
//! `tests/nlsr_verification.rs`.)

mod common;

use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

use ndn_ipc::MgmtClient;
use ndn_packet::Name;
use ndn_security::cert_name::new_key_name;
use ndn_security::{Certificate, FilePib, KeyStore, SecurityManager, Signer as _};

const YEAR_MS: u64 = 365 * 24 * 3600 * 1000;
const SITE: &str = "/net/site";
const OPERATOR: &str = "/net/site/%C1.Operator/op";
/// RIB origin of NLSR routes.
const ORIGIN_NLSR: u64 = 128;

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

/// A network's root, site and operator, as `NLSR/docs/SECURITY-CONFIG.rst`
/// lays them out.
struct Network {
    mgr: SecurityManager,
    root: Certificate,
    issuers: Vec<Certificate>,
    operator_key: Name,
}

impl Network {
    async fn new() -> Self {
        let mgr = SecurityManager::new();
        let key = new_key_name(&name("/net")).unwrap();
        mgr.generate_ecdsa_p256(key.clone()).unwrap();
        let public = mgr.get_signer_sync(&key).unwrap().public_key().unwrap();
        let root = mgr.issue_self_signed(&key, public, YEAR_MS).unwrap();
        let mut issuer = key;
        let mut issuers = Vec::new();
        for identity in [SITE, OPERATOR] {
            let key = new_key_name(&name(identity)).unwrap();
            mgr.generate_ecdsa_p256(key.clone()).unwrap();
            let public = mgr.get_signer_sync(&key).unwrap().public_key().unwrap();
            issuers.push(mgr.certify(&key, public, &issuer, YEAR_MS).await.unwrap());
            issuer = key;
        }
        Self {
            mgr,
            root,
            issuers,
            operator_key: issuer,
        }
    }

    /// A PIB with `router`'s key, certified by the operator, and the
    /// certificates above it; no anchor.
    async fn pib(&self, dir: &Path, router: &str) -> FilePib {
        let pib = FilePib::create(dir.join("pib"), None, KeyStore::File).unwrap();
        let key = new_key_name(&name(router)).unwrap();
        let public = pib.generate_ecdsa_p256(&key).unwrap().public_key().unwrap();
        let cert = self
            .mgr
            .certify(&key, public, &self.operator_key, YEAR_MS)
            .await
            .unwrap();
        pib.store_cert(&key, &cert).unwrap();
        let issuers: Vec<ndn_packet::Data> = self
            .issuers
            .iter()
            .map(|c| ndn_packet::Data::decode(c.data_wire().unwrap()).unwrap())
            .collect();
        ndn_cert::issuers::keep_issuer_certs(pib.root(), &issuers).unwrap();
        pib
    }
}

/// A daemon's config: `router`, listening on `port` (0: any), with `nlsr`
/// ending its `[routing.nlsr]`.
fn config(dir: &Path, router: &str, port: u16, nlsr: &str) -> PathBuf {
    let conf = dir.join("fwd.toml");
    std::fs::write(
        &conf,
        format!(
            "[management]\nface_socket = \"{sock}\"\n\n\
             [[face]]\nkind = \"udp\"\nbind = \"127.0.0.1:{port}\"\n\n\
             [security]\npib_path = \"{pib}\"\nprofile = \"default\"\n\n\
             [routing.nlsr]\nenabled = true\nnetwork = \"/net\"\nrouter = \"{router}\"\n\
             hello_interval_secs = 1\nsync_interest_lifetime_ms = 6000\n{nlsr}",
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
            .stdout(log.try_clone().expect("log file"))
            .stderr(log)
            .spawn()
            .expect("spawn ndn-fwd"),
    )
}

/// What the daemon said as it refused to start.
fn refusal(dir: &Path, conf: &Path) -> String {
    let mut daemon = start(dir, conf);
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = daemon.0.try_wait().expect("wait") {
            break status;
        }
        assert!(Instant::now() < deadline, "the daemon started");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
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

const ROUTER: &str = "/net/site/%C1.Router/a";

#[tokio::test]
async fn without_a_router_key_nlsr_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    FilePib::create(dir.path().join("pib"), None, KeyStore::File).unwrap();
    let said = refusal(dir.path(), &config(dir.path(), ROUTER, 0, ""));
    assert!(said.contains("no key of /net/site/%C1.Router/a"), "{said}");
    assert!(said.contains("permissive_validation = true"), "{said}");
    let certify = format!("ndn-sec certify <request> --identity {ROUTER} --issuer <issuer>");
    assert!(said.contains(&certify), "{said}");
}

#[tokio::test]
async fn without_an_anchor_nlsr_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let pib = Network::new().await.pib(dir.path(), ROUTER).await;
    let conf = config(dir.path(), ROUTER, 0, "");
    let said = refusal(dir.path(), &conf);
    assert!(said.contains("the PIB holds no usable anchor"), "{said}");
    assert!(said.contains("install --anchor"), "{said}");

    // Its own key as an anchor says nothing of any other router.
    let key = pib.default_key(&name(ROUTER)).unwrap().unwrap();
    pib.add_trust_anchor(&key, &pib.get_cert(&key).unwrap())
        .unwrap();
    let said = refusal(dir.path(), &conf);
    assert!(said.contains("the PIB holds no usable anchor"), "{said}");
}

/// The explicit opt-out needs no key and no anchor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_verification_off_nlsr_starts_with_neither() {
    let dir = tempfile::tempdir().unwrap();
    FilePib::create(dir.path().join("pib"), None, KeyStore::File).unwrap();
    let conf = config(dir.path(), ROUTER, 0, "permissive_validation = true\n");
    let _daemon = start(dir.path(), &conf);
    let status = client(dir.path()).await.routing_nlsr_status().await;
    assert!(status.expect("NLSR runs").is_ok());
}

/// Two daemons with keys of their own under one root, each fetching the
/// other's certificates over the link between them. Their forwarders
/// validate Data too, naming no identity of the PIB, so by none of its
/// anchors: what they trust is no matter to NLSR.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_daemons_with_keys_under_one_anchor_converge() {
    let network = Network::new().await;
    let port = || {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.local_addr())
            .expect("a free port")
            .port()
    };
    let nodes = [("a", port()), ("b", port())];
    let mut running = Vec::new();
    for (own, peer) in [(0, 1), (1, 0)] {
        let dir = tempfile::tempdir().unwrap();
        let (id, listen) = nodes[own];
        let (peer_id, peer_port) = nodes[peer];
        let router = format!("/net/site/%C1.Router/{id}");
        let pib = network.pib(dir.path(), &router).await;
        pib.add_trust_anchor(&network.root.key_name(), &network.root)
            .unwrap();
        let conf = config(
            dir.path(),
            &router,
            listen,
            &format!(
                "name_prefixes = [\"/data/of/{id}\"]\n\n\
                 [[routing.nlsr.neighbor]]\nname = \"/net/site/%C1.Router/{peer_id}\"\n\
                 face_uri = \"udp4://127.0.0.1:{peer_port}\"\n"
            ),
        );
        let daemon = start(dir.path(), &conf);
        running.push((daemon, dir, name(&format!("/data/of/{peer_id}"))));
    }
    for (_, dir, learned) in &running {
        let client = client(dir.path()).await;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let rib = client.rib_list().await.expect("rib/list");
            if rib
                .iter()
                .any(|e| e.name == *learned && e.routes.iter().any(|r| r.origin == ORIGIN_NLSR))
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no NLSR route for {learned}: {}",
                std::fs::read_to_string(dir.path().join("log")).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}
