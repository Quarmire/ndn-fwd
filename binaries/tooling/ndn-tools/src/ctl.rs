//! `ndn-ctl` — send management commands to a running ndn-fwd. Follows
//! NFD's `nfdc` `<noun> <verb>` pattern (`route add`, `face list`,
//! `strategy set`, …).

mod os_keeper;

use clap::{Parser, Subcommand};

use ndn_config::ControlResponse;
use ndn_ipc::MgmtClient;

#[derive(Parser)]
#[command(
    name = "ndn-ctl",
    about = "Send management commands to a running ndn-fwd forwarder",
    version
)]
struct Cli {
    /// Router socket path.
    ///
    /// On Unix: path to a Unix domain socket (e.g. `/run/nfd/nfd.sock`).
    /// On Windows: a Named Pipe path (e.g. `\\.\pipe\ndn`).
    /// May also be set via $NDN_SOCK.
    #[arg(
        long,
        env = "NDN_SOCK",
        default_value_t = ndn_config::ManagementConfig::default().face_socket,
    )]
    socket: String,

    /// NDN identity name to use for signing command Interests
    /// (e.g. `/ndn/router1`).
    ///
    /// Required when the forwarder enforces certificate-based command
    /// authentication (testbed NFD with `rib.localhop_security`). When
    /// omitted, commands are signed with DigestSha256, which is accepted
    /// by ndn-fwd and localhost-configured NFD.
    #[arg(long, value_name = "NDN_NAME")]
    identity: Option<String>,

    /// PIB directory path for `--identity` key lookup
    /// (default: `~/.ndn/pib`).
    #[arg(long, default_value = "~/.ndn/pib")]
    pib: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage routes.
    Route {
        #[command(subcommand)]
        action: RouteAction,
    },
    /// Manage faces.
    Face {
        #[command(subcommand)]
        action: FaceAction,
    },
    /// Manage forwarding strategies.
    Strategy {
        #[command(subcommand)]
        action: StrategyAction,
    },
    /// Content store operations.
    Cs {
        #[command(subcommand)]
        action: CsAction,
    },
    /// List discovered neighbors.
    Neighbors {
        #[command(subcommand)]
        action: NeighborsAction,
    },
    /// Show this device's QUIC links and the paths that reach each device;
    /// connect, disconnect, or set a link's mode.
    Link {
        #[command(subcommand)]
        action: LinkAction,
    },
    /// Manage service discovery announcements.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Manage security identities and trust anchors (local, no router needed).
    Security {
        #[command(subcommand)]
        action: SecurityAction,
    },
    /// Display forwarder status.
    Status,
    /// Unified "Why?" diagnostics for an NDN name (or `--node` for held
    /// trust contexts and active local/learned PrefixAnnouncements).
    Explain {
        /// NDN name to diagnose (e.g. `/alice/notes/v=1`). Omit when using `--node`.
        #[arg(required_unless_present = "node")]
        name: Option<String>,
        /// Print node-wide held trust contexts and active local/learned PrefixAnnouncements.
        #[arg(long)]
        node: bool,
        /// Also fetch and validate live Data under `name` (`security/data-inspect`).
        #[arg(long, conflicts_with = "node")]
        inspect: bool,
        /// Print raw JSON instead of human-readable output.
        #[arg(long)]
        json: bool,
    },
    /// Request graceful shutdown of the router.
    Shutdown,
}

#[derive(Subcommand)]
enum RouteAction {
    /// Add (or update) a route.
    Add {
        /// NDN name prefix (e.g. /ndn/test).
        prefix: String,
        /// Face ID (nexthop).
        #[arg(long, alias = "nexthop")]
        face: u32,
        /// Routing cost; lower is preferred (default: 10).
        #[arg(long, default_value = "10")]
        cost: u32,
    },
    /// Remove a route.
    Remove {
        /// NDN name prefix.
        prefix: String,
        /// Face ID.
        #[arg(long, alias = "nexthop")]
        face: u32,
    },
    /// List all FIB routes (forwarding table).
    List,
    /// List all RIB routes (routing information base).
    RibList,
}

#[derive(Subcommand)]
enum FaceAction {
    /// Create a face.
    Create {
        /// Face URI (e.g. udp4://192.168.1.1:6363, tcp4://router.example.com:6363).
        uri: String,
    },
    /// Destroy a face.
    Destroy {
        /// Face ID to destroy.
        face_id: u32,
    },
    /// Update per-face NDNLPv2 flags (`faces/update`).
    Update {
        /// Face ID to update.
        face_id: u32,
        /// Desired flag bits (bit 0 = LocalFields, 1 = LpReliability,
        /// 2 = CongestionMarking). e.g. `0x2` to request LpReliability.
        #[arg(long, value_parser = parse_u64_maybe_hex)]
        flags: u64,
        /// Which bits to write; bits outside the mask are preserved.
        /// Defaults to `flags` (write exactly the requested bits).
        #[arg(long, value_parser = parse_u64_maybe_hex)]
        mask: Option<u64>,
    },
    /// List all faces, optionally filtered by URI scheme or remote /
    /// local URI glob pattern.  Multiple filters AND together; an
    /// empty filter matches everything.
    List {
        /// Filter by URI scheme (e.g. `udp4`, `tcp4`, `shm`, `unix`).
        /// Matches against both the remote URI scheme and, when the
        /// remote is empty, the local URI scheme.
        #[arg(long, value_name = "SCHEME")]
        scheme: Option<String>,
        /// Filter by remote URI glob — `*` matches any character run.
        /// e.g. `--remote 'udp4://192.168.1.*:6363'`.
        #[arg(long, value_name = "PATTERN")]
        remote: Option<String>,
        /// Filter by local URI glob.
        #[arg(long, value_name = "PATTERN")]
        local: Option<String>,
    },
}

#[derive(Subcommand)]
enum StrategyAction {
    /// Set the forwarding strategy for a name prefix.
    Set {
        /// NDN name prefix (e.g. /ndn/test).
        prefix: String,
        /// Strategy name (e.g. /localhost/nfd/strategy/best-route).
        #[arg(long)]
        strategy: String,
    },
    /// Unset (remove) the forwarding strategy for a name prefix.
    Unset {
        /// NDN name prefix.
        prefix: String,
    },
    /// List all strategy choices.
    List,
}

#[derive(Subcommand)]
enum CsAction {
    /// Display content store info (capacity, entries, memory).
    Info,
    /// Get or set CS capacity.
    Config {
        /// Set max capacity in bytes. Omit to query current.
        #[arg(long)]
        capacity: Option<u64>,
    },
    /// Erase cached entries by name prefix.
    Erase {
        /// Name prefix to erase from CS (e.g. /ndn/video).
        prefix: String,
        /// Maximum number of entries to erase (default: all).
        #[arg(long)]
        count: Option<u64>,
    },
}

#[derive(Subcommand)]
enum NeighborsAction {
    /// List all discovered neighbors.
    List,
}

#[derive(Subcommand)]
enum LinkAction {
    /// List the links: each device's paths (direct, link, relay), its
    /// direct-path state, and its mode, relay and sleep state.
    List,
    /// Link now to a configured device, whatever its mode.
    Connect {
        /// The link's label, as `link list` shows it.
        label: String,
    },
    /// Close a link and keep it closed until connected again or its mode
    /// is set.
    Disconnect {
        /// The link's label, as `link list` shows it.
        label: String,
    },
    /// Set a link's mode until the daemon restarts.
    Mode {
        /// The link's label, as `link list` shows it.
        label: String,
        /// `always`, `on-demand`, `on-demand:<idle seconds>` or `off`.
        mode: ndn_mgmt_wire::LinkModeArg,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    /// List locally announced service prefixes.
    List,
    /// Browse all known service records (local + received from peers).
    Browse {
        /// Optional prefix filter — only show records under this prefix.
        prefix: Option<String>,
    },
    /// Announce a service prefix at runtime.
    Announce {
        /// NDN name prefix to announce (e.g. /ndn/app/sensor).
        prefix: String,
    },
    /// Withdraw a previously announced service prefix.
    Withdraw {
        /// NDN name prefix to withdraw.
        prefix: String,
    },
}

#[derive(Subcommand)]
enum SecurityAction {
    /// Initialize a new identity (generate key + self-signed cert).
    Init {
        /// NDN name for the identity (e.g. /ndn/router1).
        #[arg(long)]
        name: String,
        /// PIB directory path.
        #[arg(long, default_value = "~/.ndn/pib")]
        pib: String,
    },
    /// Add a trust anchor from a certificate file.
    Trust {
        /// Path to a certificate file (.ndnc).
        cert_file: String,
        /// PIB directory path.
        #[arg(long, default_value = "~/.ndn/pib")]
        pib: String,
    },
    /// Export the identity's certificate.
    Export {
        /// Identity name (default: first identity in PIB).
        #[arg(long)]
        name: Option<String>,
        /// Output file (default: stdout as hex).
        #[arg(long, short)]
        output: Option<String>,
        /// PIB directory path.
        #[arg(long, default_value = "~/.ndn/pib")]
        pib: String,
    },
    /// Display security info (identities, trust anchors).
    Info {
        /// PIB directory path.
        #[arg(long, default_value = "~/.ndn/pib")]
        pib: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    os_keeper::install();

    // Security commands operate on the local PIB — no router connection needed.
    if let Command::Security { ref action } = cli.command {
        return run_security(action);
    }

    run_nfd(&cli).await
}

async fn run_nfd(cli: &Cli) -> anyhow::Result<()> {
    use anyhow::Context as _;

    let mut mgmt = MgmtClient::connect(&cli.socket)
        .await
        .with_context(|| format!("Cannot connect to '{}'. Is ndn-fwd running?", cli.socket))?;

    if let Some(identity_str) = &cli.identity {
        let pib_path = expand_tilde(&cli.pib);
        let pib = ndn_security::FilePib::open(&pib_path, ndn_tools_core::keeper::process())
            .with_context(|| format!("Cannot open PIB at '{}'", pib_path.display()))?;
        let identity: ndn_packet::Name = identity_str
            .parse()
            .map_err(|e| anyhow::anyhow!("bad identity name: {e}"))?;
        // Resolve identity → key.  Keys are stored as `<identity>/KEY/<keyid>`
        // (`ndn-sec keygen`, `auto_init`, enrollment), so try the exact name
        // first (in case the caller passed a key name), then the identity's
        // default key under `<identity>/KEY/`.
        let signer = match pib.get_signer(&identity) {
            Ok(s) => s,
            Err(_) => {
                let key_name = pib
                    .default_key(&identity)
                    .with_context(|| "could not enumerate keys in PIB")?
                    .ok_or_else(|| anyhow::anyhow!("no key for identity '{identity}' in PIB"))?;
                pib.get_signer(&key_name)
                    .with_context(|| format!("Key '{key_name}' not found in PIB"))?
            }
        };
        // `signer` is already `Arc<dyn Signer>` (FilePib::get_signer
        // returns trait objects); pass through.
        mgmt = mgmt.with_signer(signer);
    }

    match &cli.command {
        Command::Route { action } => match action {
            RouteAction::Add { prefix, face, cost } => {
                let resp = mgmt
                    .route_add(
                        &prefix
                            .parse()
                            .map_err(|e| anyhow::anyhow!("bad prefix: {e}"))?,
                        Some(*face as u64),
                        *cost as u64,
                    )
                    .await
                    .map_err(mgmt_error)?;
                print_params(&resp);
            }
            RouteAction::Remove { prefix, face } => {
                let resp = mgmt
                    .route_remove(
                        &prefix
                            .parse()
                            .map_err(|e| anyhow::anyhow!("bad prefix: {e}"))?,
                        Some(*face as u64),
                    )
                    .await
                    .map_err(mgmt_error)?;
                print_params(&resp);
            }
            RouteAction::List => {
                let entries = mgmt.route_list().await.map_err(mgmt_error)?;
                print_fib_list(&entries);
            }
            RouteAction::RibList => {
                let entries = mgmt.rib_list().await.map_err(mgmt_error)?;
                print_rib_list(&entries);
            }
        },
        Command::Face { action } => match action {
            FaceAction::Create { uri } => {
                let resp = mgmt.face_create(uri).await.map_err(mgmt_error)?;
                print_params(&resp);
            }
            FaceAction::Destroy { face_id } => {
                let resp = mgmt
                    .face_destroy(*face_id as u64)
                    .await
                    .map_err(mgmt_error)?;
                print_params(&resp);
            }
            FaceAction::Update {
                face_id,
                flags,
                mask,
            } => {
                let resp = mgmt
                    .face_update(*face_id as u64, *flags, mask.unwrap_or(*flags))
                    .await
                    .map_err(mgmt_error)?;
                print_params(&resp);
            }
            FaceAction::List {
                scheme,
                remote,
                local,
            } => {
                let entries = mgmt.face_list().await.map_err(mgmt_error)?;
                let filtered = filter_face_list(
                    &entries,
                    scheme.as_deref(),
                    remote.as_deref(),
                    local.as_deref(),
                );
                print_face_list(&filtered);
            }
        },
        Command::Strategy { action } => match action {
            StrategyAction::Set { prefix, strategy } => {
                let resp = mgmt
                    .strategy_set(
                        &prefix
                            .parse()
                            .map_err(|e| anyhow::anyhow!("bad prefix: {e}"))?,
                        &strategy
                            .parse()
                            .map_err(|e| anyhow::anyhow!("bad strategy: {e}"))?,
                    )
                    .await
                    .map_err(mgmt_error)?;
                print_params(&resp);
            }
            StrategyAction::Unset { prefix } => {
                let resp = mgmt
                    .strategy_unset(
                        &prefix
                            .parse()
                            .map_err(|e| anyhow::anyhow!("bad prefix: {e}"))?,
                    )
                    .await
                    .map_err(mgmt_error)?;
                print_params(&resp);
            }
            StrategyAction::List => {
                let entries = mgmt.strategy_list().await.map_err(mgmt_error)?;
                print_strategy_list(&entries);
            }
        },
        Command::Cs { action } => match action {
            CsAction::Info => {
                let resp = mgmt.cs_info().await.map_err(mgmt_error)?;
                print_control_response(&resp);
            }
            CsAction::Config { capacity } => {
                let resp = mgmt.cs_config(*capacity).await.map_err(mgmt_error)?;
                print_params(&resp);
            }
            CsAction::Erase { prefix, count } => {
                let name: ndn_packet::Name = prefix
                    .parse()
                    .map_err(|e| anyhow::anyhow!("bad prefix: {e}"))?;
                let resp = mgmt.cs_erase(&name, *count).await.map_err(mgmt_error)?;
                print_params(&resp);
            }
        },
        Command::Neighbors { action } => match action {
            NeighborsAction::List => {
                let resp = mgmt.neighbors_list().await.map_err(mgmt_error)?;
                print_control_response(&resp);
            }
        },
        Command::Link { action } => match action {
            LinkAction::List => {
                let listing = mgmt
                    .link_list(std::time::Duration::from_secs(4))
                    .await
                    .map_err(|e| anyhow::anyhow!("{}", link_error(e)))?;
                let mut out = String::new();
                render_link_list_into(&mut out, &listing);
                print!("{out}");
            }
            LinkAction::Connect { label } => {
                let resp = mgmt.link_connect(label).await;
                link_command_result(resp)?;
            }
            LinkAction::Disconnect { label } => {
                let resp = mgmt.link_disconnect(label).await;
                link_command_result(resp)?;
            }
            LinkAction::Mode { label, mode } => {
                let resp = mgmt.link_mode(label, *mode).await;
                link_command_result(resp)?;
            }
        },
        Command::Service { action } => match action {
            ServiceAction::List => {
                let resp = mgmt.service_list().await.map_err(mgmt_error)?;
                print_control_response(&resp);
            }
            ServiceAction::Browse { prefix } => {
                let parsed = prefix
                    .as_ref()
                    .map(|p| p.parse::<ndn_packet::Name>())
                    .transpose()
                    .map_err(|e| anyhow::anyhow!("bad prefix: {e}"))?;
                let resp = mgmt
                    .service_browse(parsed.as_ref())
                    .await
                    .map_err(mgmt_error)?;
                print_control_response(&resp);
            }
            ServiceAction::Announce { prefix } => {
                let resp = mgmt
                    .service_announce(
                        &prefix
                            .parse()
                            .map_err(|e| anyhow::anyhow!("bad prefix: {e}"))?,
                    )
                    .await
                    .map_err(mgmt_error)?;
                print_params(&resp);
            }
            ServiceAction::Withdraw { prefix } => {
                let resp = mgmt
                    .service_withdraw(
                        &prefix
                            .parse()
                            .map_err(|e| anyhow::anyhow!("bad prefix: {e}"))?,
                    )
                    .await
                    .map_err(mgmt_error)?;
                print_params(&resp);
            }
        },
        Command::Status => {
            let s = mgmt.status().await.map_err(mgmt_error)?;
            let mut out = String::new();
            render_status_into(&mut out, &s);
            // The node identity the forwarder signs its own packets with,
            // and why, and every identity it signs Data as.
            if let Ok(id) = mgmt.security_identity_status().await {
                out.push_str(&format!("signing: {}\n", render_identity_status(&id)));
            }
            if let Ok(resp) = mgmt.security_memberships().await
                && resp.is_ok()
            {
                render_memberships_into(&mut out, &resp.status_text);
            }
            print!("{out}");
        }
        Command::Explain {
            name,
            node,
            inspect,
            json,
        } => {
            if *node {
                let json_text = mgmt.status_diagnostics().await.map_err(mgmt_error)?;
                if *json {
                    println!("{json_text}");
                } else {
                    let mut out = String::new();
                    render_diagnostics_into(&mut out, &json_text);
                    print!("{out}");
                }
            } else {
                let target_str = name
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("a name is required unless --node is passed"))?;
                let target: ndn_packet::Name = target_str
                    .parse()
                    .map_err(|e| anyhow::anyhow!("bad NDN name {target_str:?}: {e}"))?;
                let json_text = mgmt.status_explain(&target).await.map_err(mgmt_error)?;
                let live_inspect = if *inspect {
                    Some(
                        mgmt.security_data_inspect(&target, std::time::Duration::from_secs(5))
                            .await,
                    )
                } else {
                    None
                };
                if *json {
                    let inspect_for_json =
                        live_inspect.map(|r| r.map_err(|e| mgmt_error(e).to_string()));
                    println!("{}", render_explain_json(&json_text, inspect_for_json)?);
                } else {
                    let mut out = String::new();
                    render_explain_into(&mut out, &json_text);
                    if let Some(res) = live_inspect {
                        match res {
                            Ok(ins) => {
                                out.push_str(&format!(
                                    "live data: {} verdict={:?}",
                                    escape_ctrl(&ins.name),
                                    ins.verdict
                                ));
                                if let Some(signer) = ins.signer {
                                    out.push_str(&format!(" signer={}", escape_ctrl(&signer)));
                                }
                                if !ins.detail.code.is_empty() {
                                    out.push_str(&format!(
                                        " detail={}",
                                        escape_ctrl(&ins.detail.code)
                                    ));
                                }
                                out.push('\n');
                            }
                            Err(e) => {
                                out.push_str(&format!(
                                    "live data: {}\n",
                                    escape_ctrl(&mgmt_error(e).to_string())
                                ));
                            }
                        }
                    }
                    print!("{out}");
                }
            }
        }
        Command::Shutdown => {
            let resp = mgmt.shutdown().await.map_err(mgmt_error)?;
            print_control_response(&resp);
        }
        // Security is handled before run_nfd is called.
        Command::Security { .. } => unreachable!(),
    }

    Ok(())
}

/// Escape ASCII control characters (including ESC) so peer-influenced
/// strings cannot inject terminal escape sequences.
fn escape_ctrl(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    std::borrow::Cow::Owned(out)
}

fn render_explain_json<T: serde::Serialize>(
    explain_json: &str,
    live_inspect: Option<Result<T, String>>,
) -> serde_json::Result<String> {
    let Some(res) = live_inspect else {
        return Ok(explain_json.to_owned());
    };
    let base: serde_json::Value = serde_json::from_str(explain_json).unwrap_or_default();
    let combined = match res {
        Ok(ins) => serde_json::json!({
            "explain": base,
            "data_inspect": ins,
        }),
        Err(err) => serde_json::json!({
            "explain": base,
            "data_inspect_error": err,
        }),
    };
    serde_json::to_string_pretty(&combined)
}

fn render_explain_into(out: &mut String, json: &str) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        out.push_str(&escape_ctrl(json));
        out.push('\n');
        return;
    };
    fn s(v: &serde_json::Value) -> std::borrow::Cow<'_, str> {
        escape_ctrl(v.as_str().unwrap_or("-"))
    }
    out.push_str(&format!(
        "name: {} (scope={}, verdict={})\n",
        s(&v["name"]),
        s(&v["scope"]),
        s(&v["verdict"]),
    ));
    if let Some(reasons) = v["reasons"].as_array() {
        for r in reasons {
            if let Some(text) = r.as_str() {
                out.push_str(&format!("  why: {}\n", escape_ctrl(text)));
            }
        }
    }
    if let Some(suggestions) = v["suggestions"].as_array() {
        for tip in suggestions {
            if let Some(text) = tip.as_str() {
                out.push_str(&format!("  fix: {}\n", escape_ctrl(text)));
            }
        }
    }
    let fib = &v["fib"];
    let matched = escape_ctrl(fib["matched_prefix"].as_str().unwrap_or("(none)"));
    let fanout = if fib["fanout"].as_bool() == Some(true) {
        " [fanout]"
    } else {
        ""
    };
    out.push_str(&format!("route: {matched}{fanout}\n"));
    if let Some(nhs) = fib["nexthops"].as_array() {
        for nh in nhs {
            let origins = nh["origins"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|x| !x.is_empty())
                .unwrap_or_else(|| "fib".to_owned());
            let remote = nh["remote_uri"]
                .as_str()
                .map(|u| format!(" {}", escape_ctrl(u)))
                .unwrap_or_default();
            let exp = nh["expires_in_secs"]
                .as_u64()
                .map(|sec| format!(" expires_in={sec}s"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  -> face={} cost={} kind={} scope={} link={} origin={origins}{remote}{exp}\n",
                nh["face_id"].as_u64().unwrap_or_default(),
                nh["cost"].as_u64().unwrap_or_default(),
                s(&nh["kind"]),
                s(&nh["scope"]),
                s(&nh["link_type"]),
            ));
        }
    }
    let strat = &v["strategy"];
    let mode = if strat["explicit"].as_bool() == Some(true) {
        "explicit"
    } else {
        "default"
    };
    let auto_part = strat["auto_choice"]
        .as_str()
        .map(|c| format!(" ({})", escape_ctrl(c)))
        .unwrap_or_default();
    out.push_str(&format!(
        "strategy: {} [{mode}]{auto_part}\n",
        s(&strat["name"])
    ));

    let trust = &v["trust"];
    let val = if trust["validator_enabled"].as_bool() == Some(true) {
        "enabled"
    } else {
        "disabled"
    };
    out.push_str(&format!("trust: validator={val}"));
    if trust["in_transit"].as_bool() == Some(true) {
        out.push_str(" transit=yes");
    }
    if let Some(hc) = trust["held_context"].as_object() {
        let fps = hc
            .get("anchor_fingerprints")
            .and_then(|a| a.as_array())
            .and_then(|a| a.first())
            .and_then(|f| f.as_str())
            .map(|f| &f[..f.len().min(16)])
            .unwrap_or("-");
        out.push_str(&format!(
            " context={} v{} anchor={fps}… revocations={}",
            escape_ctrl(hc.get("namespace").and_then(|x| x.as_str()).unwrap_or("-")),
            hc.get("version")
                .and_then(|x| x.as_u64())
                .unwrap_or_default(),
            hc.get("revocations_count")
                .and_then(|x| x.as_u64())
                .unwrap_or_default(),
        ));
    } else {
        out.push_str(" context=none");
    }
    if let Some(sig) = trust["signing_identity"].as_str() {
        out.push_str(&format!(" signs_as={}", escape_ctrl(sig)));
    }
    out.push('\n');

    let pa = &v["prefix_announcements"];
    if let Some(local) = pa["local_matching"].as_object() {
        out.push_str(&format!(
            "local PA: {} ttl={}s\n",
            escape_ctrl(
                local
                    .get("announced_prefix")
                    .and_then(|x| x.as_str())
                    .unwrap_or("-")
            ),
            local
                .get("expiration_secs")
                .and_then(|x| x.as_u64())
                .unwrap_or_default(),
        ));
    }
    if let Some(learned) = pa["learned_routes"].as_array() {
        for r in learned {
            let exp = r["expires_in_secs"]
                .as_u64()
                .map(|sec| format!(" expires_in={sec}s"))
                .unwrap_or_default();
            out.push_str(&format!(
                "learned PA: {} -> face={} cost={}{exp}\n",
                s(&r["prefix"]),
                r["face_id"].as_u64().unwrap_or_default(),
                r["cost"].as_u64().unwrap_or_default(),
            ));
        }
    }
}

fn render_diagnostics_into(out: &mut String, json: &str) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        out.push_str(&escape_ctrl(json));
        out.push('\n');
        return;
    };
    out.push_str("held trust contexts:\n");
    match v["held_contexts"].as_array() {
        Some(list) if !list.is_empty() => {
            for c in list {
                let fps = c["anchor_fingerprints"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|f| f.as_str())
                            .map(|f| &f[..f.len().min(16)])
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  {} v{}  anchors=[{fps}]  revocations={}\n",
                    escape_ctrl(c["namespace"].as_str().unwrap_or("-")),
                    c["version"].as_u64().unwrap_or_default(),
                    c["revocations_count"].as_u64().unwrap_or_default(),
                ));
            }
        }
        _ => out.push_str("  (none)\n"),
    }
    out.push_str("local prefix announcements:\n");
    match v["local_prefix_announcements"].as_array() {
        Some(list) if !list.is_empty() => {
            for p in list {
                out.push_str(&format!(
                    "  {}  ttl={}s\n",
                    escape_ctrl(p["announced_prefix"].as_str().unwrap_or("-")),
                    p["expiration_secs"].as_u64().unwrap_or_default(),
                ));
            }
        }
        _ => out.push_str("  (none)\n"),
    }
    out.push_str("learned prefix announcements:\n");
    match v["learned_prefix_announcements"].as_array() {
        Some(list) if !list.is_empty() => {
            for p in list {
                let exp = p["expires_in_secs"]
                    .as_u64()
                    .map(|sec| format!(" expires_in={sec}s"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  {} -> face={} cost={}{exp}\n",
                    escape_ctrl(p["prefix"].as_str().unwrap_or("-")),
                    p["face_id"].as_u64().unwrap_or_default(),
                    p["cost"].as_u64().unwrap_or_default(),
                ));
            }
        }
        _ => out.push_str("  (none)\n"),
    }
}

/// The `security/identity-status` report as one line of `key=value`
/// fields: the node identity, its key and certificate expiry and why it is
/// the node identity, each identity the node signs Data as, and each root
/// store.
fn render_identity_status(id: &ndn_cert::report::IdentityStatus) -> String {
    let mut line = format!(
        "identity={} is_ephemeral={} pib_path={}",
        id.identity.as_deref().unwrap_or("(none)"),
        id.is_ephemeral,
        id.pib_path
    );
    if let Some(key) = &id.key {
        line.push_str(&format!(" key={key}"));
    }
    if let (Some(until), Some(days)) = (&id.valid_until, id.days_left) {
        line.push_str(&format!(" valid_until={until} days_left={days:.1}"));
    }
    if let Some(source) = id.node_identity_source {
        line.push_str(&format!(" node_identity_source={source}"));
    }
    for s in &id.signing_identities {
        line.push_str(&format!(" signing_identity={}", s.identity));
    }
    for r in &id.root_stores {
        line.push_str(&format!(" root_store={} root_key={}", r.kind, r.key));
    }
    line
}

/// The `security/memberships` answer (a JSON list of
/// `ndn_cert::report::MembershipInfo`) as a "trusted prefixes" table: each
/// prefix, how this node takes part in it (following, member with its role,
/// owner), the identity it signs the prefix's Data as and until when.
fn render_memberships_into(out: &mut String, json: &str) {
    let Ok(serde_json::Value::Array(list)) = serde_json::from_str(json) else {
        return;
    };
    out.push_str("trusted prefixes:\n");
    if list.is_empty() {
        out.push_str("  (none: adopt one with `ndn-fwd adopt` or enroll with `ndn-fwd enroll`)\n");
    }
    let field = |m: &serde_json::Value, k: &str| m[k].as_str().unwrap_or_default().to_owned();
    for m in &list {
        let relation = field(m, "relation");
        let role = field(m, "role");
        let taking_part = if role.is_empty() {
            relation
        } else {
            format!("{relation} ({role})")
        };
        let identity = field(m, "identity");
        let signs = if identity.is_empty() {
            "verify only".to_owned()
        } else {
            let node = if m["node_identity"].as_bool() == Some(true) {
                ", node identity"
            } else {
                ""
            };
            format!(
                "signs as {identity} until {}{node}",
                field(m, "valid_until")
            )
        };
        out.push_str(&format!(
            "  {} v{}  {taking_part}  {signs}\n",
            field(m, "namespace"),
            m["version"].as_u64().unwrap_or_default()
        ));
    }
}

fn run_security(action: &SecurityAction) -> anyhow::Result<()> {
    use ndn_security::{FilePib, SecurityManager};

    match action {
        SecurityAction::Init { name, pib } => {
            let pib_path = expand_tilde(pib);
            let identity: ndn_packet::Name = name
                .parse()
                .map_err(|e| anyhow::anyhow!("bad identity name: {e}"))?;
            let (mgr, generated) = SecurityManager::auto_init(
                &identity,
                &pib_path,
                ndn_tools_core::keeper::process(),
            )?;
            if generated {
                println!("Generated new identity: {name}");
                println!("  PIB: {}", pib_path.display());
                println!("  Trust anchors: {}", mgr.trust_anchor_names().len());
            } else {
                println!("Identity already exists, loaded from PIB");
                println!("  PIB: {}", pib_path.display());
            }
        }

        SecurityAction::Trust { cert_file, pib } => {
            let pib_path = expand_tilde(pib);
            let pib = FilePib::open(&pib_path, ndn_tools_core::keeper::process())
                .map_err(|e| anyhow::anyhow!("Cannot open PIB at '{}': {e}", pib_path.display()))?;
            let data = std::fs::read(cert_file)
                .map_err(|e| anyhow::anyhow!("Cannot read '{cert_file}': {e}"))?;
            // The NDNC file contains the cert; we need a name to associate it.
            // Read the name.uri sidecar if present, otherwise derive from filename.
            let uri_path = std::path::Path::new(cert_file).with_extension("uri");
            let cert_name: ndn_packet::Name = if uri_path.exists() {
                let uri = std::fs::read_to_string(&uri_path)?;
                uri.trim()
                    .parse()
                    .map_err(|e| anyhow::anyhow!("bad name in .uri file: {e}"))?
            } else {
                // Fall back: use the file stem as a single-component name.
                let stem = std::path::Path::new(cert_file)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown");
                stem.parse()
                    .map_err(|e| anyhow::anyhow!("bad name from filename: {e}"))?
            };
            let cert =
                ndn_security::pib::decode_cert(std::sync::Arc::new(cert_name.clone()), &data)
                    .map_err(|e| anyhow::anyhow!("Invalid certificate file: {e}"))?;
            pib.add_trust_anchor(&cert_name, &cert)?;
            println!("Added trust anchor from '{cert_file}'");
        }

        SecurityAction::Export { name, output, pib } => {
            let pib_path = expand_tilde(pib);
            let pib = FilePib::open(&pib_path, ndn_tools_core::keeper::process())
                .map_err(|e| anyhow::anyhow!("Cannot open PIB at '{}': {e}", pib_path.display()))?;
            let key_name = if let Some(n) = name {
                n.parse()
                    .map_err(|e| anyhow::anyhow!("bad key name: {e}"))?
            } else {
                let keys = pib.list_keys()?;
                keys.into_iter()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("No keys in PIB"))?
            };
            let cert = pib.get_cert(&key_name)?;
            let hex = cert
                .public_key
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            if let Some(path) = output {
                std::fs::write(path, &hex)?;
                println!("Certificate exported to '{path}'");
            } else {
                println!("{hex}");
            }
        }

        SecurityAction::Info { pib } => {
            let pib_path = expand_tilde(pib);
            let pib = FilePib::open(&pib_path, ndn_tools_core::keeper::process())
                .map_err(|e| anyhow::anyhow!("Cannot open PIB at '{}': {e}", pib_path.display()))?;
            let keys = pib.list_keys()?;
            let anchors = pib.list_anchors()?;

            println!("PIB: {}", pib_path.display());
            println!();
            println!("Keys ({}):", keys.len());
            for k in &keys {
                println!("  {k}");
                if let Ok(cert) = pib.get_cert(k) {
                    let valid = if cert.valid_until == u64::MAX {
                        "never".to_string()
                    } else {
                        format!("{}", cert.valid_until)
                    };
                    println!("    cert: valid_until={valid}");
                }
            }
            println!();
            println!("Trust anchors ({}):", anchors.len());
            for a in &anchors {
                println!("  {a}");
            }
        }
    }

    Ok(())
}

/// Expand a leading `~` to the user's home directory.
fn expand_tilde(path: &str) -> std::path::PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return std::path::PathBuf::from(home).join(rest);
    }
    std::path::PathBuf::from(path)
}

/// Parse a flag/mask argument as decimal or `0x`-prefixed hex.
fn parse_u64_maybe_hex(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let parsed = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        s.parse::<u64>()
    };
    parsed.map_err(|_| format!("invalid flag value '{s}' (use decimal or 0x-hex)"))
}

fn face_kind(uri: &str) -> &'static str {
    if uri.starts_with("udp4://") || uri.starts_with("udp6://") || uri.starts_with("udp://") {
        "UDP"
    } else if uri.starts_with("tcp4://") || uri.starts_with("tcp6://") || uri.starts_with("tcp://")
    {
        "TCP"
    } else if uri.starts_with("ws://") || uri.starts_with("wss://") {
        "WS"
    } else if uri.starts_with("ether://") {
        "Ether"
    } else if uri.starts_with("shm://") {
        "SHM"
    } else if uri.starts_with("unix://") {
        "Unix"
    } else if uri.starts_with("null://") {
        "Null"
    } else {
        "?"
    }
}

fn link_type_str(v: u64) -> &'static str {
    match v {
        0 => "point-to-point",
        1 => "multi-access",
        254 => "ad-hoc",
        _ => "?",
    }
}

fn origin_str(v: u64) -> String {
    match v {
        0 => "app".to_string(),
        64 => "autoreg".to_string(),
        65 => "client".to_string(),
        66 => "autoconf".to_string(),
        127 => "dvr".to_string(),
        128 => "nlsr".to_string(),
        129 => "prefix-ann".to_string(),
        255 => "static".to_string(),
        n => n.to_string(),
    }
}

fn route_flags_str(flags: u64) -> String {
    let mut parts = Vec::new();
    if flags & 0x01 != 0 {
        parts.push("child-inherit");
    }
    if flags & 0x02 != 0 {
        parts.push("capture");
    }
    if parts.is_empty() {
        "\u{2014}".to_string()
    } else {
        parts.join(",")
    }
}

fn fmt_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1_048_576 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else if n < 1_073_741_824 {
        format!("{:.1} MiB", n as f64 / 1_048_576.0)
    } else {
        format!("{:.2} GiB", n as f64 / 1_073_741_824.0)
    }
}

fn print_face_list(faces: &[ndn_config::FaceStatus]) {
    let mut out = String::new();
    render_face_list_into(&mut out, faces);
    print!("{out}");
}

fn render_status_into(out: &mut String, s: &ndn_mgmt_wire::GeneralStatus) {
    use std::fmt::Write;

    let uptime_ms = s.current_timestamp_ms.saturating_sub(s.start_timestamp_ms);
    writeln!(out, "status: 200 OK").unwrap();
    writeln!(out, "version: {}", s.nfd_version).unwrap();
    writeln!(out, "startTime: {}", s.start_timestamp_ms).unwrap();
    writeln!(out, "currentTime: {}", s.current_timestamp_ms).unwrap();
    writeln!(out, "uptime: {}ms", uptime_ms).unwrap();
    writeln!(
        out,
        "tables: fib={} pit={} cs={} name-tree={} measurements={}",
        s.n_fib_entries,
        s.n_pit_entries,
        s.n_cs_entries,
        s.n_name_tree_entries,
        s.n_measurements_entries,
    )
    .unwrap();
    // Cache hit RATE, not just occupancy. Occupancy answers "how much is
    // cached"; the rate answers "how much of the demand is REPEAT demand" --
    // which is the question when a workload looks slow on one forwarder and
    // fast on another that caches more aggressively.
    let cs_lookups = s.n_cs_hits + s.n_cs_misses;
    if cs_lookups > 0 {
        writeln!(
            out,
            "cs: hits={} misses={} hit-rate={:.1}%",
            s.n_cs_hits,
            s.n_cs_misses,
            (s.n_cs_hits as f64 * 100.0) / cs_lookups as f64,
        )
        .unwrap();
    } else {
        writeln!(out, "cs: hits=0 misses=0 hit-rate=n/a (no lookups yet)").unwrap();
    }
    writeln!(
        out,
        "in:  interests={} data={} nacks={}",
        s.n_in_interests, s.n_in_data, s.n_in_nacks,
    )
    .unwrap();
    writeln!(
        out,
        "out: interests={} data={} nacks={}",
        s.n_out_interests, s.n_out_data, s.n_out_nacks,
    )
    .unwrap();
    writeln!(
        out,
        "satisfied: {} unsatisfied: {}",
        s.n_satisfied_interests, s.n_unsatisfied_interests,
    )
    .unwrap();
}

/// Face-system Tier 4 §C — operator-facing renderer for the
/// `faces/list` dataset.
///
/// Pulled out of [`print_face_list`] so unit tests can call it
/// with a populated `FaceStatus` and assert the rendered fields
/// without spawning a forwarder.  Mirrors `nfdc face list`'s line
/// shape for every NFD-canonical field and appends ndn-rs-specific
/// lines for `flags:`, `features:`, `reliability:`, `congestion:`.
pub fn render_face_list_into(out: &mut String, faces: &[ndn_config::FaceStatus]) {
    use std::fmt::Write;
    for (i, f) in faces.iter().enumerate() {
        if i > 0 {
            writeln!(out).unwrap();
        }
        let kind = if !f.uri.is_empty() {
            face_kind(&f.uri)
        } else {
            face_kind(&f.local_uri)
        };
        let mtu_suffix = if let Some(mtu) = f.mtu {
            format!("  mtu={mtu}")
        } else {
            String::new()
        };
        writeln!(
            out,
            "faceid={}  {}  {}  {}  {}{}",
            f.face_id,
            kind,
            f.persistency_str(),
            f.scope_str(),
            link_type_str(f.link_type),
            mtu_suffix,
        )
        .unwrap();
        if !f.uri.is_empty() {
            writeln!(out, "  remote: {}", f.uri).unwrap();
        }
        if !f.local_uri.is_empty() {
            writeln!(out, "  local:  {}", f.local_uri).unwrap();
        }
        // Flag-bit rendering — nfdc style, only labels for set bits.
        let flag_labels = flag_bit_labels(f.flags);
        if !flag_labels.is_empty() {
            writeln!(out, "  flags:  {}", flag_labels.join(" ")).unwrap();
        }
        // Sent to us faster than it was forwarded.
        let lost = match f.n_in_drops {
            Some(n) if n > 0 => format!("  lost={n}"),
            _ => String::new(),
        };
        writeln!(
            out,
            "  in:  interests={}  data={}  nacks={}  bytes={}{lost}",
            f.n_in_interests,
            f.n_in_data,
            f.n_in_nacks,
            fmt_bytes(f.n_in_bytes),
        )
        .unwrap();
        writeln!(
            out,
            "  out: interests={}  data={}  nacks={}  bytes={}",
            f.n_out_interests,
            f.n_out_data,
            f.n_out_nacks,
            fmt_bytes(f.n_out_bytes),
        )
        .unwrap();
        // Tier 4 §4.3 — ndn-rs-specific lines.  Skip silently when
        // the extension TLVs were absent on the wire (PassthroughLinkService
        // faces or pre-Tier-4 forwarders).
        let base = f.base_congestion_marking_interval;
        let thresh = f.default_congestion_threshold;
        let marks_sent = f.n_congestion_marks_sent;
        let marks_recv = f.n_congestion_marks_received;
        if base.is_some() || thresh.is_some() || marks_sent.is_some() || marks_recv.is_some() {
            let mut parts: Vec<String> = Vec::new();
            if let Some(b) = base {
                parts.push(format!("base-interval={}µs", b));
            }
            if let Some(t) = thresh {
                parts.push(format!("threshold={t}"));
            }
            if let Some(s) = marks_sent {
                parts.push(format!("marks-sent={s}"));
            }
            if let Some(r) = marks_recv {
                parts.push(format!("marks-received={r}"));
            }
            writeln!(out, "  congestion: {}", parts.join("  ")).unwrap();
        }
        let resent = f.n_lp_resent_packets;
        let rto = f.rto_micros;
        if resent.is_some() || rto.is_some() {
            let mut parts: Vec<String> = Vec::new();
            if let Some(r) = rto {
                parts.push(format!("rto={r}µs"));
            }
            if let Some(n) = resent {
                parts.push(format!("resent={n}"));
            }
            // `gave-up` and `evicted` are the counters that explain an
            // unrecoverable loss: the first means retries were exhausted, the
            // second that the frame fell out of the retransmit buffer. Either
            // way no retransmission will ever repair it, and if the frame was
            // a fragment its whole group is dead.
            // Split the repair paths. `resent` alone cannot say whether
            // ack-ordering repair fires at all, and on a link whose RTO sits at
            // the 200 ms RFC 6298 floor that is the difference between a repair
            // costing an RTT and costing most of a second.
            if let Some(n) = f.n_lp_fast_retx {
                parts.push(format!("fast-retx={n}"));
            }
            // Duplicates received are how SPURIOUS retransmission becomes
            // visible. `fast-retx` alone cannot separate a lossy link from a
            // loss detector that fires too eagerly: a resend whose original had
            // already arrived repaired nothing and only spent airtime, which on
            // a contended medium makes the congestion it was reacting to worse.
            if let Some(n) = f.n_lp_duplicate_frames {
                parts.push(format!("dup-rx={n}"));
            }
            // acks-tx here vs acks-rx on the PEER's face for this link. A
            // shortfall means ack-bearing frames are being lost, and each one
            // takes up to MAX_PIGGYBACKED_ACKS acks with it, so the sender
            // sees only a later batch and condemns every frame below it --
            // which presents as a high fast-retx with a clean link.
            if let Some(n) = f.n_lp_acks_sent {
                parts.push(format!("acks-tx={n}"));
            }
            if let Some(n) = f.n_lp_acks_received {
                parts.push(format!("acks-rx={n}"));
            }
            if let Some(n) = f.n_lp_rto_expirations {
                parts.push(format!("gave-up={n}"));
            }
            if let Some(n) = f.n_lp_unacked_evictions {
                parts.push(format!("evicted={n}"));
            }
            writeln!(out, "  reliability: {}", parts.join("  ")).unwrap();
        }
        // NDNLPv2 reassembly. A packet needing N fragments completes only when
        // every index arrives, so on a lossy link completion falls as (1-p)^N
        // while single-fragment traffic is barely touched -- an asymmetry the
        // byte/packet counters above cannot show. `complete=` is the number
        // that matters; `wasted=` is airtime spent on fragments of groups that
        // never completed.
        if f.n_reasm_fragments_in.is_some() || f.n_reasm_completed.is_some() {
            let fin = f.n_reasm_fragments_in.unwrap_or(0);
            let done = f.n_reasm_completed.unwrap_or(0);
            let timed_out = f.n_reasm_timed_out.unwrap_or(0);
            let wasted = f.n_reasm_fragments_wasted.unwrap_or(0);
            let groups = done + timed_out;
            let mut parts = vec![
                format!("fragments-in={fin}"),
                format!("completed={done}"),
                format!("timed-out={timed_out}"),
                format!("fragments-wasted={wasted}"),
            ];
            // Both mean the link layer Acked a fragment the reassembler then
            // threw away: the sender believes it arrived and will never
            // retransmit, so the whole group is unrecoverable.
            if let Some(n) = f.n_reasm_fragments_rejected {
                parts.push(format!("rejected={n}"));
            }
            if let Some(n) = f.n_reasm_groups_evicted {
                parts.push(format!("evicted-groups={n}"));
            }
            if groups > 0 {
                parts.push(format!(
                    "complete={:.1}%",
                    100.0 * done as f64 / groups as f64
                ));
            }
            writeln!(out, "  reassembly: {}", parts.join("  ")).unwrap();
        }
        if !f.feature_set.is_empty() {
            writeln!(out, "  features: {}", f.feature_set.join(" ")).unwrap();
        }
    }
}

/// Face-system Tier 5 §G — post-decode filter for `face list`.
///
/// Returns the subset of `entries` whose URIs match every supplied
/// filter (AND semantics).  An empty filter passes everything.
///
/// - `scheme` matches the URI's scheme prefix (`udp4`, `tcp4`,
///   `shm`, …); compared against the remote URI when non-empty,
///   otherwise the local URI.
/// - `remote` / `local` are glob patterns where `*` matches a run of
///   any characters (no character classes; that's a future
///   extension if operators ask).
pub fn filter_face_list(
    entries: &[ndn_config::FaceStatus],
    scheme: Option<&str>,
    remote: Option<&str>,
    local: Option<&str>,
) -> Vec<ndn_config::FaceStatus> {
    entries
        .iter()
        .filter(|f| {
            if let Some(want) = scheme
                && !uri_matches_scheme(f, want)
            {
                return false;
            }
            if let Some(pat) = remote
                && !glob_match(pat, &f.uri)
            {
                return false;
            }
            if let Some(pat) = local
                && !glob_match(pat, &f.local_uri)
            {
                return false;
            }
            true
        })
        .cloned()
        .collect()
}

fn uri_matches_scheme(f: &ndn_config::FaceStatus, want: &str) -> bool {
    let uri = if !f.uri.is_empty() {
        &f.uri
    } else {
        &f.local_uri
    };
    uri.split("://").next() == Some(want)
}

/// Glob match `pattern` against `s`.  `*` matches any (possibly
/// empty) run of characters.  Empty pattern matches empty string.
fn glob_match(pattern: &str, s: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return parts[0] == s;
    }
    let mut pos = 0usize;
    let first = parts[0];
    if !s[pos..].starts_with(first) {
        return false;
    }
    pos += first.len();
    let last = parts[parts.len() - 1];
    for piece in &parts[1..parts.len() - 1] {
        if piece.is_empty() {
            continue;
        }
        match s[pos..].find(piece) {
            Some(idx) => pos += idx + piece.len(),
            None => return false,
        }
    }
    if last.is_empty() {
        return true;
    }
    s[pos..].ends_with(last) && s.len() - pos >= last.len()
}

/// Kebab-case label set for an NFD `FaceFlags` bitmap — matches
/// `nfdc face list`'s rendering.  The three bits we recognise:
/// `local-fields`, `lp-reliability`, `congestion-marking`.  Other
/// bits are ignored silently (NFD ignores unknown bits too).
fn flag_bit_labels(flags: u64) -> Vec<&'static str> {
    let mut out = Vec::new();
    // Bit constants live in ndn-transport; mirror them here to avoid a
    // CLI → transport dep just for three numbers.
    if flags & 0b001 != 0 {
        out.push("local-fields");
    }
    if flags & 0b010 != 0 {
        out.push("lp-reliability");
    }
    if flags & 0b100 != 0 {
        out.push("congestion-marking");
    }
    out
}

fn print_fib_list(entries: &[ndn_config::FibEntry]) {
    // Compute column width for the prefix column.
    let prefix_w = entries
        .iter()
        .flat_map(|e| {
            let p = e.name.to_string();
            std::iter::repeat_n(p.len(), e.nexthops.len().max(1))
        })
        .max()
        .unwrap_or(0)
        .max(6);

    println!("{:<prefix_w$}  {:>6}  {:>6}", "Prefix", "FaceID", "Cost");
    println!("{}", "\u{2500}".repeat(prefix_w + 16));

    for entry in entries {
        let prefix = entry.name.to_string();
        for nh in &entry.nexthops {
            println!("{:<prefix_w$}  {:>6}  {:>6}", prefix, nh.face_id, nh.cost);
        }
    }
}

fn print_rib_list(entries: &[ndn_config::RibEntry]) {
    // Compute column width for the prefix column.
    let prefix_w = entries
        .iter()
        .flat_map(|e| {
            let p = e.name.to_string();
            std::iter::repeat_n(p.len(), e.routes.len().max(1))
        })
        .max()
        .unwrap_or(0)
        .max(6);

    println!(
        "{:<prefix_w$}  {:>6}  {:>8}  {:>6}  Flags",
        "Prefix", "FaceID", "Origin", "Cost"
    );
    println!("{}", "\u{2500}".repeat(prefix_w + 36));

    for entry in entries {
        let prefix = entry.name.to_string();
        for route in &entry.routes {
            let origin = origin_str(route.origin);
            let flags = route_flags_str(route.flags);
            let expiry = if let Some(ep) = route.expiration_period {
                format!("  expiry={}s", ep / 1000)
            } else {
                String::new()
            };
            println!(
                "{:<prefix_w$}  {:>6}  {:>8}  {:>6}  {}{}",
                prefix, route.face_id, origin, route.cost, flags, expiry,
            );
        }
    }
}

fn print_strategy_list(entries: &[ndn_config::StrategyChoice]) {
    // Compute column width for the prefix column.
    let prefix_w = entries
        .iter()
        .map(|e| e.name.to_string().len())
        .max()
        .unwrap_or(0)
        .max(6);

    println!("{:<prefix_w$}  Strategy", "Prefix");
    println!("{}", "\u{2500}".repeat(prefix_w + 2 + 32));

    for entry in entries {
        let prefix = entry.name.to_string();
        println!("{:<prefix_w$}  {}", prefix, entry.strategy);
    }
}

fn print_params(params: &ndn_config::ControlParameters) {
    println!("\u{2713} 200 OK");
    if let Some(ref name) = params.name {
        println!("  name:      {name}");
    }
    if let Some(id) = params.face_id {
        println!("  face-id:   {id}");
    }
    if let Some(ref uri) = params.uri {
        println!("  uri:       {uri}");
    }
    if let Some(ref local_uri) = params.local_uri {
        println!("  local-uri: {local_uri}");
    }
    if let Some(cost) = params.cost {
        println!("  cost:      {cost}");
    }
    if let Some(origin) = params.origin {
        println!("  origin:    {} ({origin})", origin_str(origin));
    }
    if let Some(flags) = params.flags {
        println!("  flags:     {} ({flags:#x})", route_flags_str(flags));
    }
    if let Some(ref strategy) = params.strategy {
        println!("  strategy:  {strategy}");
    }
    if let Some(capacity) = params.capacity {
        println!("  capacity:  {}", fmt_bytes(capacity));
    }
    if let Some(count) = params.count {
        println!("  count:     {count}");
    }
}

/// A link command's answer: what was done, or (exit status non-zero) why
/// nothing was.
fn link_command_result(
    resp: Result<ndn_ipc::refusal::Detail, ndn_ipc::ForwarderError>,
) -> anyhow::Result<()> {
    match resp.map_err(link_error) {
        Ok(done) => {
            println!("{}", link_done_text(&done));
            Ok(())
        }
        Err(ndn_ipc::ForwarderError::Command { code, text }) => anyhow::bail!("{code} {text}"),
        Err(e) => anyhow::bail!("{e}"),
    }
}

/// How ndn-ctl words the link details whose neutral sentence stands in for
/// the daemon's configuration and commands.
const LINK_WORDS: ndn_mgmt_wire::LinkWords<'static> = ndn_mgmt_wire::LinkWords {
    peer_entry: "[[peer]]",
    renew: "`ndn-fwd renew`",
    expect_key: "add [[peer]] key = \"{key}\" to the other device's config",
};

/// What a link command did, in ndn-ctl's words.
fn link_done_text(done: &ndn_ipc::refusal::Detail) -> String {
    use ndn_mgmt_wire::link_code;
    let Some(label) = done.param("label") else {
        return done.text.clone();
    };
    match done.code.as_str() {
        link_code::LINKING => {
            format!("linking to {label}, whatever its mode, until it is disconnected")
        }
        link_code::LINK_RELEASED => format!(
            "no longer asking for the link to {label}: an `off` link closes now, an `on-demand` \
             one once idle; an `always` link stays up (set its mode to off to close it)"
        ),
        link_code::LINK_MODE_SET => {
            let mode = match (done.param("mode"), done.param("idle_secs")) {
                (Some("on-demand"), Some(idle)) => {
                    format!("on-demand, closing after {idle} s idle")
                }
                (Some(mode), _) => mode.to_owned(),
                (None, _) => return done.text.clone(),
            };
            format!("{label} is now {mode} (until the daemon restarts)")
        }
        _ => done.text.clone(),
    }
}

/// `e` with a links refusal's sentence in ndn-ctl's words; any other error
/// as it is.
fn link_error(e: ndn_ipc::ForwarderError) -> ndn_ipc::ForwarderError {
    match e {
        ndn_ipc::ForwarderError::Command { code, text } => {
            let text = ndn_ipc::trust_refusal_of(code, &text)
                .map_or(text, |refusal| link_refusal_text(&refusal));
            ndn_ipc::ForwarderError::Command { code, text }
        }
        e => e,
    }
}

/// A links refusal in ndn-ctl's words; its neutral sentence for a code
/// ndn-ctl does not word.
fn link_refusal_text(refusal: &ndn_ipc::refusal::TrustRefusal) -> String {
    use ndn_cert::report::code;
    let param = |key: &str| refusal.param(key).unwrap_or_default();
    if refusal.is(code::LINKS_UNKNOWN_VERB) {
        "unknown links verb; the links module answers `list`, `connect`, `disconnect` and `mode`"
            .to_owned()
    } else if refusal.is(code::LINKS_NOT_RUNNING) {
        "this daemon runs no QUIC links: it has no key ([security] profile = \"disabled\"); \
         enable security to link"
            .to_owned()
    } else if refusal.is(code::LINK_LABEL_MISSING) {
        "name the link (its label in `ndn-ctl link list`) in Uri".to_owned()
    } else if refusal.is(code::LINK_MODE_INVALID) {
        param("mode")
            .parse::<ndn_mgmt_wire::LinkModeArg>()
            .err()
            .unwrap_or_else(|| refusal.reason.clone())
    } else if refusal.is(code::LINK_NOT_FOUND) {
        format!(
            "no link is labelled {:?}; `ndn-ctl link list` shows the labels",
            param("label")
        )
    } else if refusal.is(code::LINK_NOT_CONFIGURED) {
        format!(
            "{:?} linked in and is not configured, so it has no mode to set and is not \
             dialled: add it as a [[peer]] (or [[relay]]) to control its link",
            param("label")
        )
    } else if refusal.is(code::LINK_MODE_MISSING) {
        "name the mode in LocalUri: always, on-demand, on-demand:<idle seconds> or off".to_owned()
    } else if refusal.is(code::LINK_IDLE_OUT_OF_RANGE) {
        format!(
            "idle close {} s is outside {}..={} s: below that an on-demand link closes \
             between the packets of one exchange; pick a value in range",
            param("idle_secs"),
            param("min"),
            param("max")
        )
    } else {
        refusal.reason.clone()
    }
}

/// A management command's error, its refusal in ndn-ctl's words
/// ([`mgmt_refusal_text`]).
fn mgmt_error(e: ndn_ipc::ForwarderError) -> anyhow::Error {
    match e {
        ndn_ipc::ForwarderError::Command { code, text } => {
            let text = mgmt_refusal_text(code, &text);
            anyhow::anyhow!("{}", ndn_ipc::ForwarderError::Command { code, text })
        }
        e => anyhow::anyhow!("{e}"),
    }
}

/// The status text of a management answer in ndn-ctl's words: a structured
/// refusal of the management gate (or of a verb this daemon does not run)
/// says what to change in ndn-ctl's and the daemon's terms; any other
/// refusal is its neutral sentence, any other text as it stands.
fn mgmt_refusal_text(status_code: u64, status_text: &str) -> String {
    use ndn_cert::report::code;
    let Some(refusal) = ndn_ipc::trust_refusal_of(status_code, status_text) else {
        return status_text.to_owned();
    };
    let param = |key: &str| refusal.param(key).unwrap_or_default();
    let configured = match param("groups") {
        "" => "none configured".to_owned(),
        groups => format!("currently: {groups}"),
    };
    if refusal.is(code::COMMAND_NO_ANCHOR) {
        "refused: this command must be signed by a key trusted by `[security.mgmt] \
         trust_anchor_pib`, and none is configured. Send it over this node's local management \
         socket as the daemon's user, root, or a member of `[security] trust_admin_groups`, or \
         set trust_anchor_pib in the daemon config."
            .to_owned()
    } else if refusal.is(code::COMMAND_SIGNER_UNVERIFIABLE) {
        "refused: this command is signed by a key, but no `[security.mgmt] trust_anchor_pib` \
         is configured to verify that key. You are a local operator on this socket, so send \
         the command unsigned (without `--identity`), or set trust_anchor_pib in the daemon \
         config and restart."
            .to_owned()
    } else if refusal.is(code::COMMAND_NOT_OPERATOR) {
        let anchor = if param("anchor_configured") == "true" {
            ""
        } else {
            " (none is configured yet)"
        };
        format!(
            "refused: unsigned management commands are accepted on the local socket only from \
             the daemon's user (uid {}), root, or members of `[security] trust_admin_groups` \
             ({configured}); this request came from uid {}. Run the command as the daemon's \
             user or root, add a group you belong to to `[security] trust_admin_groups` in the \
             daemon config and restart, or sign the command with a key trusted by \
             `[security.mgmt] trust_anchor_pib`{anchor}.",
            param("daemon_uid"),
            param("uid")
        )
    } else if refusal.is(code::VALIDATION_DISABLED) {
        "validation is disabled; set [security] profile = \"default\" or \"accept-signed\" to \
         enable trust schema management"
            .to_owned()
    } else if refusal.is(code::NOT_AT_RUNTIME) && param("operation") == "ca-info" {
        "no CA configured (set [[ca]] in router TOML)".to_owned()
    } else if refusal.is(code::NOT_AT_RUNTIME) && param("operation") == "yubikey" {
        "yubikey-piv feature is not compiled in; rebuild ndn-fwd with --features yubikey-piv"
            .to_owned()
    } else {
        refusal.reason
    }
}

fn print_control_response(resp: &ControlResponse) {
    let symbol = if resp.is_ok() { "\u{2713}" } else { "\u{2717}" };
    let text = if resp.is_ok() {
        resp.status_text.clone()
    } else {
        mgmt_refusal_text(resp.status_code, &resp.status_text)
    };
    println!("{symbol} {} {text}", resp.status_code);
    if let Some(ref body) = resp.body {
        print_params(body);
    }
}

/// `ndn-ctl link list`, one item per line (scripts parse it):
/// `key`, `probes-sent`, `punches-refused`, `serve` (when reported),
/// `held-total`, `wakes-sent`, then per link `link <label>` with indented
/// `key`, `device`, and when set `mode`, `relay`, `asleep`, `down` lines,
/// then `path …` lines and one `direct …` line.
fn render_link_list_into(out: &mut String, listing: &ndn_mgmt_wire::LinkListing) {
    use std::fmt::Write as _;
    fn fingerprint(key: &Option<[u8; 32]>) -> String {
        match key {
            Some(k) => k.iter().map(|b| format!("{b:02x}")).collect(),
            None => "-".to_owned(),
        }
    }
    let _ = writeln!(out, "key {}", fingerprint(&listing.key));
    let _ = writeln!(out, "probes-sent {}", listing.probes_sent);
    let _ = writeln!(out, "punches-refused {}", listing.punches_refused);
    let render = |d: &ndn_mgmt_wire::LinkDetail| d.render(&|d, c| LINK_WORDS.word(d, c));
    if let Some(serve) = &listing.serve {
        let _ = writeln!(out, "serve {}", render(serve));
    }
    let _ = writeln!(out, "held-total {}", listing.held_total);
    let _ = writeln!(out, "wakes-sent {}", listing.wakes_sent);
    if let Some(fault) = &listing.fault_injection {
        let _ = writeln!(
            out,
            "fault-injection profile={} met={} dropped={} duplicated={} forged={} delayed={} \
             passed={} predicate-panics={}",
            fault.profile.as_deref().unwrap_or("none"),
            fault.met,
            fault.dropped,
            fault.duplicated,
            fault.forged,
            fault.delayed,
            fault.passed,
            fault.predicate_panics
        );
        out.push_str(
            "WARNING this daemon was built with the link library's test-only fault layer: it can \
             drop, duplicate, forge and delay packets on its links. Do not run it outside tests; \
             rebuild ndn-fwd without the `fault-injection` feature of ndn-link.\n",
        );
    }
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    for link in &listing.links {
        let _ = writeln!(out, "link {}", link.label);
        let _ = writeln!(out, "  key {}", fingerprint(&link.key));
        match &link.device {
            Some(d) => {
                let _ = writeln!(out, "  device {d}");
            }
            None => out.push_str("  device -\n"),
        }
        if let Some(mode) = &link.mode {
            let _ = write!(out, "  mode {mode}");
            if let Some(s) = link.idle_secs {
                let _ = write!(out, " idle-s={s}");
            }
            out.push('\n');
        }
        if let Some(r) = &link.relay {
            let _ = write!(
                out,
                "  relay {} source={} preference={}",
                r.state, r.source, r.preference
            );
            if let Some(d) = &r.detail {
                let _ = write!(out, " {}", render(d));
            }
            out.push('\n');
        }
        if let Some(a) = &link.asleep {
            let _ = writeln!(
                out,
                "  asleep since-s={} held={} hold={} wake={} wakes={}",
                a.since_secs,
                a.held,
                yes_no(a.hold),
                yes_no(a.wake),
                a.wakes
            );
        }
        if let Some(down) = &link.down {
            let _ = writeln!(out, "  down {}", render(down));
        }
        for p in &link.paths {
            let rtt = p
                .rtt_micros
                .map(|us| format!("{:.1}", us as f64 / 1000.0))
                .unwrap_or_else(|| "-".to_owned());
            let _ = write!(
                out,
                "  path {} face={} remote={} rtt-ms={rtt} age-s={}",
                p.kind,
                p.face_id,
                p.remote.as_deref().unwrap_or("-"),
                p.age_secs,
            );
            if let Some(via) = &p.via {
                let _ = write!(out, " via={via}");
            }
            out.push('\n');
        }
        let _ = write!(out, "  direct {}", link.direct_state);
        if let Some(s) = link.retry_in_secs {
            let _ = write!(out, " retry-in-s={s}");
        }
        if let Some(d) = &link.direct {
            let _ = write!(out, " {}", render(d));
        }
        out.push('\n');
    }
}

#[cfg(test)]
mod ctl_tests {
    use super::*;

    /// The management gate's coded refusals read as ndn-ctl printed them
    /// before the daemon answered codes.
    #[test]
    fn gate_refusals_read_as_before() {
        use ndn_cert::report::{TrustRefusal, code};
        let json = |r: TrustRefusal| serde_json::to_string(&r).unwrap();
        let not_operator = TrustRefusal::new(code::COMMAND_NOT_OPERATOR, "neutral")
            .with("uid", 1000)
            .with("daemon_uid", 0)
            .with("groups", "ndnadmin")
            .with("anchor_configured", false);
        assert_eq!(
            mgmt_refusal_text(403, &json(not_operator)),
            "refused: unsigned management commands are accepted on the local socket only from \
             the daemon's user (uid 0), root, or members of `[security] trust_admin_groups` \
             (currently: ndnadmin); this request came from uid 1000. Run the command as the \
             daemon's user or root, add a group you belong to to `[security] \
             trust_admin_groups` in the daemon config and restart, or sign the command with a \
             key trusted by `[security.mgmt] trust_anchor_pib` (none is configured yet)."
        );
        let unverifiable = TrustRefusal::new(code::COMMAND_SIGNER_UNVERIFIABLE, "neutral");
        assert!(mgmt_refusal_text(403, &json(unverifiable)).contains("without `--identity`"));
        assert_eq!(mgmt_refusal_text(500, "plain text"), "plain text");
    }

    #[test]
    fn status_renderer_includes_nfd_compatible_fields() {
        let status = ndn_mgmt_wire::GeneralStatus {
            nfd_version: "ndn-rs 0.1.0".to_owned(),
            start_timestamp_ms: 1_000,
            current_timestamp_ms: 2_500,
            n_fib_entries: 5,
            n_pit_entries: 1,
            n_cs_entries: 4,
            n_in_interests: 7,
            n_out_data: 3,
            ..Default::default()
        };

        let mut out = String::new();
        render_status_into(&mut out, &status);

        assert!(out.contains("status: 200 OK"), "{out}");
        assert!(out.contains("version: ndn-rs 0.1.0"), "{out}");
        assert!(out.contains("startTime: 1000"), "{out}");
        assert!(out.contains("uptime: 1500ms"), "{out}");
        assert!(out.contains("tables: fib=5 pit=1 cs=4"), "{out}");
    }

    /// Tier 4 §C — the renderer prints every ndn-rs extension field
    /// with the labels operators read in the design doc's example
    /// output.
    #[test]
    fn ndnctl_renders_extended_fields() {
        let fs = ndn_config::FaceStatus {
            face_id: 259,
            uri: "udp4://192.168.1.10:6363".to_owned(),
            local_uri: "udp4://192.168.1.5:53412".to_owned(),
            face_scope: 0,
            face_persistency: 0,
            link_type: 0,
            mtu: Some(8800),
            base_congestion_marking_interval: Some(100_000),
            default_congestion_threshold: Some(50_000),
            n_in_interests: 12503,
            n_in_data: 8741,
            n_in_nacks: 12,
            n_out_interests: 8741,
            n_out_data: 12503,
            n_out_nacks: 0,
            n_in_bytes: 4_200_000,
            n_out_bytes: 3_100_000,
            n_satisfied_interests: 8721,
            n_unsatisfied_interests: 20,
            flags: 0b011, // local-fields + lp-reliability
            n_lp_acks_received: Some(12489),
            n_lp_resent_packets: Some(14),
            n_lp_rto_expirations: Some(13),
            n_congestion_marks_sent: Some(3),
            n_congestion_marks_received: Some(0),
            effective_mtu: Some(8500),
            feature_set: vec![
                "fragmentation".to_owned(),
                "reassembly".to_owned(),
                "local-fields".to_owned(),
                "reliability".to_owned(),
                "congestion-marking".to_owned(),
                "trace-context".to_owned(),
            ],
            rto_micros: Some(420),
            n_reasm_fragments_in: Some(600),
            n_reasm_completed: Some(90),
            n_reasm_timed_out: Some(10),
            n_reasm_fragments_wasted: Some(35),
            n_lp_unacked_evictions: Some(7),
            n_lp_fast_retx: Some(5),
            n_lp_duplicate_frames: Some(6),
            n_lp_acks_sent: Some(12500),
            n_reasm_fragments_rejected: Some(4),
            n_reasm_groups_evicted: Some(1),
            n_in_drops: Some(8),
        };
        let mut out = String::new();
        render_face_list_into(&mut out, &[fs]);

        // Flag-bit line shows kebab-case labels in nfdc order.
        assert!(
            out.contains("flags:  local-fields lp-reliability"),
            "missing flag labels in output:\n{out}",
        );
        // Congestion line covers base-interval / threshold / mark counters.
        assert!(out.contains("base-interval=100000µs"), "{out}");
        assert!(out.contains("threshold=50000"), "{out}");
        assert!(out.contains("marks-sent=3"), "{out}");
        // Reliability line covers RTO + resent counter.
        assert!(out.contains("rto=420µs"), "{out}");
        assert!(out.contains("resent=14"), "{out}");
        assert!(out.contains("fast-retx=5"), "{out}");
        // dup-rx says whether retransmission repaired loss; acks-tx vs the
        // peer's acks-rx gives the ack delivery ratio.
        assert!(out.contains("dup-rx=6"), "{out}");
        assert!(out.contains("acks-tx=12500"), "{out}");
        assert!(out.contains("acks-rx=12489"), "{out}");
        // Features line covers the full pipeline names.
        assert!(
            out.contains("features: fragmentation reassembly local-fields reliability congestion-marking trace-context"),
            "missing features line in:\n{out}",
        );
        // complete% = completed / (completed + timed-out) -- the number that
        // actually says whether multi-fragment delivery is working.
        assert!(
            out.contains("reassembly:"),
            "face list must surface reassembly counters:\n{out}"
        );
        assert!(out.contains("completed=90"), "{out}");
        assert!(out.contains("timed-out=10"), "{out}");
        assert!(out.contains("fragments-wasted=35"), "{out}");
        assert!(out.contains("complete=90.0%"), "{out}");
        assert!(out.contains("gave-up=13"), "{out}");
        assert!(out.contains("evicted=7"), "{out}");
        assert!(out.contains("rejected=4"), "{out}");
        assert!(out.contains("evicted-groups=1"), "{out}");
        assert!(out.contains("nacks=12  bytes=4.0 MiB  lost=8"), "{out}");
    }

    fn make(uri: &str, local_uri: &str) -> ndn_config::FaceStatus {
        ndn_config::FaceStatus {
            uri: uri.to_owned(),
            local_uri: local_uri.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn ndnctl_filter_by_scheme() {
        let faces = vec![
            make("udp4://1.2.3.4:6363", "udp4://0.0.0.0:53412"),
            make("tcp4://5.6.7.8:6363", "tcp4://0.0.0.0:0"),
            make("shm://app", ""),
        ];
        let udp = filter_face_list(&faces, Some("udp4"), None, None);
        assert_eq!(udp.len(), 1);
        assert!(udp[0].uri.starts_with("udp4"));

        let shm = filter_face_list(&faces, Some("shm"), None, None);
        assert_eq!(shm.len(), 1);
        assert_eq!(shm[0].uri, "shm://app");
    }

    #[test]
    fn ndnctl_filter_by_remote_glob() {
        let faces = vec![
            make("udp4://192.168.1.10:6363", "udp4://0.0.0.0:0"),
            make("udp4://192.168.1.11:6363", "udp4://0.0.0.0:0"),
            make("udp4://10.0.0.5:6363", "udp4://0.0.0.0:0"),
        ];
        let matched = filter_face_list(&faces, None, Some("udp4://192.168.1.*:6363"), None);
        assert_eq!(matched.len(), 2, "two 192.168.1.x matches expected");

        let exact = filter_face_list(&faces, None, Some("udp4://10.0.0.5:6363"), None);
        assert_eq!(exact.len(), 1);
    }

    #[test]
    fn ndnctl_filter_by_local_glob() {
        let faces = vec![
            make("udp4://1.1.1.1:6363", "udp4://192.168.1.5:53412"),
            make("udp4://2.2.2.2:6363", "udp4://10.0.0.5:48391"),
        ];
        let matched = filter_face_list(&faces, None, None, Some("udp4://192.168.*"));
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].local_uri, "udp4://192.168.1.5:53412");
    }

    #[test]
    fn ndnctl_filter_combined_and_semantics() {
        let faces = vec![
            make("udp4://192.168.1.10:6363", "udp4://0.0.0.0:0"),
            make("tcp4://192.168.1.10:6363", "tcp4://0.0.0.0:0"),
        ];
        let matched = filter_face_list(&faces, Some("udp4"), Some("*192.168.1.*"), None);
        assert_eq!(matched.len(), 1);
        assert!(matched[0].uri.starts_with("udp4"));
    }

    #[test]
    fn ndnctl_filter_empty_passes_all() {
        let faces = vec![make("udp4://1.1.1.1:6363", ""), make("shm://app", "")];
        let matched = filter_face_list(&faces, None, None, None);
        assert_eq!(matched.len(), 2);
    }

    /// Pre-Tier-4 forwarders (and PassthroughLinkService faces)
    /// produce `FaceStatus` with no extension fields.  The renderer
    /// stays silent for those lines — no empty headers.
    #[test]
    fn ndnctl_renders_extended_fields_skips_when_absent() {
        let fs = ndn_config::FaceStatus {
            face_id: 1,
            uri: "shm://app".to_owned(),
            ..Default::default()
        };
        let mut out = String::new();
        render_face_list_into(&mut out, &[fs]);
        assert!(
            !out.contains("congestion:"),
            "spurious congestion line:\n{out}"
        );
        assert!(
            !out.contains("reliability:"),
            "spurious reliability line:\n{out}"
        );
        assert!(!out.contains("features:"), "spurious features line:\n{out}");
        assert!(
            !out.contains("reassembly:"),
            "spurious reassembly line:\n{out}"
        );
    }

    #[test]
    fn link_list_renders_the_contract_format() {
        use ndn_mgmt_wire::{
            LinkAsleepEntry, LinkEntry, LinkListing, LinkPathEntry, LinkRelayEntry,
        };
        let listing = LinkListing {
            key: Some([0xab; 32]),
            probes_sent: 40,
            punches_refused: 1,
            links: vec![
                LinkEntry {
                    label: "phone".into(),
                    key: Some([0x01; 32]),
                    device: Some("/home/bob/node/phone".parse().unwrap()),
                    paths: vec![
                        LinkPathEntry {
                            kind: "direct".into(),
                            face_id: 7,
                            remote: Some("203.0.113.5:6367".into()),
                            rtt_micros: Some(12_345),
                            age_secs: 90,
                            via: None,
                        },
                        LinkPathEntry {
                            kind: "relay".into(),
                            face_id: 3,
                            remote: None,
                            rtt_micros: None,
                            age_secs: 3_600,
                            via: Some("vps".into()),
                        },
                    ],
                    direct_state: "up".into(),
                    mode: Some("on-demand".into()),
                    idle_secs: Some(60),
                    asleep: Some(LinkAsleepEntry {
                        since_secs: 300,
                        held: 4,
                        hold: true,
                        wake: false,
                        wakes: 0,
                    }),
                    ..Default::default()
                },
                LinkEntry {
                    label: "laptop".into(),
                    direct_state: "not-possible".into(),
                    direct: Some(ndn_mgmt_wire::LinkDetail::new(
                        "punch-no-probe",
                        "no probe came back",
                    )),
                    retry_in_secs: Some(20),
                    mode: Some("off".into()),
                    down: Some(ndn_mgmt_wire::LinkDetail::new(
                        "down-off",
                        "off: links when asked",
                    )),
                    ..Default::default()
                },
                LinkEntry {
                    label: "vps".into(),
                    direct_state: "none".into(),
                    mode: Some("always".into()),
                    relay: Some(LinkRelayEntry {
                        source: "namespace:/home".into(),
                        preference: 0,
                        state: "linked".into(),
                        detail: None,
                    }),
                    ..Default::default()
                },
            ],
            serve: Some(ndn_mgmt_wire::LinkDetail::new("serve-own", "own")),
            held_total: 4,
            wakes_sent: 0,
            fault_injection: None,
        };
        let mut out = String::new();
        render_link_list_into(&mut out, &listing);
        let expected = format!(
            "key {}\nprobes-sent 40\npunches-refused 1\nserve own\nheld-total 4\nwakes-sent 0\n\
             link phone\n  key {}\n  device /home/bob/node/phone\n\
             \x20 mode on-demand idle-s=60\n\
             \x20 asleep since-s=300 held=4 hold=yes wake=no wakes=0\n\
             \x20 path direct face=7 remote=203.0.113.5:6367 rtt-ms=12.3 age-s=90\n\
             \x20 path relay face=3 remote=- rtt-ms=- age-s=3600 via=vps\n\
             \x20 direct up\n\
             link laptop\n  key -\n  device -\n\
             \x20 mode off\n\
             \x20 down off: links when asked\n\
             \x20 direct not-possible retry-in-s=20 no probe came back\n\
             link vps\n  key -\n  device -\n\
             \x20 mode always\n\
             \x20 relay linked source=namespace:/home preference=0\n\
             \x20 direct none\n",
            "ab".repeat(32),
            "01".repeat(32),
        );
        assert_eq!(out, expected);
        assert!(
            !out.contains("fault"),
            "a build without the layer says nothing of it:\n{out}"
        );
    }

    /// A daemon with the test-only fault layer says so in `link list`: its
    /// profile and counters, and a warning that says what to do.
    #[test]
    fn link_list_warns_of_the_fault_layer() {
        let listing = ndn_mgmt_wire::LinkListing {
            fault_injection: Some(Box::new(ndn_mgmt_wire::LinkFaultReport {
                profile: Some("drop=0.2,seed=3".into()),
                met: 9,
                dropped: 2,
                forged: 1,
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut out = String::new();
        render_link_list_into(&mut out, &listing);
        assert!(
            out.contains(
                "fault-injection profile=drop=0.2,seed=3 met=9 dropped=2 duplicated=0 forged=1 \
                 delayed=0 passed=0 predicate-panics=0\n"
            ),
            "{out}"
        );
        assert!(out.contains("WARNING this daemon was built with"), "{out}");
        assert!(out.contains("rebuild ndn-fwd without"), "{out}");
    }

    #[test]
    fn explain_json_includes_data_inspect_error() {
        let out = render_explain_json(
            r#"{"name":"/alice","verdict":"ok"}"#,
            Some(Err::<serde_json::Value, _>("timeout".to_owned())),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["explain"]["name"], "/alice");
        assert_eq!(v["data_inspect_error"], "timeout");
    }

    #[test]
    fn render_explain_and_diagnostics_escape_ansi() {
        let esc_json = serde_json::json!({
            "name": "/evil/\x1b[31mred",
            "scope": "global",
            "verdict": "ok",
            "reasons": ["note \x1b]0;title\x07"],
            "suggestions": [],
            "fib": {
                "matched_prefix": "/evil/\x1b[31m",
                "fanout": false,
                "nexthops": [{
                    "face_id": 1,
                    "cost": 1,
                    "kind": "Udp",
                    "scope": "non-local",
                    "link_type": "point-to-point",
                    "remote_uri": "udp://\x1b[2Jhost",
                    "origins": ["static"]
                }]
            },
            "strategy": {"name": "/s", "explicit": false},
            "trust": {
                "validator_enabled": true,
                "in_transit": false,
                "held_context": {
                    "namespace": "/ns/\x1b[32m",
                    "version": 1,
                    "anchor_fingerprints": ["abcd"],
                    "revocations_count": 0
                }
            },
            "prefix_announcements": {
                "local_matching": {"announced_prefix": "/pa/\x1b[33m", "expiration_secs": 10},
                "learned_routes": [{"prefix": "/lp/\x1b[34m", "face_id": 1, "cost": 5}]
            }
        })
        .to_string();
        let mut exp_out = String::new();
        render_explain_into(&mut exp_out, &esc_json);
        assert!(!exp_out.contains('\x1b'), "raw ESC leaked:\n{exp_out}");
        assert!(!exp_out.contains('\x07'), "raw BEL leaked:\n{exp_out}");
        assert!(exp_out.contains(r"\u{1b}[31mred"), "{exp_out}");

        let diag_json = serde_json::json!({
            "held_contexts": [{"namespace": "/ns/\x1b[32m", "version": 1, "anchor_fingerprints": ["abcd"], "revocations_count": 0}],
            "local_prefix_announcements": [{"announced_prefix": "/pa/\x1b[33m", "expiration_secs": 10}],
            "learned_prefix_announcements": [{"prefix": "/lp/\x1b[34m", "face_id": 1, "cost": 5}]
        })
        .to_string();
        let mut diag_out = String::new();
        render_diagnostics_into(&mut diag_out, &diag_json);
        assert!(!diag_out.contains('\x1b'), "raw ESC leaked:\n{diag_out}");
        assert!(diag_out.contains(r"\u{1b}[32m"), "{diag_out}");
        assert!(diag_out.contains(r"\u{1b}[33m"), "{diag_out}");
        assert!(diag_out.contains(r"\u{1b}[34m"), "{diag_out}");
    }
}
