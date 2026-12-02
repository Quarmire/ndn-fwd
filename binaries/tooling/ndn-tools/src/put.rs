//! `ndn-put` — publish a file as named Data segments under
//! `/<prefix>/v=<ts>/<seg>` (ndnputchunks-compatible).

mod os_keeper;

use anyhow::{Context, Result};
use bytes::Bytes;
use clap::Parser;
use tokio::sync::mpsc;

use ndn_ipc::chunked::NDN_DEFAULT_SEGMENT_SIZE;
use ndn_tools_core::common::{ConnectConfig, EventLevel, ToolEvent};
use ndn_tools_core::put::{PutParams, run_producer};

#[derive(Parser)]
#[command(
    name = "ndn-put",
    about = "Publish a file as named Data segments (ndn-cxx format)"
)]
struct Cli {
    /// Name prefix.
    name: String,

    /// Path to the file to publish.
    file: String,

    #[arg(long, default_value_t = NDN_DEFAULT_SEGMENT_SIZE)]
    chunk_size: usize,

    #[arg(long)]
    sign: bool,

    #[arg(long)]
    hmac: bool,

    /// Sign with a key from this PIB directory (e.g. the identity `ndn-fwd
    /// enroll` certified) instead of an ephemeral key.
    #[arg(long)]
    pib: Option<String>,

    /// With `--pib`: the identity whose default key signs (default: the
    /// identity the name chooses — this device's identity in the trusted
    /// prefix covering it; refused, with why, when it only follows that
    /// prefix or none covers the name).
    #[arg(long, requires = "pib")]
    identity: Option<String>,

    #[arg(long, default_value_t = 10_000)]
    freshness: u64,

    #[arg(long, default_value_t = 0)]
    timeout: u64,

    #[arg(long, short = 'q')]
    quiet: bool,

    #[arg(long, default_value_t = ndn_config::ManagementConfig::default().face_socket)]
    face_socket: String,

    #[arg(long)]
    no_shm: bool,

    /// Hint for the SHM ring slot size: maximum Data content body the
    /// producer expects to emit, in bytes. Defaults to `chunk_size`
    /// so 1 MiB segments automatically get a 1 MiB-capable SHM ring.
    /// Ignored with `--no-shm`.
    #[arg(long)]
    mtu: Option<usize>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    os_keeper::install();

    let payload = tokio::fs::read(&cli.file)
        .await
        .with_context(|| format!("reading {}", cli.file))?;

    let (tx, mut rx) = mpsc::channel::<ToolEvent>(256);
    // Awaited before exiting, so no queued line is lost at shutdown.
    let printer = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev.level {
                EventLevel::Error | EventLevel::Warn => eprintln!("{}", ev.text),
                _ => {
                    if !ev.text.is_empty() {
                        eprintln!("{}", ev.text);
                    }
                }
            }
        }
    });

    let result = run_producer(
        PutParams {
            conn: ConnectConfig {
                face_socket: cli.face_socket,
                use_shm: !cli.no_shm,
                mtu: cli.mtu,
            },
            name: cli.name,
            data: Bytes::from(payload),
            chunk_size: cli.chunk_size,
            sign: cli.sign,
            hmac: cli.hmac,
            sign_with: cli.pib.map(|pib| ndn_tools_core::put::PibKey {
                pib: pib.into(),
                identity: cli.identity,
                keeper: ndn_tools_core::keeper::process(),
            }),
            freshness_ms: cli.freshness,
            timeout_secs: cli.timeout,
            quiet: cli.quiet,
        },
        tx,
    )
    .await;
    let _ = printer.await;
    result
}
