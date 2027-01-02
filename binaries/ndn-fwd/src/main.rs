//! `ndn-fwd` — the standalone NDN forwarder binary. Wraps
//! [`ndn_engine::ForwarderEngine`] with TOML config, face setup, neighbour
//! discovery, routing protocols, and NFD-compatible management on
//! `/localhost/nfd/`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use anyhow::Result;
use tokio_util::sync::CancellationToken;

use ndn_config::ForwarderConfig;
use ndn_config::boot;
use ndn_engine::EngineBuilder;
use ndn_security::FilePib;

use ndn_mgmt as mgmt_ndn;

fn build_obs_retention(
    cfg: &ndn_config::ObservabilityTomlConfig,
) -> ndn_observability::SpanRetention {
    let default = ndn_observability::SpanRetention::default();
    let window = if cfg.retention.is_empty() {
        default.window
    } else {
        humantime::parse_duration(&cfg.retention).unwrap_or(default.window)
    };
    let max_bytes = if cfg.max_bytes == 0 {
        default.max_bytes
    } else {
        cfg.max_bytes
    };
    let max_spans = if cfg.max_spans == 0 {
        default.max_spans
    } else {
        cfg.max_spans
    };
    ndn_observability::SpanRetention {
        window,
        max_bytes,
        max_spans,
    }
}

mod active_identity;
mod approvals;
mod ca;
mod context_adopt;
mod context_publisher;
mod context_refresh;
mod context_sync;
mod enroll;
mod face_provision;
mod face_setup;
mod first_seen;
mod host_helpers;
mod installs;
mod keeper;
mod key_cmd;
// QUIC links: `[[peer]]` and `[[face]] kind = "quic"`.
#[cfg(feature = "quic")]
mod links;
// The links change-notification stream.
#[cfg(feature = "quic")]
mod link_events;
// `links/list`: the links' paths and direct-path states.
mod end_keys;
#[cfg(feature = "quic")]
mod links_mgmt;
mod monitors;
mod node_identity_cmd;
mod onboard;
mod own_certs;
mod pairing;
mod pib_vault;
// The forwarder's own names: this device's names, for ForwardingHints.
mod lan_discovery;
mod pa_announce;
mod producer_region;
// The named-radio medium face: `[[face]] kind="radio"` (one face over N radio
// capabilities). Gated behind the `radio` feature.
#[cfg(feature = "radio")]
mod radio_face;
mod readmit;
mod recover;
mod recovery_kit;
mod renewal;
mod revoke;
mod root_host;
mod root_key;
mod schema_cmd;
mod security_init;
#[cfg(feature = "smtp")]
mod smtp_email;
mod tracing_init;
mod transit_marks;
mod transport_listeners;

pub(crate) use face_setup::{FaceSetupState, run_face_setup};
pub(crate) use host_helpers::{
    build_cs, load_coding_handler, load_discovery_verifier, load_localhop_validator,
    load_mgmt_validator, load_rate_limit_pair, parse_bind_addr, parse_name,
};
pub(crate) use security_init::load_security;
use tracing_init::{build_log_inspector, init_tracing};

fn default_command_replay_cache() -> mgmt_ndn::CommandReplayCache {
    Arc::new(Mutex::new(HashMap::new()))
}

struct CliArgs {
    config_path: Option<PathBuf>,
    role: Option<ndn_config::NodeRole>,
    print_config: bool,
    log_level: Option<String>,
    list_modules: bool,
}

/// `--help` text. The parser is deliberately hand-rolled (the daemon stays
/// dependency-light; only the tooling siblings use clap), so keep this in
/// sync with the options `parse_args` accepts and the
/// `init`/`adopt`/`enroll`/`approvals`/`revoke`/`renew`/`node-identity`/
/// `context`/`schema`/`root-key`/`recovery-kit`/`recover` subcommands
/// `onboard::maybe_run` intercepts.
fn print_help() {
    println!(
        "\
ndn-fwd {version} — standalone NDN forwarder daemon

USAGE:
  ndn-fwd [OPTIONS]                       run the forwarder
  ndn-fwd init --namespace <ndn-name> [--device <name>] [--pib <dir>]
               [--force] [--root-store <store>] [--key-store os-keyring|file]
               [--passphrase-file <path> | --pin-file <path>]
               [--yubikey-slot 9c] [--yubikey-serial <n>]
               [--touch-policy always|cached|never] [--replace-slot]
               [-c <config>]
                                          create a namespace on this root
                                          device: its root key in a root store,
                                          and in the PIB its CA identity <ns>/CA,
                                          this primary device's admin identity
                                          <ns>/admin/<device> certified by the
                                          CA — device name default: the host
                                          name, sanitized — and a root-signed
                                          trust context carrying the generated
                                          role schema and the enrollment policy
                                          ([ca] approval_roles /
                                          approval_requires_invite of -c, else
                                          admin, node, member by an invite
                                          and an admin's approval; guest by
                                          invite), the link
                                          policy ([ca] link_roles /
                                          relay_roles / enrollment_links /
                                          direct_paths / direct_pairs of -c,
                                          else any role links, node relays,
                                          enrollment links on, direct paths
                                          between admin, member and node) and
                                          the relays it advertises
                                          ([[ca.relay]] of -c, else none),
                                          print its
                                          ndn-trust://anchor envelope and the
                                          [security] lines for ndn-fwd.toml,
                                          and exit. <store>: os-keyring (the
                                          default; the OS keychain), sealed-file
                                          (a SafeBag sealed by a passphrase,
                                          asked twice), yubikey-piv (generated
                                          on the token; PIN), file (plaintext,
                                          unprotected: tests). A passphrase or
                                          PIN is read from NDN_ROOT_PASSPHRASE /
                                          NDN_ROOT_PIN, the --*-file, else the
                                          terminal; never from the command line.
                                          A yubikey-piv slot that already holds
                                          a key is refused unless --replace-slot
                                          (its key is destroyed). --key-store:
                                          where the PIB keeps the CA, admin and
                                          later keys, recorded in
                                          <pib>/custody.toml: os-keyring (sealed
                                          by the OS keychain; the default when
                                          one is reachable) or file (readable by
                                          every program of this user: a host
                                          without a login session). With
                                          neither recorded nor reachable, init
                                          is refused (no-default-key-store)
  ndn-fwd adopt <anchor-link> [-c <config>] [--pib <dir>]
                                          adopt the namespace an ndn-trust://anchor
                                          link names: the running daemon checks
                                          the context against the link's expected
                                          fingerprint (fetching it by name when
                                          the link carries only the fingerprint),
                                          then trusts, stores and publishes it;
                                          without a daemon an inline context is
                                          verified and stored in <pib>/contexts/
  ndn-fwd enroll <invite-link> [--device <name>] [--force] [-c <config>]
  ndn-fwd enroll <anchor-link> --role admin|node [--device <name>] [--force]
                 [-c <config>]
                                          enroll this node with the CA of the
                                          namespace the link names: the running
                                          daemon generates the key for
                                          <ns>/<role>/<device> in its PIB
                                          (device default: the host name,
                                          sanitized), adopts the namespace's
                                          trust context if it holds none, and
                                          — a member or guest — redeems the
                                          invite's token, or — a role the
                                          namespace certifies on an admin's
                                          approval — answers pending with a
                                          request id and a six-digit
                                          verification code, then asks the CA
                                          until an admin decides, across
                                          restarts; it stores the certificate
                                          and adds the identity: Data under the
                                          namespace is signed with its key, the
                                          node's other trusted prefixes keep
                                          theirs, and the node identity stays
                                          (only a node's first identity becomes
                                          the PIB's default and node identity).
                                          --force enrolls another key
                                          although the node already holds a
                                          certificate there; the CA certifies a
                                          new key for the same <device> only once
                                          the old certificate is revoked or an
                                          admin approves it, so pick another
                                          --device otherwise
  ndn-fwd enroll --status [-c <config>]   this node's requests for an admin's
                                          approval: pending, issued, denied (and
                                          why), expired
  ndn-fwd pair [--role member|guest|node] [--device <name>] [--ttl <minutes>]
               [--ca <namespace>] [-c <config>]
                                          on the CA's device: make a pairing
                                          code (one use, 5 minutes unless
                                          --ttl, 1 to 60); prints the code, its
                                          first contact (the namespace's relay,
                                          else this device's address with a
                                          pair-lan-only warning) and expiry
                                          (the code is an invite: `ndn-fwd-tokens
                                          list` lists it, `ndn-fwd-tokens
                                          withdraw <id>` ends it now; never an
                                          admin: make an admin by invite)
  ndn-fwd pair <code> [--device <name>] [-c <config>]
                                          on the new device: pair by the code;
                                          shows six digits to compare with
                                          `ndn-fwd approvals list` on the CA's
                                          device, and waits for the approval
                                          there; a refusal prints its code and
                                          what to do
  ndn-fwd approvals list [-c <config>]
  ndn-fwd approvals approve <request-id | code> [-c <config>]
  ndn-fwd approvals deny <request-id | code> [--reason <text>] [-c <config>]
                                          list or decide requests for an admin's
                                          approval: on the CA host its own
                                          (recorded as decided by the local
                                          operator), on an admin device those
                                          of each namespace it administers
                                          (signed with its admin key and pushed
                                          to the namespace's CA); approve only
                                          when the code matches the one the
                                          new device shows
  ndn-fwd revoke <device-identity | key-name | cert-name> [--pib <dir>]
                [--cut <file>] [--lost <when>] [--namespace <prefix>]
                [-c <config>] [--passphrase-file <path> | --pin-file <path>]
                                          on the root device: sign, here, a new
                                          version of the namespace's trust
                                          context that revokes the device's
                                          key(s), and hand it to the daemon,
                                          which stores and publishes it; its CA
                                          then never certifies them again and
                                          the device name is free for a new
                                          key. Other nodes refuse the key once
                                          they hold that version. --cut: the
                                          cut file of one of those keys (its
                                          device's data layer writes it with
                                          `cut <key> <file> --held-before
                                          <when>`), signed beside it: the
                                          packets it lists stay accepted (and
                                          the key's certificates served),
                                          everything else the key signed is
                                          refused; without it every packet is
                                          refused and the CA stops serving the
                                          certificates. --lost says when the
                                          device was lost (else the time of
                                          this command is signed). With --cut
                                          it asks
                                          \"When did you lose it?\" (--lost
                                          <when> without a terminal: RFC 3339,
                                          `2h ago` or `now`) and refuses a cut
                                          file without a time bound or bounded
                                          later than that; the entries the
                                          bound left out are listed for
                                          readmit. A sealed-file or
                                          yubikey-piv root asks for its
                                          passphrase / PIN here; it never
                                          leaves this command
  ndn-fwd readmit <key-name> <full-name>... [--namespace <prefix>]
                [--pib <dir>] [-c <config>]
                [--passphrase-file <path> | --pin-file <path>]
                                          on the root device: a new version
                                          adding exact packets (each full name
                                          ending in sha256digest=<64 hex>, in
                                          the key's device log) to the cut of
                                          a key revoked with one, handed to the
                                          daemon as revoke does; names its cut
                                          accepts already sign nothing
  ndn-fwd status [--pib <dir>] [-c <config>]
                                          list the keys whose authority over
                                          Data ended and that no version
                                          revokes yet (on the root device) —
                                          lapsed keys of a role listed in
                                          DataRequiresCut (every role in a
                                          namespace init makes) and keys
                                          replaced by a newer key of the same
                                          device — each with the data-host line
                                          that writes its cut file; for a
                                          context that lists fewer roles,
                                          the schema data-requires-cut
                                          command that lists them all; on any
                                          device, a key of its own whose
                                          certificate lapsed (its Data is
                                          refused until it is enrolled again)
  ndn-fwd end-keys [--cut <file>]... [--namespace <prefix>] [--yes]
                [--pib <dir>] [-c <config>]
                [--passphrase-file <path> | --pin-file <path>]
                                          on the root device: one new version
                                          revoking every ending key a cut file
                                          is given for (bounded at or before
                                          the key's end), each with its cut; a
                                          key without a cut file is listed and
                                          never revoked. What a key signed
                                          before its end stays accepted; what
                                          it signed after (a device offline
                                          across its NotAfter) stays refused
                                          until readmit. The root device's own
                                          key ends this way too. --yes: no
                                          confirmation, only for a root store
                                          that unlocks without a secret (e.g.
                                          run from a timer)
  ndn-fwd renew [-c <config>]             renew, now, the certificates the
                                          namespace CA issued to this node:
                                          same key, no invite (the daemon also
                                          renews on its own once less than
                                          [security] renew_before is left: a
                                          fraction of the lifetime, or a time
                                          before expiry such as \"30d\");
                                          an expired certificate, a revoked key
                                          or a non-renewable role (guest) is
                                          not renewed: the device enrols again
                                          with a new invite
  ndn-fwd node-identity [<identity>] [--pib <dir>] [-c <config>]
                                          show the node identity — what the
                                          daemon signs its own packets as
                                          (management, discovery, links) — and
                                          why, and the identities it signs
                                          Data as (one per trusted prefix); with
                                          <identity> (one of them) record it as
                                          the PIB's default identity: the node
                                          identity from the next start, unless
                                          [security] identity names another.
                                          Enrolling never changes it
  ndn-fwd context refresh [<namespace>] [-c <config>]
                                          check the held trust context(s) for a
                                          newer version now (the daemon also
                                          checks every [security]
                                          context_refresh_secs) and adopt one
                                          signed by an anchor of the held
                                          version (its root or a recovery
                                          kit), following the versions in
                                          between one by one after a recovery
  ndn-fwd schema show [--pib <dir>] [--namespace <ns>]
                                          print an adopted context's trust
                                          schema as readable rules
  ndn-fwd schema explain <data-name> <key-name> [--pib <dir>] [--namespace <ns>]
                                          say whether <key-name> may sign
                                          <data-name> and which rule decides
                                          (exit status 1 on deny)
  ndn-fwd schema update [--namespace <ns>] [--accept-narrowing] [-c <config>] [--pib <dir>]
                                          on the root device: sign, here, a new
                                          version of the namespace's trust
                                          context carrying the current
                                          generated schema (a namespace made by
                                          an earlier release gains the rules
                                          added since) and the enrollment
                                          policy its CA enforces, the link
                                          policy and relays [ca] of -c states
                                          (else the held ones), and hand it to
                                          the daemon. Prints the rules added
                                          and removed and the link policy and
                                          relay changes; refused when a rule
                                          devices hold would be removed, the
                                          link policy narrows or an advertised
                                          relay is dropped, unless
                                          --accept-narrowing
  ndn-fwd schema data-requires-cut <role>[,<role>...]|none [--namespace <ns>] [--yes]
                [-c <config>] [--pib <dir>]
                [--passphrase-file <path> | --pin-file <path>]
                                          on the root device: a new version
                                          listing exactly those device roles
                                          in DataRequiresCut: Data a key of a
                                          listed role signs is accepted only
                                          while a certificate of the key is
                                          valid, or once the key is revoked
                                          with a cut (init lists every role).
                                          Before signing it lists the keys
                                          that lapsed already and that every
                                          node would then refuse, and asks to
                                          confirm (--yes: no question)
  ndn-fwd root-key status [--namespace <prefix>] [--pib <dir>]
                                          where this root device keeps its
                                          namespace root keys (each trusted
                                          prefix it is the root of)
  ndn-fwd root-key move --to <store> [--namespace <prefix>] [--pib <dir>]
                [--passphrase-file <path>]
                                          move the root key into another store
                                          (os-keyring, sealed-file): the new
                                          store must sign as the root before
                                          the old copy is removed (a plaintext
                                          file is overwritten first). A
                                          software root cannot move onto a
                                          YubiKey (PIV takes no Ed25519 key)
  ndn-fwd key protect <key> | --all [--pib <dir>] [-c <config>]
                                          seal keys kept in files by the OS
                                          keychain (--all: every key and secret,
                                          and new keys go there too); the
                                          plaintext is shredded only once the
                                          sealed key opens. Copies in backups
                                          or snapshots are not removed. The
                                          daemon opens them so at its next start
  ndn-fwd key store os-keyring|file [--pib <dir>] [-c <config>]
                                          where the PIB keeps keys made from
                                          now on; keys made before stay put
  ndn-fwd recovery-kit create --format words|file|yubikey [--out <path>]
                [--kit-passphrase-file <path>] [--kit-pin-file <path>]
                [--kit-yubikey-slot 9d] [--kit-yubikey-serial <n>]
                [--kit-touch-policy always|cached|never] [--replace-slot] [--escrow]
                [--passphrase-file <path> | --pin-file <path>] [--pib <dir>]
                [--namespace <prefix>]
                                          on the root device: make a recovery
                                          kit — a separate recovery key added
                                          as an anchor of the trust context in a
                                          new version the root signs (the root
                                          store's passphrase / PIN is asked):
                                          words (24 BIP39 words shown once),
                                          file (a SafeBag sealed by a kit
                                          passphrase, written 0600 to --out) or
                                          yubikey (P-256 on a second token's PIV
                                          slot; never the root's token, never
                                          over a slot's key unless
                                          --replace-slot). --escrow (words and
                                          file only) also lists an escrow key
                                          derived from the kit: anyone with the
                                          kit can open everything sealed to
                                          you. The version goes to
                                          the daemon that uses this PIB. Kit
                                          secrets come from
                                          NDN_KIT_PASSPHRASE / NDN_KIT_PIN /
                                          NDN_KIT_WORDS, the --*-file, else the
                                          terminal
  ndn-fwd recovery-kit list [--namespace <ns>] [--pib <dir>]
                                          the anchors of the held trust context:
                                          root and recovery kits
  ndn-fwd recovery-kit check words|yubikey|<kit-file> [--namespace <ns>]
                [--words-file <path>] [--kit-passphrase-file <path>]
                [--kit-pin-file <path>] [--kit-yubikey-slot <slot>]
                [--kit-yubikey-serial <n>] [--pib <dir>]
                                          open a kit and confirm its key is a
                                          recovery anchor of the held context;
                                          signs nothing
  ndn-fwd recovery-kit refresh <kit-file> [--pib <dir>]
                                          rewrite a kit file's own copy of the
                                          namespace (up to the newest version
                                          held), expected fingerprint and Hub
                                          endpoints; its sealed key is not
                                          touched, no passphrase asked. Do it
                                          after a version removes keys
  ndn-fwd recovery-kit revoke <recovery-key-name>
                [--passphrase-file <path> | --pin-file <path>] [--pib <dir>]
                [--namespace <prefix>]
                                          on the root device: a new version
                                          without that recovery anchor, revoking
                                          its key
  ndn-fwd recover --kit words|yubikey|<kit-file>
                [--keep-kit <recovery-key-name>]... [--cut <file>]... [--lost <when>]
                [--in-hand <device>]...
                [--recertify-cuts yes|no] [--namespace <ns>]
                [--device <name>] [--words-file <path>]
                [--kit-passphrase-file <path>] [--kit-pin-file <path>]
                [--kit-yubikey-slot <slot>] [--kit-yubikey-serial <n>]
                [--root-store <store>] [--passphrase-file <path> | --pin-file <path>]
                [--yubikey-slot 9c] [--yubikey-serial <n>]
                [--touch-policy always|cached|never] [--replace-slot]
                [-c <config>] [--pib <dir>] [--from-held] [--without-escrow]
                [--from network|held] [--endpoint <ip:port>]... [--kit-copy <version>]
                                          on a replacement device (its daemon
                                          using this PIB): fetch the
                                          namespace's newest version (held:
                                          refreshed; else adopted over a link
                                          to each --endpoint, a Hub, or a file
                                          kit's own, then jumped past by 64;
                                          --from held: never adopted), then
                                          make this the root
                                          device — a new root (as init; never
                                          on the kit's token), a new CA key and
                                          admin identity — with a version
                                          signed by the kit's recovery key,
                                          handed to the daemon. The
                                          old root, CA and admin keys are
                                          revoked and devices enroll again,
                                          except those you have in your hand:
                                          it asks which of the devices it knew
                                          before the loss you still have
                                          (without a terminal: --in-hand
                                          <device>, with --lost); a Hub you
                                          don't keep is revoked by name.
                                          Of the other recovery kits only those
                                          named with --keep-kit stay (the rest
                                          are revoked), whatever became of the
                                          old root device. --cut: the
                                          cut file of a key it
                                          revokes (the old admin key, a kit
                                          not kept), signed beside it; it must
                                          be bounded at or before the time the
                                          old root device was lost (asked, or
                                          --lost <when>, which counts without
                                          --cut too). Every cut held is
                                          carried except orphan cuts and cuts
                                          outside their key's log (listed as
                                          dropped_cut). Then the cuts are shown
                                          and it asks whether the new CA
                                          certifies those keys again
                                          (--recertify-cuts yes|no without a
                                          terminal; no answer is no): only a
                                          certificate with the public key the
                                          cut names; the others are listed for
                                          `ndn-fwd recertify`.
                                          --from-held: when no other node
                                          answers for the namespace, recover
                                          from the version held (you vouch
                                          that no newer one exists).
                                          --kit-copy <version>: holding none,
                                          when nothing answers, recover from a
                                          file kit's own copy at that version
                                          (the refusal names it and its date;
                                          keeping nothing)
  ndn-fwd recertify [<cert-file>]... [--yes] [--namespace <ns>] [--pib <dir>]
                [-c <config>]
                                          on the root device: show the cuts the
                                          held version revokes keys with, ask
                                          (--yes: confirmed beforehand), then
                                          certify again, by the namespace CA,
                                          each such key it has not certified
                                          yet, from a certificate with the
                                          public key its cut names given here
                                          (its Data file) or kept in this PIB,
                                          so the packets its cut accepts keep
                                          verifying after a
                                          recovery; a cut naming no public key
                                          is never certified again
                                          (no_key_digest). The CA serves them
                                          from its next start
  (all take -c/--config to find [security].pib_path; default ~/.ndn/pib)

OPTIONS:
  -c, --config <path>       TOML config file (default: built-in defaults;
                            reference: binaries/ndn-fwd/ndn-fwd.default.toml)
      --role <role>         apply operator role preset (device|gateway|relay);
                            explicit keys in --config override preset defaults
      --print-config        print the resolved effective TOML config and exit
      --log-level <level>   override the [logging] level
                            (trace|debug|info|warn|error)
      --modules             list tracing/observability module targets and exit
  -h, --help                print this help and exit
  -V, --version             print the version and exit

FACES:
  Which `[[face]]` kinds exist is decided at compile time. Default builds ship
  spsc-shm, websocket, serial, l2, fec, and rate-limit; webtransport, quic,
  bluetooth, webrtc, radio, af-xdp, cclf, and smtp are opt-in
  (`cargo build -p ndn-fwd --features webtransport,quic`).",
        version = env!("CARGO_PKG_VERSION"),
    );
}

/// Reject a malformed command line: message to stderr, hint, exit 2.
fn die_usage(msg: &str) -> ! {
    eprintln!("ndn-fwd: {msg}");
    eprintln!("hint: run `ndn-fwd --help` for usage");
    std::process::exit(2)
}

fn parse_args() -> CliArgs {
    let args: Vec<String> = std::env::args().collect();
    let mut config_path = None;
    let mut role = None;
    let mut print_config = false;
    let mut log_level = None;
    let mut list_modules = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("ndn-fwd {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "-c" | "--config" => {
                i += 1;
                match args.get(i) {
                    Some(p) => config_path = Some(PathBuf::from(p)),
                    None => die_usage("`--config` needs a value: a TOML config file path"),
                }
            }
            "--role" => {
                i += 1;
                match args.get(i) {
                    Some(r) => match r.parse::<ndn_config::NodeRole>() {
                        Ok(parsed) => role = Some(parsed),
                        Err(e) => die_usage(&e.to_string()),
                    },
                    None => die_usage("`--role` needs a value: device, gateway, or relay"),
                }
            }
            "--print-config" => {
                print_config = true;
            }
            "--log-level" => {
                i += 1;
                match args.get(i) {
                    Some(l) => log_level = Some(l.clone()),
                    None => {
                        die_usage("`--log-level` needs a value: trace, debug, info, warn, or error")
                    }
                }
            }
            "--modules" => {
                list_modules = true;
            }
            other => die_usage(&format!("unrecognized argument `{other}`")),
        }
        i += 1;
    }
    CliArgs {
        config_path,
        role,
        print_config,
        log_level,
        list_modules,
    }
}

/// The node's PIB directory: `[security] pib_path`, else the default. The
/// trust-context store sits beside it even when the node runs an ephemeral
/// identity.
fn pib_root(cfg: &ForwarderConfig) -> PathBuf {
    cfg.security
        .pib_path
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(security_init::default_pib_path)
}

/// Load the trust contexts this node adopted (`ndn-fwd adopt`, or its own
/// context from `ndn-fwd init`) from `<pib_path>/contexts/` into `mgr`'s
/// keyring — the one the engine's validator uses. Each stored context's
/// signature is re-verified against its own anchors; a file that fails is
/// logged and skipped, never trusted.
fn load_adopted_contexts(cfg: &ForwarderConfig, mgr: &ndn_security::SecurityManager) {
    let pib_root = pib_root(cfg);
    let loaded = match ndn_cert::load_persisted_contexts(&pib_root, mgr.keyring()) {
        Ok(loaded) => loaded,
        Err(e) => {
            tracing::warn!(target: "security", error = %e, "cannot read adopted trust contexts");
            return;
        }
    };
    for (path, result) in loaded {
        match result {
            Ok(ctx) => tracing::info!(
                target: "security",
                namespace = %ctx.namespace(),
                version = ctx.version(),
                path = %path.display(),
                "loaded adopted trust context"
            ),
            Err(e) => tracing::warn!(
                target: "security",
                path = %path.display(),
                error = %e,
                "refusing stored trust context"
            ),
        }
    }
}

/// Say at startup, in one line, how Data from validated faces (every face
/// but a program face: TCP, UDP, WebTransport, QUIC and the like, loopback
/// included, and the Unix socket of any user who is not the daemon's, root or
/// in `[security] program_groups`) is validated: the mapping is
/// `boot::configure_data_path`'s.
fn log_data_validation(sec: &ndn_config::SecurityConfig, ephemeral: bool) {
    if !sec.validator_enabled || sec.profile == "disabled" {
        if sec.profile.is_empty() {
            // `SecurityConfig::default()`: the config has no [security] table.
            tracing::warn!(
                target: "security",
                "no [security] table: Data from network faces (loopback ones included) and from other users' sockets is forwarded and cached \
                 WITHOUT validation (profile \"disabled\"). Add a [security] table to \
                 validate: profile = \"default\" (chain to this node's trust anchors) or \
                 \"accept-signed\" (signature only)."
            );
        } else {
            tracing::warn!(
                target: "security",
                "[security] disables validation: Data from network faces (loopback ones included) and from other users' sockets is forwarded and \
                 cached WITHOUT validation."
            );
        }
    } else if sec.profile == "accept-signed" {
        tracing::info!(
            target: "security",
            "[security] profile = \"accept-signed\": Data from network faces (loopback ones included) and from other users' sockets must carry a \
             signature that verifies against its signer's certificate; no trust anchor is \
             required."
        );
    } else if ephemeral {
        tracing::warn!(
            target: "security",
            "[security] profile = \"default\" with an ephemeral identity: the only trust \
             anchors are this node's own key and adopted trust contexts, so key-signed Data \
             from network faces (loopback ones included) and from other users' sockets that chains to neither is REFUSED (untrusted-root). Configure \
             an identity whose PIB holds trust anchors, or `ndn-fwd adopt <anchor link>`."
        );
    } else {
        tracing::info!(
            target: "security",
            "[security] profile = \"default\": Data from network faces (loopback ones included) and from other users' sockets must chain to a trust \
             anchor of this node (its PIB's anchors, trust_anchor, adopted trust contexts)."
        );
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    keeper::install_os();
    // Onboarding subcommands (`init` / `adopt`) run and exit before the daemon
    // starts; everything else falls through to the forwarder.
    if let Some(result) = onboard::maybe_run().await {
        return result;
    }

    let cli = parse_args();

    if cli.list_modules {
        for target in ndn_engine::observability::targets::enumerate() {
            println!("{target}");
        }
        return Ok(());
    }

    // Load config before tracing init so the logging section is available.
    // Hold the raw TOML so cfg-gated parsers (fec, rate-limit) can read
    // their own sections without re-loading or coupling `ForwarderConfig`
    // to draft/extension crates.
    let raw_toml: Option<String> = match cli.config_path.as_ref() {
        Some(path) => Some(std::fs::read_to_string(path)?),
        None => None,
    };
    let fwd_config = match raw_toml.as_deref() {
        Some(s) => ForwarderConfig::from_str_with_role(s, cli.role)?,
        None => cli.role.map(ForwarderConfig::from_role).unwrap_or_default(),
    };
    if cli.print_config {
        print!("{}", fwd_config.to_redacted_toml_string()?);
        return Ok(());
    }
    // A build with ndn-link's test-only fault layer does not start unless the
    // configuration allows it (before anything is opened).
    #[cfg(feature = "quic")]
    links::check_fault_layer(&fwd_config)?;

    // Build the span publisher first so it can attach to the tracing
    // subscriber before any spans open. Installed on the engine after build.
    let obs_publisher: Option<Arc<ndn_observability::SpanPublisher>> =
        if fwd_config.observability.publish_to_ndn {
            let obs_cfg = &fwd_config.observability;
            let prefix = parse_name(&obs_cfg.ndn_prefix)
                .map_err(|e| e.context("[observability].ndn_prefix is not a valid NDN name"))?;
            let retention = build_obs_retention(obs_cfg);
            Some(ndn_observability::SpanPublisher::new(prefix, retention))
        } else {
            None
        };

    // Hold the tracing guard until shutdown. `obs_layer` (Some when
    // observability is enabled) wires the LP `TraceContext` propagation
    // hooks below.
    let tracing_handles = init_tracing(
        &fwd_config.logging,
        cli.log_level.as_deref(),
        obs_publisher
            .clone()
            .map(|p| (p, fwd_config.observability.sample)),
    );
    let _log_guard = tracing_handles.log_guard;
    let obs_layer = tracing_handles.obs_layer;

    tracing::warn!(
        target: "engine",
        "NOTICE: ndn-rs is primarily AI-authored and not yet proven spec-compliant. \
         See (internal) and \
         testbed/EXPECTED_FAILURES.md for known issues. Do not use as a reference \
         implementation of NDN."
    );

    if let Some(ref path) = cli.config_path {
        tracing::info!(target: "engine", path = %path.display(), "loading config");
    } else {
        tracing::info!(target: "engine", "no config file specified, using defaults");
    }
    if let Some(ref file) = fwd_config.logging.file {
        tracing::info!(target: "engine", path = %file, "logging to file");
    }

    let engine_config = boot::engine_config(&fwd_config);

    let security_init = load_security(&fwd_config)?;
    load_adopted_contexts(&fwd_config, &security_init.mgr);
    // The node identity — the key the daemon signs its own packets with:
    // management responses, discovery records, links — and the engine's
    // signing identities (each trusted prefix's Data with its own key). The
    // node key changes only by an operator (`[security] identity`, `ndn-fwd
    // node-identity`), or when a daemon on its ephemeral startup key enrolls
    // its first identity.
    let active_identity = security_init.node.clone().map(|node| {
        Arc::new(active_identity::ActiveIdentity::new(
            Arc::clone(&security_init.mgr),
            node,
            security_init.source,
        ))
    });
    // The keyring the engine's validator uses; a trust context adopted at
    // runtime (`security/context-adopt`, `security/enroll`) lands here.
    let trust_keyring = Arc::clone(security_init.mgr.keyring());
    let mgmt_validator = load_mgmt_validator(&fwd_config.security.mgmt)?;
    let mut localhop_validator = load_localhop_validator(&fwd_config.security.mgmt)?;

    // Prepare each CA (its signing identity from the PIB, or a throwaway key
    // with `ephemeral = true`; its store; its policy against the
    // namespace's trust context) before build, so a CA that refuses keeps
    // the daemon from starting, and splice its trust anchor into the
    // localhop validator so certs it issues authorise localhop commands.
    // The configured PIB even when the node identity fell back to an
    // ephemeral key: each CA identity is its own key in that PIB.
    let prepared_cas = ca::prepare_all(&fwd_config.ca, &pib_root(&fwd_config)).await?;
    for prepared in &prepared_cas {
        localhop_validator = Some(ca::install_localhop_anchor(prepared, localhop_validator)?);
    }
    // Publish the stored trust contexts by name (RDR) so a device holding only
    // an anchor fingerprint can fetch one; its face is attached before build.
    let context_publication = if fwd_config.security.serve_contexts {
        Some(context_publisher::prepare(&pib_root(&fwd_config)))
    } else {
        tracing::info!(
            target: "security",
            "[security] serve_contexts = false: stored trust contexts are not published"
        );
        None
    };
    let pib: Option<Arc<FilePib>> = security_init.pib_path.as_ref().and_then(|path| {
        FilePib::open(path, crate::keeper::process())
            .ok()
            .map(Arc::new)
    });
    let security_is_ephemeral = security_init.is_ephemeral;

    let cs = build_cs(&fwd_config.cs);
    // `boot::configure_data_path` applies `[security] profile`; a value that
    // names no profile is refused here instead of running as "default".
    if fwd_config.security.validator_enabled
        && !matches!(
            fwd_config.security.profile.as_str(),
            "default" | "" | "accept-signed" | "disabled"
        )
    {
        anyhow::bail!(
            "[security] profile = {:?} is not a security profile: \
             use \"default\", \"accept-signed\" or \"disabled\"",
            fwd_config.security.profile
        );
    }
    log_data_validation(&fwd_config.security, security_is_ephemeral);
    if !fwd_config.security.program_groups.is_empty() {
        tracing::warn!(
            target: "security",
            groups = ?fwd_config.security.program_groups,
            "[security] program_groups: members of these groups skip Data validation on their \
             sockets to the face socket — whatever their programs send is believed and may be \
             cached and served to everyone. Keep the list to groups you trust as you trust \
             the daemon's own user."
        );
    }

    // Parse [coding] and [rate-limit] from the same raw TOML.
    #[cfg(feature = "fec")]
    let coding_handler_arc: Option<Arc<ndn_coding::CodingMgmtHandler>> = match raw_toml.as_deref() {
        Some(s) => Some(load_coding_handler(s)?),
        None => None,
    };
    #[cfg(feature = "rate-limit")]
    let (rate_limit_handler_arc, rate_limit_hook): (
        Option<Arc<ndn_ratelimit::RateLimitMgmtHandler>>,
        Option<Arc<dyn ndn_engine::RateLimitHook>>,
    ) = match raw_toml.as_deref() {
        Some(s) => load_rate_limit_pair(s)?,
        None => (None, None),
    };

    let mut builder = boot::configure_data_path(EngineBuilder::new(engine_config), &fwd_config)
        .content_store(cs)
        .security(security_init.mgr);

    #[cfg(feature = "rate-limit")]
    {
        builder = builder.with_rate_limit_hook(rate_limit_hook.clone());
    }

    let context_publisher = match context_publication {
        Some((face, publisher)) => {
            builder = builder.face(face);
            Some(publisher)
        }
        None => None,
    };

    // Multicast and auto-enumerated face IDs are allocated before `build`
    // so discovery protocols can reference them; the actual face sockets
    // are bound after build in the face setup loop. `discovery_sd` outlives
    // build so the management handler can call `publish`/`withdraw`.
    let discovery_sd: Option<std::sync::Arc<ndn_discovery::ServiceDiscoveryProtocol>>;
    let discovery_claimed: Vec<ndn_packet::Name>;
    let pre_allocated_multicast: Vec<(ndn_transport::FaceId, usize)>;
    let pre_allocated_ether_mc: Vec<(ndn_transport::FaceId, usize)>;
    let auto_ether_pre_alloc: Vec<(ndn_transport::FaceId, String)>;
    let auto_udp_pre_alloc: Vec<(ndn_transport::FaceId, String, std::net::Ipv4Addr)>;
    let mgmt_discovery_cfg: Option<Arc<RwLock<ndn_discovery::DiscoveryConfig>>> = None;

    let auto_ether_ifaces: Vec<ndn_face::iface::InterfaceInfo> =
        if fwd_config.face_system.ether.auto_multicast {
            let list = ndn_face::iface::list_interfaces();
            tracing::debug!(
                target: "face.system",
                total = list.len(),
                "interface enumeration for ether auto_multicast"
            );
            list.into_iter()
                .filter(|i| i.is_up && i.is_multicast && !i.is_loopback)
                .filter(|i| {
                    ndn_face::iface::interface_allowed(
                        &i.name,
                        &fwd_config.face_system.ether.whitelist,
                        &fwd_config.face_system.ether.blacklist,
                    )
                })
                .collect()
        } else {
            vec![]
        };

    let auto_udp_ifaces: Vec<(String, std::net::Ipv4Addr)> =
        if fwd_config.face_system.udp.auto_multicast {
            let list = ndn_face::iface::list_interfaces();
            tracing::debug!(
                target: "face.system",
                total = list.len(),
                "interface enumeration for udp auto_multicast"
            );
            list.into_iter()
                .filter(|i| i.is_up && i.is_multicast && !i.is_loopback)
                .filter(|i| {
                    ndn_face::iface::interface_allowed(
                        &i.name,
                        &fwd_config.face_system.udp.whitelist,
                        &fwd_config.face_system.udp.blacklist,
                    )
                })
                .flat_map(|i| {
                    let name = i.name.clone();
                    i.ipv4_addrs.into_iter().map(move |a| (name.clone(), a))
                })
                .collect()
        } else {
            vec![]
        };

    if fwd_config.discovery.enabled() {
        let node_name_str = fwd_config
            .discovery
            .resolved_node_name()
            .expect("node_name required when discovery is enabled");
        let node_name: ndn_packet::Name = node_name_str
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid discovery node_name: {e}"))?;

        let disc_transport = fwd_config
            .discovery
            .discovery_transport
            .as_deref()
            .unwrap_or("udp");
        let use_udp = disc_transport == "udp" || disc_transport == "both";
        let use_ether = disc_transport == "ether" || disc_transport == "both";

        let mut mc_map: Vec<(ndn_transport::FaceId, usize)> = Vec::new();
        if use_udp {
            for (idx, face_cfg) in fwd_config.faces.iter().enumerate() {
                if matches!(face_cfg, ndn_config::FaceConfig::Multicast { .. }) {
                    let id = builder.alloc_face_id();
                    mc_map.push((id, idx));
                }
            }
        }
        pre_allocated_multicast = mc_map;

        let mut auto_udp_ids: Vec<(ndn_transport::FaceId, String, std::net::Ipv4Addr)> = Vec::new();
        if use_udp {
            for (iface_name, addr) in &auto_udp_ifaces {
                let id = builder.alloc_face_id();
                auto_udp_ids.push((id, iface_name.clone(), *addr));
            }
        }

        let mut ether_mc_map: Vec<(ndn_transport::FaceId, usize)> = Vec::new();
        if use_ether {
            for (idx, face_cfg) in fwd_config.faces.iter().enumerate() {
                if matches!(face_cfg, ndn_config::FaceConfig::EtherMulticast { .. }) {
                    let id = builder.alloc_face_id();
                    ether_mc_map.push((id, idx));
                }
            }
        }
        pre_allocated_ether_mc = ether_mc_map;

        let mut auto_ether_ids: Vec<(ndn_transport::FaceId, String)> = Vec::new();
        if use_ether {
            for iface_info in &auto_ether_ifaces {
                let id = builder.alloc_face_id();
                auto_ether_ids.push((id, iface_info.name.clone()));
            }
        }
        auto_ether_pre_alloc = auto_ether_ids.clone();
        auto_udp_pre_alloc = auto_udp_ids;

        let profile_name = fwd_config.discovery.profile.as_deref().unwrap_or("lan");
        let profile = match profile_name {
            "static" => ndn_discovery::DiscoveryProfile::Static,
            "campus" => ndn_discovery::DiscoveryProfile::Campus,
            "mobile" => ndn_discovery::DiscoveryProfile::Mobile,
            "high-mobility" => ndn_discovery::DiscoveryProfile::HighMobility,
            "asymmetric" => ndn_discovery::DiscoveryProfile::Asymmetric,
            _ => ndn_discovery::DiscoveryProfile::Lan,
        };
        let mut disc_cfg = ndn_discovery::DiscoveryConfig::for_profile(&profile);
        if let Some(ms) = fwd_config.discovery.hello_interval_base_ms {
            disc_cfg.hello_interval_base = std::time::Duration::from_millis(ms);
        }
        if let Some(ms) = fwd_config.discovery.hello_interval_max_ms {
            disc_cfg.hello_interval_max = std::time::Duration::from_millis(ms);
        }
        if let Some(v) = fwd_config.discovery.liveness_miss_count {
            disc_cfg.liveness_miss_count = v;
        }
        let mut protocols: Vec<std::sync::Arc<dyn ndn_discovery::DiscoveryProtocol>> = Vec::new();

        if use_udp {
            let nd = ndn_discovery::NeighborProbeProtocol::new(
                node_name.clone(),
                disc_cfg.hello_interval_base,
                disc_cfg.liveness_miss_count as u8,
            );
            protocols.push(std::sync::Arc::new(nd));
            tracing::info!(target: "discovery", node=%node_name, "neighbor liveness probe enabled");
        }

        // Ethernet neighbor discovery is Linux-only.
        #[cfg(target_os = "linux")]
        if use_ether {
            for (ether_id, idx) in &pre_allocated_ether_mc {
                let iface = match &fwd_config.faces[*idx] {
                    ndn_config::FaceConfig::EtherMulticast { interface, .. } => interface.as_str(),
                    _ => unreachable!(),
                };
                match ndn_face::l2::get_interface_mac(iface) {
                    Ok(local_mac) => {
                        let ether_nd = ndn_discovery::EtherNeighborDiscovery::new_with_config(
                            *ether_id,
                            iface,
                            node_name.clone(),
                            local_mac,
                            disc_cfg.clone(),
                        );
                        protocols.push(std::sync::Arc::new(ether_nd));
                        tracing::info!(target: "discovery", iface=%iface, node=%node_name, "Ethernet neighbor discovery enabled");
                    }
                    Err(e) => {
                        tracing::warn!(target: "discovery", iface=%iface, error=%e, "failed to get interface MAC, skipping Ethernet ND");
                    }
                }
            }
            for (ether_id, iface_name) in &auto_ether_ids {
                match ndn_face::l2::get_interface_mac(iface_name) {
                    Ok(local_mac) => {
                        let ether_nd = ndn_discovery::EtherNeighborDiscovery::new_with_config(
                            *ether_id,
                            iface_name.as_str(),
                            node_name.clone(),
                            local_mac,
                            disc_cfg.clone(),
                        );
                        protocols.push(std::sync::Arc::new(ether_nd));
                        tracing::info!(target: "discovery", iface=%iface_name, node=%node_name, "Ethernet neighbor discovery enabled (auto)");
                    }
                    Err(e) => {
                        tracing::warn!(target: "discovery", iface=%iface_name, error=%e, "failed to get interface MAC, skipping auto Ethernet ND");
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        if use_ether {
            tracing::warn!(
                target: "discovery",
                "Ethernet neighbor discovery is only supported on Linux; ignoring discovery_transport=ether/both"
            );
        }

        let mut svc_cfg = ndn_discovery::ServiceDiscoveryConfig::default();
        if let Some(v) = fwd_config.discovery.relay_records {
            svc_cfg.relay_records = v;
        }
        if let Some(v) = fwd_config.discovery.auto_fib_cost {
            svc_cfg.auto_fib_cost = v;
        }
        if let Some(v) = fwd_config.discovery.auto_fib_ttl_multiplier {
            svc_cfg.auto_fib_ttl_multiplier = v;
        }
        // Sign service records / bodies / peer lists with the forwarder's
        // current identity key, one snapshot per record (replaces the
        // default DigestSha256 self-sign).
        if let Some(identity) = &active_identity {
            svc_cfg.record_signer =
                Arc::clone(identity.signer()) as Arc<dyn ndn_discovery::RecordSigner>;
        }
        // Verify peer records against the configured discovery trust
        // anchors; absent ⇒ fail-closed (browse-only, no auto-FIB).
        svc_cfg.record_verifier =
            load_discovery_verifier(fwd_config.discovery.trust_anchor_pib.as_deref())?;
        if svc_cfg.record_verifier.is_some() {
            tracing::info!(target: "discovery", "discovery: peer-record verification enabled (auto-FIB gated on trust)");
        } else {
            tracing::info!(target: "discovery", "discovery: no trust_anchor_pib — fail-closed (browse-only, no auto-FIB)");
        }

        let sd = std::sync::Arc::new(ndn_discovery::ServiceDiscoveryProtocol::new(
            node_name.clone(),
            ndn_discovery::sd_root().clone(),
            svc_cfg,
        ));
        for prefix_str in &fwd_config.discovery.served_prefixes {
            match prefix_str.parse::<ndn_packet::Name>() {
                Ok(prefix) => {
                    sd.publish(ndn_discovery::ServiceRecord::new(prefix, node_name.clone()));
                    tracing::info!(target: "discovery", prefix=%prefix_str, "discovery: registered served prefix");
                }
                Err(e) => {
                    tracing::warn!(target: "discovery", prefix=%prefix_str, error=%e, "discovery: invalid served_prefix, skipping");
                }
            }
        }
        protocols.push(
            std::sync::Arc::clone(&sd) as std::sync::Arc<dyn ndn_discovery::DiscoveryProtocol>
        );

        let composite = ndn_discovery::CompositeDiscovery::new(protocols)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        // Collect claimed prefixes before the composite moves into the
        // builder; mgmt enforcement needs the list.
        let claimed: Vec<ndn_packet::Name> = composite.all_claimed_prefixes();
        builder.register_discovery(std::sync::Arc::new(composite));
        discovery_sd = Some(sd);
        discovery_claimed = claimed;
        tracing::info!(target: "discovery", node=%node_name, transport=%disc_transport, "discovery enabled");
    } else {
        pre_allocated_multicast = Vec::new();
        pre_allocated_ether_mc = Vec::new();
        discovery_sd = None;
        discovery_claimed = Vec::new();
        auto_ether_pre_alloc = Vec::new();
        auto_udp_pre_alloc = Vec::new();
    }
    let mgmt_discovery_sd = discovery_sd;
    let mgmt_discovery_claimed = discovery_claimed;
    #[cfg(not(target_os = "linux"))]
    let _ = &pre_allocated_ether_mc;
    #[cfg(not(target_os = "linux"))]
    let _ = &auto_ether_pre_alloc;
    #[cfg(not(target_os = "linux"))]
    let _ = &auto_ether_ifaces;

    // Map each `[[face]]` config entry (by zero-based index) to a stable
    // FaceId: reuse the ids discovery already pre-allocated for multicast /
    // Ethernet-multicast faces, and allocate fresh ones for every other entry.
    // Both `[[route]] face = N` resolution and the face-setup loop use this, so
    // a route's `face` index always points at the face that entry creates.
    let face_ids_by_index: Vec<ndn_transport::FaceId> = fwd_config
        .faces
        .iter()
        .enumerate()
        .map(|(idx, _)| {
            pre_allocated_multicast
                .iter()
                .chain(pre_allocated_ether_mc.iter())
                .find(|(_, i)| *i == idx)
                .map(|(id, _)| *id)
                .unwrap_or_else(|| builder.alloc_face_id())
        })
        .collect();

    // NLSR and DV wire in via `InstallableProtocol`: async pre-build (UDP
    // binds) in `prepare`; InProcFace pairs, FIB writes, neighbour seeds,
    // and Producer mounts run via `install` + `PostBuildQueue`.
    let mut post_build = ndn_engine::PostBuildQueue::new();
    let mut nlsr_certificates = Vec::new();
    if let Some(installer) =
        installs::nlsr::prepare(&fwd_config, &pib_root(&fwd_config), &mut builder).await?
    {
        nlsr_certificates = installer.certificates();
        builder = builder.install(std::sync::Arc::new(installer), &mut post_build);
    }
    if let Some(installer) =
        installs::dv::prepare(&fwd_config, &pib_root(&fwd_config), &mut builder).await?
    {
        builder = builder.install(std::sync::Arc::new(installer), &mut post_build);
    }

    // Bound before anything starts, so a socket the forwarder cannot serve
    // stops it before it has tasks to shut down. Peers that connect early
    // wait in the backlog until the listener runs.
    let face_listener = ndn_face::local::IpcListener::bind(&fwd_config.management.face_socket)
        .map_err(|e| {
            anyhow::anyhow!(
                "cannot bind the face socket {}: {e}; stop the listener serving it, free \
                 the path or set [management] face_socket to a path this user may create",
                fwd_config.management.face_socket
            )
        })?
        .with_program_peers(ndn_face::local::ProgramPeers::new(
            &fwd_config.security.program_groups,
        ));

    let (engine, shutdown) = builder.build().await?;

    // CCLF: advertise this node's network-layer presence so neighbors count it
    // for density (A-LAL). The strategy is selected per-prefix via
    // strategy-choice; this only opts the node into being *seen*.
    #[cfg(feature = "cclf")]
    if let Some(ref presence) = fwd_config.cclf.presence_name {
        match presence.parse::<ndn_packet::Name>() {
            Ok(name) => {
                ndn_strategy_cclf::native::CclfStrategy::advertise_presence(&name);
                tracing::info!(%presence, "CCLF: advertising A-LAL presence");
            }
            Err(e) => {
                tracing::warn!(%presence, error = %e, "CCLF: invalid presence_name; not advertising")
            }
        }
    }

    // Single cancel token shared by every spawned task (Producer mounts,
    // listeners, mgmt). Created before `post_build.apply` so installer-
    // deferred Producer tasks bind to the same shutdown signal.
    let cancel = CancellationToken::new();
    // Every background task of the trust and link subsystems runs on this
    // tracker: at shutdown, after `cancel`, it is closed and awaited, so
    // nothing of them still runs when the engine stops.
    let tasks = tokio_util::task::TaskTracker::new();

    // Engine-backed certificate fetching (one helper, two validators):
    //
    // * The engine's data-path validator: Data signed by a cert this node hasn't
    //   cached (e.g. a newly enrolled device's) is parked while the cert is
    //   fetched over NDN, then validated — instead of being dropped.
    // * The localhop validator: authorises a remote node whose operator cert
    //   isn't cached locally but is reachable over NDN (e.g. from the CA that
    //   issued it) and chains to a trusted localhop anchor, so it can
    //   self-register a prefix via `/localhop/nfd/rib/register`.
    //
    // Each CertFetcher dedups concurrent requests and backs off after a failure.
    ndn_app::install_engine_cert_fetcher(&engine, cancel.child_token());
    if let Some(validator) = engine.validator() {
        first_seen::attach(&validator, &pib_root(&fwd_config), &trust_keyring);
    }
    if let Some(validator) = &localhop_validator {
        let fetcher =
            ndn_app::engine_cert_fetcher(&engine, validator.cert_cache_arc(), cancel.child_token());
        if validator.set_cert_fetcher(fetcher).is_ok() {
            tracing::info!(
                target: "security",
                "localhop validator: engine-backed certificate fetcher attached"
            );
        }
    }

    // This node's certificates, by name, so a peer validating its Data can
    // fetch the chain from it (the CA serves the certificates it issued):
    // the PIB's, and those of every key it signs with — the node key (an
    // ephemeral key has no PIB) and each signing identity's.
    let signing_keys: Vec<ndn_packet::Name> = active_identity
        .as_ref()
        .map(|identity| {
            std::iter::once(identity.current().0)
                .chain(identity.signing_identities().into_iter().map(|s| s.key))
                .collect()
        })
        .unwrap_or_default();
    // And NLSR's key's, with what the PIB holds above it, which a neighbour
    // asks for as soon as it hears from this router: before the producers
    // below answer.
    let mut stored = pib
        .as_deref()
        .map(own_certs::stored_certificates)
        .unwrap_or_default();
    stored.extend(nlsr_certificates);
    let own_certs = own_certs::OwnCertificates::spawn(
        &engine,
        stored,
        &signing_keys,
        &trust_keyring,
        cancel.child_token(),
        &tasks,
    );

    post_build.apply(&engine, &cancel);

    boot::install_routes(&engine, &fwd_config.routes, &face_ids_by_index);
    boot::install_strategies(&engine, &fwd_config.strategies);

    // `/localhost/nfd` + `/localhop/nfd` FIB entries are installed by
    // `ndn_mgmt::mount_management` below.

    let published_contexts =
        context_publisher.map(|publisher| publisher.spawn(&engine, cancel.child_token(), &tasks));

    // The trust and links change notifications (`/localhost/nfd/security/
    // notifications`, `/localhost/nfd/links/notifications`): made before
    // the subsystems that publish to them, served by the mgmt handler.
    let events = mgmt_ndn::MgmtEvents::default();

    // Each CA's approval store (if it offers device-approval), shared with
    // the mgmt `ca` module below, and its state, which follows every
    // trust-context version of its namespace the daemon keeps
    // (`TrustAdmin::keep`).
    let mut ca_approvals = Vec::new();
    let mut ca_states = Vec::new();
    // Each CA's invites, for the mgmt `ca/invite-*` verbs, and its state,
    // whose issued certificates `ca/issued-list` lists.
    let mut ca_invites = Vec::new();
    let mut ca_issued = Vec::new();
    let mut ca_hosts = Vec::with_capacity(prepared_cas.len());
    // Each CA's pairing codes (`ndn-fwd pair`, mgmt `ca/pair-*`).
    let mut ca_pairings = Vec::with_capacity(prepared_cas.len());
    for prepared in prepared_cas {
        // Told of every request opened or decided from its first one.
        if let Some(approvals) = prepared.approvals() {
            approvals.set_observer(mgmt_ndn::events::approval_observer(events.trust_sink()));
        }
        // And of every invite made, withdrawn or redeemed.
        prepared
            .invites()
            .tokens()
            .set_observer(mgmt_ndn::events::invite_observer(
                prepared.prefix().to_string(),
                events.trust_sink(),
            ));
        ca_invites.push(prepared.invites().clone());
        let issuer = prepared.invites().issuer().clone();
        let (pairing_prefix, pairing_namespace) =
            (issuer.ca_prefix.clone(), issuer.namespace.clone());
        let host = prepared
            .start(&engine, cancel.child_token())
            .map_err(|r| ca::refused(&r))?;
        ca_approvals.extend(host.approvals().cloned());
        // And of every certificate it issues (by invite, approval, renewal).
        host.state()
            .set_issued_observer(mgmt_ndn::events::issued_observer(
                issuer.ca_prefix.to_string(),
                issuer.namespace.clone(),
                events.trust_sink(),
            ));
        ca_issued.push(host.issued().clone());
        ca_states.push(Arc::clone(host.state()));
        ca_pairings.push(pairing::CaPairing {
            prefix: pairing_prefix,
            namespace: pairing_namespace,
            pairing: host.pairing().clone(),
        });
        ca_hosts.push(host);
    }
    // Revocation of an issued certificate is judged also against the trust
    // contexts this node holds.
    let ca_issued = ndn_cert::HostIssued::new(ca_issued, Arc::clone(&trust_keyring));

    // A ForwardingHint naming this device (or a name under it) has reached
    // it: forwarded by name. One naming its namespace has not.
    if let Some(identity) = &active_identity {
        producer_region::spawn(&engine, Arc::clone(identity), cancel.child_token());
    }
    // QUIC links (`[[face]] kind = "quic"`, `[[peer]]`): admitted from the
    // held trust contexts and expected fingerprints, with this node's
    // certificates in their hello.
    #[cfg(feature = "quic")]
    let links = links::spawn(
        &engine,
        Arc::clone(&trust_keyring),
        active_identity.as_ref(),
        Arc::clone(&own_certs),
        links::ca_keys(&ca_hosts),
        pib_root(&fwd_config),
        &fwd_config,
        cancel.child_token(),
        &tasks,
    )?;
    #[cfg(feature = "quic")]
    if let Some(links) = &links {
        link_events::spawn(Arc::clone(links), events.links_sink(), cancel.child_token());
        // An open pairing code's record crosses an introduction link to a
        // joiner that dialled this device directly (a code made on its
        // network).
        pairing::give_links(links, &ca_pairings);
    }

    // On a namespace's root device whose root key is still plaintext in the
    // PIB (a namespace made before root stores), say so and how to seal it.
    root_key::warn_if_unprotected(&pib_root(&fwd_config));

    // `[security] context_sync`: every held namespace's sync group (see
    // `context_sync`), fed each version the backend keeps.
    let (context_sync, context_sync_groups) =
        context_sync::prepare(fwd_config.security.context_sync, &pib_root(&fwd_config)).unzip();
    // `security/context-adopt` / `enroll` / `context-refresh` /
    // `context-update`: adopt a trust context (stored beside the PIB and
    // published by name), enroll with an invite, refresh held contexts, take
    // a version signed by a CLI on this device (`revoke`, `recovery-kit`,
    // `recover`) at runtime; `security/identity-status` reports
    // `active_identity`.
    let pa_keyring = Arc::clone(&trust_keyring);
    let trust_admin = Arc::new(
        context_adopt::TrustAdmin::new(context_adopt::TrustAdminParts {
            engine: engine.clone(),
            keyring: trust_keyring,
            pib_root: pib_root(&fwd_config),
            publisher: published_contexts.clone(),
            signing: active_identity.clone(),
            own_certs: Some(own_certs),
            configured_identity: fwd_config.security.identity.clone(),
            cas: ca_states,
            context_sync,
        })
        .with_pairing(pairing::Pairings {
            cas: ca_pairings,
            #[cfg(feature = "quic")]
            links: links.clone(),
            cancel: cancel.child_token(),
        }),
    );
    if fwd_config.discovery.trust_context_lan {
        let mut allowlist = Vec::new();
        for ns_str in &fwd_config.discovery.trust_context_lan_namespaces {
            match ns_str.parse::<ndn_packet::Name>() {
                Ok(ns) => allowlist.push(ns),
                Err(e) => {
                    tracing::warn!(target: "discovery", namespace=%ns_str, error=%e, "discovery: invalid trust_context_lan_namespaces entry, skipping");
                }
            }
        }
        // Fail closed if the operator supplied an allowlist and none of it parsed.
        if !fwd_config.discovery.trust_context_lan_namespaces.is_empty() && allowlist.is_empty() {
            tracing::warn!(target: "discovery", "discovery: trust_context_lan enabled with allowlist, but no valid namespaces parsed; skipping LAN discovery");
        } else {
            lan_discovery::spawn(
                &engine,
                Arc::clone(&pa_keyring),
                trust_admin.ns.events(),
                &allowlist,
                cancel.child_token(),
            );
        }
    }
    if let Some(identity) = &active_identity {
        pa_announce::spawn(
            &engine,
            Arc::clone(identity),
            pa_keyring,
            trust_admin.ns.events(),
            cancel.child_token(),
        );
    }
    // The space groups local apps mark as followed are what the links tell
    // the relays this device uses (ndn-link.md §5.10).
    #[cfg(feature = "quic")]
    if let Some(links) = &links {
        trust_admin.transit.follow_with(Arc::clone(links));
    }
    // The person encryption keys this device holds (R47): its delivery key
    // of each namespace it keeps is made or served now, at each start,
    // before any enrollment it finishes below asks for a grant.
    match ndn_security::FilePib::open(pib_root(&fwd_config), crate::keeper::process()) {
        Ok(pib) => {
            let keys = ndn_security::EncKeys::open(Arc::new(pib));
            if let Err(refused) = trust_admin
                .ns
                .hold_enc_keys(keys, trust_admin.vault.as_ref())
                .await
            {
                tracing::error!(target: "security", "{refused}: this device gets no grant of the person encryption key until it is fixed and the daemon restarted");
            }
        }
        Err(e) => tracing::error!(
            target: "security",
            pib = %pib_root(&fwd_config).display(),
            error = %e,
            "the PIB cannot be opened for the person encryption keys: this device gets no grant of them until it can be (check the PIB's permissions, then restart the daemon)"
        ),
    }
    // On a namespace's root device, its CA's person encryption duties
    // (rotations' grants published, renewal, catch-up), kept until the
    // daemon stops.
    let root_enc: Vec<ndn_namespace::root::enc::RootEnc> = match &published_contexts {
        Some(published) => ca_hosts
            .iter()
            .map(|host| host.run_enc(published.clone()))
            .collect(),
        None => {
            if !ca_hosts.is_empty() {
                tracing::error!(target: "security", "no trust-context publisher runs: the CAs seal no person encryption key grants (configure the PIB so contexts are published, then restart)");
            }
            Vec::new()
        }
    };
    context_refresh::spawn_periodic(
        Arc::clone(&trust_admin),
        fwd_config.security.context_refresh_secs,
        cancel.clone(),
        &tasks,
    );
    if let Some(groups) = context_sync_groups {
        groups.spawn(Arc::clone(&trust_admin.ns), cancel.child_token(), &tasks);
    }
    // Renew this node's certificates before they expire (`[security]
    // renew_before`); `ndn-fwd renew` renews now.
    renewal::spawn_periodic(
        Arc::clone(&trust_admin),
        fwd_config.security.renew_before,
        cancel.clone(),
        &tasks,
    );
    // Finish this node's requests for an admin's approval (`ndn-fwd enroll
    // --role admin|node`) the moment an admin decides (a held status
    // Interest at the CA per request), across restarts.
    enroll::spawn_status_watch(Arc::clone(&trust_admin), cancel.clone(), &tasks);
    // Record the certificates of the namespaces' admin and member devices
    // this node vouches for, so a root device recovered here grants them the
    // person encryption key (stage 1d, owner answer 3).
    ndn_namespace::enc_device::spawn_device_record(
        Arc::clone(&trust_admin.ns),
        cancel.clone(),
        &tasks,
    );
    // `ca list-approvals / approve / deny`: this node's CA's requests (its
    // local operator decides), and as an admin device those of the
    // namespaces it administers (decided with its admin key).
    let approval_handler: Arc<dyn mgmt_ndn::ApprovalMgmtBackend> = Arc::new(
        approvals::DaemonApprovals::new(ca_approvals, Arc::clone(&trust_admin)),
    );
    // `ca invite-create / invite-list / invite-withdraw / issued-list`: the
    // invites of every CA this node runs and the certificates they issued.
    let invite_handler: Arc<dyn mgmt_ndn::InviteMgmtBackend> = Arc::new(ndn_cert::HostCas::new(
        ndn_cert::HostInvites::new(ca_invites),
        ca_issued,
    ));
    let trust_context_handler: Arc<dyn mgmt_ndn::TrustAdminMgmtBackend> = trust_admin;

    // Face listeners, WT/WebRTC listeners, auto-multicast face creation,
    // and the interface hotplug watcher all live in `face_setup`.
    // Face setup returns any cognition/telemetry surfaces produced while mounting
    // faces (the radio medium face's read-only `ControlSurface`), which we hand to
    // the mgmt server below so `/localhost/nfd/ext/list` exposes them.
    //
    // Node-level long-running watchers (uptime / forwarding-soak / per-radio link)
    // feed the `[monitors]` surface the dashboard's Monitors view reads. The
    // per-radio link probes are registered by face setup as radio faces mount.
    let monitor_registry = Arc::new(crate::monitors::MonitorRegistry::new());
    crate::monitors::spawn_polling(
        monitor_registry.clone(),
        "uptime",
        "uptime",
        std::time::Duration::from_secs(30),
        cancel.clone(),
        crate::monitors::uptime_probe(std::time::Instant::now()),
    );
    crate::monitors::spawn_polling(
        monitor_registry.clone(),
        "forwarding",
        "soak",
        std::time::Duration::from_secs(5),
        cancel.clone(),
        crate::monitors::forwarding_probe(engine.face_states()),
    );
    let mut control_surfaces = run_face_setup(
        &engine,
        &cancel,
        &fwd_config,
        FaceSetupState {
            face_ids_by_index,
            auto_udp_pre_alloc,
            auto_ether_pre_alloc,
            auto_udp_ifaces,
            auto_ether_ifaces,
        },
        monitor_registry.clone(),
    )
    .await?;
    control_surfaces.push(Arc::new(crate::monitors::MonitorsSurface::new(
        monitor_registry,
    )));
    let radio_control_surfaces = control_surfaces;

    let face_socket = fwd_config.management.face_socket.clone();
    tracing::info!(target: "engine", socket = %face_socket, prefix = "/localhost/nfd", "NDN management active");

    // BLE peripheral listener owner + `ble` mgmt backend. Starts advertising
    // now when `[listeners.ble].enabled`; otherwise dormant until
    // `/localhost/nfd/ble/start`.
    #[cfg(all(feature = "bluetooth", any(target_os = "linux", target_os = "macos")))]
    let ble_handler: Option<Arc<dyn mgmt_ndn::BleMgmtBackend>> = {
        use mgmt_ndn::BleMgmtBackend as _;
        let ble_cfg = fwd_config.listeners.ble.clone().unwrap_or_default();
        let ctrl = Arc::new(transport_listeners::BleControl::new(
            engine.clone(),
            cancel.clone(),
            ble_cfg.adapter.clone(),
            ble_cfg.local_name.clone(),
        ));
        if ble_cfg.enabled {
            let _ = ctrl.start().await;
        }
        Some(ctrl as Arc<dyn mgmt_ndn::BleMgmtBackend>)
    };
    #[cfg(not(all(feature = "bluetooth", any(target_os = "linux", target_os = "macos"))))]
    let ble_handler: Option<Arc<dyn mgmt_ndn::BleMgmtBackend>> = None;

    // The discovery + service management modules live in ndn-discovery now
    // (so ndn-mgmt doesn't depend on the discovery extension); register them
    // here via extra_modules, capturing the discovery handles.
    #[cfg_attr(
        not(any(feature = "quic", all(target_os = "linux", feature = "spsc-shm"))),
        allow(unused_mut)
    )]
    let mut extra_modules: Vec<Arc<dyn mgmt_ndn::MgmtModule>> = vec![
        Arc::new(ndn_discovery::mgmt::DiscoveryMgmtModule::new(
            mgmt_discovery_cfg,
        )),
        Arc::new(ndn_discovery::mgmt::ServiceMgmtModule::new(
            mgmt_discovery_sd,
            mgmt_discovery_claimed,
        )),
    ];
    // `links/list` (local operators only): answers even when this daemon
    // runs no links, saying so.
    #[cfg(feature = "quic")]
    extra_modules.push(Arc::new(links_mgmt::LinksMgmtModule::new(links.clone())));
    let ndn_handler_task = tokio::spawn(mgmt_ndn::mount_management(
        &engine,
        cancel.clone(),
        Arc::new(fwd_config.clone()),
        pib.clone(),
        mgmt_ndn::MgmtHandles {
            extra_modules,
            face_provisioners: face_provision::face_provisioners(),
            control_surfaces: radio_control_surfaces,
            events,
            security_is_ephemeral,
            // None when [security.mgmt].trust_anchor_pib is unset. With
            // require_signed_commands=true and no validator, only local
            // operators on the Unix socket (peer credentials) are accepted.
            command_validator: mgmt_validator,
            // None rejects /localhop/nfd/... with STATUS 403 (equivalent
            // to NFD's `m_isLocalhopEnabled = false`).
            localhop_command_validator: localhop_validator,
            require_signed_commands: fwd_config.security.mgmt.require_signed_commands,
            command_replay_cache: Some(default_command_replay_cache()),
            // Sign mgmt responses with the daemon identity when one exists
            // (switched at runtime by `security/enroll`), else fall back to
            // DigestSha256 (ephemeral boots still answer).
            command_response_signer: active_identity
                .as_ref()
                .map(|identity| Arc::clone(identity.signer())),
            log_inspector: build_log_inspector(),
            #[cfg(feature = "fec")]
            coding_handler: coding_handler_arc
                .clone()
                .map(|h| h as Arc<dyn mgmt_ndn::CodingHandler>),
            #[cfg(not(feature = "fec"))]
            coding_handler: None,
            #[cfg(feature = "rate-limit")]
            rate_limit_handler: rate_limit_handler_arc
                .clone()
                .map(|h| h as Arc<dyn mgmt_ndn::RateLimitMgmtBackend>),
            #[cfg(not(feature = "rate-limit"))]
            rate_limit_handler: None,
            // The forwarder binary hosts no ComputeService; a process
            // that attaches one wires its `ComputeService::mgmt_backend()`.
            compute_handler: None,
            // Read-only WebTransport cert-status, fed by the WT listeners.
            #[cfg(feature = "webtransport")]
            webtransport_status_handler: Some(std::sync::Arc::new(
                crate::transport_listeners::WtCertStatusReader,
            )),
            #[cfg(not(feature = "webtransport"))]
            webtransport_status_handler: None,
            ble_handler,
            approval_handler: Some(approval_handler),
            invite_handler: Some(invite_handler),
            trust_context_handler: Some(trust_context_handler),
            // Runtime-mutable mgmt-access policy. `policy-set` hot-flips
            // booleans; validator-anchor changes are `pending_restart`
            // until a Validator rebuild path exists.
            runtime_policy: Some(std::sync::Arc::new(std::sync::RwLock::new(
                mgmt_ndn::MgmtAccessPolicy::from_config(&fwd_config),
            ))),
        },
    ));
    // Install the pre-built span publisher on the engine: registers the
    // prefix in the FIB and spawns the serve loop that turns Interests
    // into cached Data wires.
    if let Some(publisher) = obs_publisher.as_ref() {
        let obs_cfg = &fwd_config.observability;
        ndn_observability::mount_observability(&engine, cancel.clone(), Arc::clone(publisher));

        // PIT-aggregation fan-out: each satisfy/Nack event becomes a
        // Span in the consumer's trace, parented to nothing (the
        // consumer-side chain stitches it).
        let fan_out_publisher = Arc::clone(publisher);
        ndn_engine::observability::fan_out::install_sink(Arc::new(move |ev| {
            use ndn_engine::observability::fan_out::FanOutKind;
            use ndn_observability::{Attr, Span, SpanKind, StatusCode};

            let now_nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let (name, kind, status, mut attrs) = match ev.kind {
                FanOutKind::DataSatisfy => (
                    "pit.satisfy".to_string(),
                    SpanKind::Internal,
                    StatusCode::Ok,
                    vec![],
                ),
                FanOutKind::Nack { reason_code } => (
                    "pit.nack".to_string(),
                    SpanKind::Internal,
                    StatusCode::Error,
                    vec![Attr::int("nack.reason", reason_code as i64)],
                ),
            };
            attrs.push(Attr::str("interest.name", ev.name_uri.clone()));
            attrs.push(Attr::int("face.id", ev.face_id as i64));
            let span_id_seed = {
                use portable_atomic::AtomicU64;
                use std::sync::atomic::Ordering;
                static SEED: AtomicU64 = AtomicU64::new(1);
                SEED.fetch_add(1, Ordering::Relaxed)
            };
            let span = Span {
                trace_id: ev.trace_id.0,
                span_id: span_id_seed.to_be_bytes(),
                parent_span_id: None,
                name,
                kind,
                start_unix_nano: now_nanos,
                end_unix_nano: now_nanos,
                attributes: attrs,
                status_code: status,
                status_message: String::new(),
            };
            fan_out_publisher.publish(&span);
        }));

        // LP `TraceContext` propagation: the egress source asks the
        // observability layer for an outbound context per frame; the
        // ingress sink stamps inbound contexts onto the per-task override
        // so downstream pipeline spans stitch to the remote parent.
        if obs_cfg.propagate_to_peers
            && let Some(layer) = obs_layer.as_ref()
        {
            let egress_layer = layer.clone();
            ndn_transport::link_service::features::install_global_egress_source(Arc::new(
                move || Some(egress_layer.current_outbound_context()),
            ));
            let ingress_layer = layer.clone();
            ndn_transport::link_service::features::install_global_ingress_sink(Arc::new(
                move |tc| {
                    ingress_layer.set_inbound_trace_id(tc.trace_id.0);
                },
            ));
            tracing::info!(
                target: "engine",
                "[observability] LP TraceContext propagation enabled (propagate_to_peers=true)"
            );
        }

        tracing::info!(
            target: "engine",
            prefix = %publisher.prefix(),
            sample = obs_cfg.sample,
            propagate_to_peers = obs_cfg.propagate_to_peers,
            "[observability] NDN-native span publisher active"
        );
    }

    let ndn_listener_task = tokio::spawn(mgmt_ndn::run_face_listener(
        face_listener,
        engine.clone(),
        cancel.clone(),
    ));

    wait_for_shutdown_signal().await?;

    tracing::info!(target: "engine", "shutting down");
    // Each CA answers the status Interests it holds while the faces still
    // forward, so devices waiting on a request ask the restarted CA instead
    // of waiting out their Interests, and stops.
    drop(root_enc);
    for host in ca_hosts {
        host.stop().await;
    }
    // Tell linked devices this one is going (they dial again when it is
    // back) while the endpoints still run.
    #[cfg(feature = "quic")]
    if let Some(links) = &links
        && let Err(refused) = links.shutdown().await
    {
        // The token below stops them all the same.
        tracing::error!(target: "engine", "{refused}");
    }
    cancel.cancel();
    tasks.close();
    tasks.wait().await;

    let _ = ndn_handler_task.await;
    let _ = ndn_listener_task.await;

    shutdown.shutdown().await;
    Ok(())
}

/// Block until a shutdown signal arrives: SIGINT (Ctrl-C) or, on Unix, SIGTERM.
/// systemd and `docker stop` send SIGTERM; without this arm the daemon would be
/// SIGKILL'd after the stop timeout instead of tearing down its faces and PIT
/// gracefully.
#[cfg(unix)]
async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate())?;
    tokio::select! {
        r = tokio::signal::ctrl_c() => r,
        _ = sigterm.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn n10_forwarder_default_replay_cache_is_wired() {
        let cache = default_command_replay_cache();
        assert!(
            cache.lock().expect("cache lock").is_empty(),
            "ndn-fwd must mount management with a live command replay cache"
        );
    }

    /// Startup regression: contexts adopted to disk must reach the engine's
    /// keyring (they used to be printed and forgotten).
    #[test]
    fn adopted_contexts_load_into_the_engine_keyring() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pib = FilePib::create(dir.path(), None, ndn_security::KeyStore::File).expect("pib");
        let ns: ndn_packet::Name = "/home/bob".parse().expect("name");
        futures::executor::block_on(ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "laptop",
            false,
            &ndn_cert::NewRootStore::File,
        ))
        .expect("init namespace");

        let mut cfg = ForwarderConfig::default();
        cfg.security.pib_path = Some(dir.path().display().to_string());
        let mgr = ndn_security::SecurityManager::new();
        load_adopted_contexts(&cfg, &mgr);
        assert_eq!(mgr.keyring().version_of(&ns), Some(1));
    }
}
