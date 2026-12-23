# ndn-tools

Operator CLIs for working with an NDN forwarder. One crate, thirteen
binaries:

| Binary | Purpose |
|---|---|
| `ndn-ctl` | NFD-compatible management commands over the forwarder socket |
| `ndn-peek` | Fetch one Data packet |
| `ndn-put` | Segment, sign, and publish stdin under a prefix |
| `ndn-ping` | Reachability + latency probes |
| `ndn-traceroute` | Forwarder-hop distance via HopLimit ramping |
| `ndn-sec` | Identity / key / cert management (incl. SafeBag export/import) |
| `ndn-traffic` | Synthetic load through an embedded engine |
| `ndn-iperf` | Sustained-throughput benchmark |
| `ndn-psync-consumer` | Observe PSync FullProducer updates through a forwarder |
| `ndn-mgmt-response-verify` | Check a mgmt control response is signed by a trust anchor |
| `ndn-mgmt-notification-fetch` | Fetch one NFD-style mgmt notification Data |
| `ndn-safebag-witness` | Testbed-only SafeBag interop witness vs `ndnsec` |
| `ndn-heap` | Host one device's data layer and introductions on a running forwarder; verbs on stdin, JSON lines out |

## Get started

```bash
cargo build --release -p ndn-tools
./target/release/ndn-ctl status
./target/release/ndn-peek /ndn/example/data
```

Each binary takes `--help` for its full option set.

## Configure

Every tool talks to the forwarder over its management socket. The
built-in default is `/run/nfd/nfd.sock` on Unix (override with
`--socket <path>`). `$NDN_SOCK` sets the default for the current
shell; the Docker image's config uses `/run/ndn-fwd/ndn-fwd.sock`.

`RUST_LOG=info` for status; `RUST_LOG=debug` for protocol-level
detail.

## Build

### Cargo

```bash
cargo build --release -p ndn-tools
# Produces all thirteen binaries from the table above.
```

## Run

### `ndn-ctl` — management

Wraps the NFD-compatible management surface
(`/localhost/nfd/<module>/<verb>`).

```bash
ndn-ctl status                                  # router status snapshot
ndn-ctl rib register /ndn/example --face 1 --cost 10
ndn-ctl faces list
ndn-ctl cs info
ndn-ctl security identity-status
ndn-ctl strategy-choice set /ndn/example /localhost/nfd/strategy/best-route
```

`ndn-ctl --help` lists every verb. The wire shape matches NFD so any
NFD-compatible tooling (e.g. `nfdc`) talks to the same socket.

### `ndn-peek` — fetch one Data

```bash
ndn-peek /ndn/example/data
ndn-peek /ndn/example/file --timeout-ms 4000
ndn-peek /ndn/example/data --hex                # raw wire output
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | fetched |
| `1` | any other failure: timeout, Nack, decode, connection |
| `3` | the local forwarder **refused** the Data that answered: it failed validation. `refused: <token>` is printed on stderr, `<token>` one of `chain`, `revoked`, `bad-signature`, `schema`, `untrusted-root`, `context`, `unverifiable`, then a line saying whether the refusal is final and what to do next. Every refusal but `unverifiable` is final; `unverifiable` (the signing certificate could not be fetched) is refused for now: run again later (see the ndn-rs security model, "Local refusal") |

### `ndn-put` — publish from stdin

```bash
ndn-put /ndn/example/file --chunk-size 8192 < data.bin
```

Segments the input, signs each chunk with the local KeyChain, and
serves them under the given prefix until interrupted.

### `ndn-ping` — reachability + latency

```bash
ndn-ping /ndn/example --count 10 --interval-ms 100
```

Sends probe Interests every `--interval-ms` and reports per-Interest
round-trip time plus loss rate. Each ping asks with MustBeFresh, under a
name no earlier run asked (`<prefix>/ping/<seq>`, the sequence starting
from the clock), so only the server answers: a Content Store never
reports a gone server as reachable.

### `ndn-traceroute` — hop distance

```bash
ndn-traceroute /ndn/example
```

Ramps the Interest `HopLimit` toward a ping-style responder and
reports the forwarder-hop distance.

### `ndn-sec` — identity / key / cert management

```bash
ndn-sec keygen /ndn/mysite/router1               # key /ndn/mysite/router1/KEY/<kid> + self-signed cert <key>/self/<version>
ndn-sec certdump /ndn/mysite/router1             # key name, current cert name, algorithm, validity
ndn-sec --pib /var/lib/ndn-fwd/pib list         # each key with its certificates
ndn-sec anchor add /ndn/mysite/router1           # trust the identity's current certificate

# One identity certifying another's key, each keeping its private key:
ndn-sec certdump /ndn/mysite/router1 -o router1.req      # the self-signed certificate, base64
ndn-sec certify router1.req --identity /ndn/mysite/router1 --issuer /ndn/mysite -o router1.cert
ndn-sec install router1.cert                     # back at router1
ndn-sec install --anchor mysite.cert             # trust a certificate whose key is elsewhere
```

The PIB directory defaults to `$NDN_PIB` or the platform default;
override with `--pib <path>`.

### `ndn-traffic` — synthetic load

Embeds a forwarder engine with producer/consumer face pairs and
drives Interest/Data through the full pipeline.

```bash
ndn-traffic --mode echo  --count 10000 --concurrency 4
ndn-traffic --mode sink  --count 1000
ndn-traffic --mode echo  --count 5000 --rate 1000 --size 2048
```

| Flag | Default | Description |
|---|---|---|
| `--mode` | `echo` | `echo` (producer replies) or `sink` (all Nack) |
| `--count` | `10000` | Total Interests to send |
| `--rate` | `0` | Target packets/s (0 = unlimited) |
| `--size` | `1024` | Data payload size in bytes |
| `--prefix` | `/traffic` | Name prefix |
| `--concurrency` | `1` | Parallel consumer flows |

Output: throughput (pps + Mbps), latency percentiles
(min/avg/p50/p95/p99/max), loss rate.

### `ndn-iperf` — sustained throughput

Sliding-window flow control between an in-process producer/consumer
pair.

```bash
ndn-iperf                                       # 10s, 8KB, window 64
ndn-iperf --duration 5 --size 1024 --window 128
```

| Flag | Default | Description |
|---|---|---|
| `--duration` | `10` | Test duration in seconds |
| `--size` | `8192` | Data payload size in bytes |
| `--window` | `64` | Max outstanding Interests |
| `--prefix` | `/iperf` | Name prefix |

Output: total bytes, Mbps, packet counts, RTT statistics.

### Sync + testbed witnesses

The remaining binaries back the `testbed/` harness; each takes
`--help` for its full option set:

- `ndn-psync-consumer` — subscribe to a PSync FullProducer through a
  running forwarder and print observed update prefixes.
- `ndn-mgmt-response-verify` — send one management command and verify
  the control response is key-signed by a configured trust anchor.
- `ndn-mgmt-notification-fetch` — fetch one NFD-style management
  notification Data packet.
- `ndn-safebag-witness` — testbed-only SafeBag interop witness against
  ndn-cxx `ndnsec export`/`import`.
- `ndn-heap` — one device's data layer (`ndn_heap::Node`) and introductions
  (`ndn_invite::Invites`) attached to a running `ndn-fwd` over its socket,
  signing with the device's key from the daemon's PIB and verifying with the
  PIB's trust contexts (adopting each newer version the daemon tells of on
  its trust stream, `/localhost/nfd/security/notifications`, from the PIB it
  stored it in); reads `create`/`change`/`members`/`put`/`kept`/`emit`/`get`/
  `watch`/`follow`/`flush`/`close`/`offer`/`close_offer`/`join`/
  `suspect`/`unsuspect`/`suspected`/`cut`/`refused`/`evidence` lines
  on stdin and answers one JSON object per line (the host of the `notes`,
  `folder`, `invite`, `shared`, `stolen` and `follower` e2e
  scenarios; `suspect <key> [<when>]`, on reporting a device lost, stops the
  device taking new entries of that key; `cut <key> <file>
  [--held-before <when>] [--upto <space>=<seq>]... [--tips]` (`<when>`: ms
  since the epoch or RFC 3339) writes the cut file `ndn-fwd revoke --cut`
  takes — only the entries this device first verified before the bound
  (default: the time the key was suspected since; a cut with no bound is
  refused); with `--tips` the cut names one tip per space (log prefix, seq,
  signed-region digest) instead of a manifest of every entry kept — and lists
  by full name the entries it left out; `refused <key>` lists the full names
  `ndn-fwd readmit` takes). A `join` asks the daemon to carry the inviter's
  introduction prefixes in transit for the length of the join, so the host
  runs as a member of a group in the daemon's `[security] transit_groups` (or
  as an operator). `--store <dir>` keeps the device's entries on disk too, so
  a host started again resumes its logs; `--holder <device>` (repeatable)
  names a device that keeps copies of the spaces, such as the node
  `ndn-repo follow` runs on (`/hold/node/repo`): it is asked for held copies
  after the vouched relays; `--clock-offset-ms` shifts only the
  times it reads. Spaces are named `<ns>/32=data/<name>` (e.g.
  `/nt/32=data/notes`), `<ns>` the namespace of the trust context that
  governs the device; a path inside one is relative to it. The channel verbs
  follow `ndn_heap::Heap`: `put` writes a kept, signed, durable value;
  `kept <space> <path>` is its one-shot read (`Heap::kept`, the verb this tool
  called `get` before the channel, so a path is read by one name and `get` is
  the stream: no alias remains); `emit <space> <path> (text=<value>|hex=<octets>)
  [--mode latest|reliable|window] [--stand <secs>]` sends one live message
  that is never an entry; `get <space> <path> [--prefix] [--no-kept]
  [--no-live] [--mode …] [--verified]` streams the kept values and the live
  emissions together, each item saying by its `kind` which it is; `evidence`
  lists the channel evidence the node holds. The node runs its channels through
  the daemon it connects to: a channel's frames travel as side records on the
  daemon's face socket beside its NDN packets and the daemon's side table
  routes them, so a `get` in one `ndn-heap` process receives what an `emit` in
  another sends (start the receiver's `get` first: an `emit` is not
  acknowledged, and one with no receiver yet sends nothing; its answer says
  `"delivery":{"confirmed":false,…}`). The tool says to its daemon that it reads
  side records (the hello; a daemon sends a record only to a client that said
  so, so an older client is never put out of step), and the e2e scenario `notes`
  drives `emit` and `get` of two tools on two daemons over a real QUIC link. A
  start where the connection carries no
  channel frames fails with the reason. `text=@<path>` reads a regular file of
  at most 64 MiB (a device, pipe or directory is refused). `ndn-heap` needs
  `--device` (there is no device-less capture mode: channel frames are not NDN
  packets, so a daemon's operator has nothing of them to capture). The verbs
  and their JSON shapes are the module doc of `src/heap.rs`.

## License

Licensed under either MIT or Apache-2.0 at your option
(`license = "MIT OR Apache-2.0"` in the workspace manifest).

## Acknowledgements

Verb shape follows the NFD management protocol. `ndn-peek` /
`ndn-put` / `ndn-ping` mirror the corresponding ndn-cxx tools.
