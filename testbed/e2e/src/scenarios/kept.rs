//! kept: what people share by their apps, with the programs they have: `ndn-agent`, `ndn-data` and
//! apps that know `ndn_data_client::Data` alone, each person on a computer of their own (a network
//! namespace), and a relay, a real `ndn-fwd`, between those who can't reach each other.
//!
//! The apps are ndn-agent's `service-peer` (feature `test-helper`): one command a line, one answer a
//! line. Beside them it stands for the service on Ann's laptop, which her other computer has to be
//! told to follow a collection by hand.
//!
//! Proves (STAGE-7-SERVICE §13, da2–da4, da6, da9):
//! 1. da6: Bob, then Carol, join Ann's collection by a code; each reads what the others write. With
//!    only the relay between Carol and them she goes on.
//! 2. da4: Bob has no app open. What Ann writes comes all the same, and his app shows it later,
//!    without a network.
//! 3. da9: Ann's laptop is lost and removed: what it had written stands, what it writes later comes
//!    nowhere, it reads nothing new, and the others go on.
//! 4. da2: two apps of Ann's write 1,000 values each at once, one is killed on the way and started
//!    again: all of them arrive, once, and what each sends live is heard.
//! 5. da3: Bob's second app reads 10,000 values, and nothing leaves his computer for them.
//! 6. da6: Ann lets Bob go: he is told, and hears nothing new; Carol goes on.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use super::direct_paths::link_list;
use super::shared::FAST_LINKS;
use crate::nat::Nat;
use crate::run::Op;
use crate::scenarios::*;
use crate::step::{Abort, Cx, Scenario, StepResult};
use crate::world::{Enrolment, NodeCfg, QUIC_PORT, addr};

const PROGRAMS: [&str; 3] = ["ndn-agent", "ndn-data", "service-peer"];
const RELAY: &str = "/kr";
const RELAY_HOST: u8 = 4;
/// Within which what one wrote is read by another.
const COMES: Duration = Duration::from_secs(60);
/// The same where a computer that knew nobody yet refused those who dialled until it takes none of
/// their dials for a minute.
const COOLED: Duration = Duration::from_secs(180);
/// One answer of an app.
const ANSWERS: Duration = Duration::from_secs(120);
/// What `service-peer` seals its people's root with.
const SECRET: &str = "attach-peer";
/// How many values da2 and da3 take.
const EACH: usize = 1_000;
const MANY: usize = 10_000;

/// A person's computer.
#[derive(Clone)]
struct Home {
    node: &'static str,
    root: PathBuf,
    netns: PathBuf,
    ip: Ipv4Addr,
    /// Whose it is.
    person: String,
}

impl Home {
    fn new(cx: &mut Cx<'_>, node: &'static str, k: u8) -> StepResult<Home> {
        let failed = |e: std::io::Error| format!("{node}'s directory: {e}");
        let root = cx.w.dir.join(node);
        fs::create_dir_all(root.join("bin")).map_err(failed)?;
        // A battery nowhere, so that `ndn-data` stays when no app is open.
        fs::create_dir_all(root.join("power")).map_err(failed)?;
        for program in PROGRAMS {
            symlink(cx.w.bins.dir.join(program), root.join("bin").join(program)).map_err(failed)?;
        }
        let run = root.join("run");
        fs::create_dir_all(&run).map_err(failed)?;
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).map_err(failed)?;
        for (kind, secret) in [("root", SECRET), ("kit", KIT_PASS)] {
            let file = root.join("secret").join(kind);
            fs::create_dir_all(root.join("secret")).map_err(failed)?;
            fs::write(&file, secret).map_err(failed)?;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).map_err(failed)?;
        }
        let nat = cx.w.nat.as_ref().ok_or("no network namespaces")?;
        let roamer = nat.roamer(k);
        Ok(Home {
            node,
            netns: roamer.device_netns(),
            ip: roamer.home,
            root,
            person: String::new(),
        })
    }

    fn dir(&self) -> String {
        self.root.join("person").display().to_string()
    }

    fn env(&self) -> Vec<(&'static str, String)> {
        let at = |p: &str| self.root.join(p).display().to_string();
        let path = std::env::var("PATH").unwrap_or_default();
        vec![
            ("HOME", self.root.display().to_string()),
            ("XDG_RUNTIME_DIR", at("run")),
            ("XDG_DATA_HOME", at("share")),
            ("PATH", format!("{}:{path}", at("bin"))),
            ("NDN_DATA_POWER_SUPPLY", at("power")),
            (
                "RUST_LOG",
                std::env::var("NDN_E2E_LOG").unwrap_or_else(|_| "warn".into()),
            ),
        ]
    }

    /// `ndn-agent <words>` on this computer.
    fn agent(&self, words: &[&str]) -> Op {
        let secrets = |kind: &str| {
            let file = self.root.join("secret").join(kind).display().to_string();
            [format!("--{kind}-secret-file"), file]
        };
        let op = Op::new("ndn-agent", self.root.join("bin/ndn-agent"))
            .in_netns(self.netns.clone())
            .args(["--dir".to_owned(), self.dir(), "--yes".to_owned()])
            .args(secrets("root"))
            .args(if words.contains(&"--kit") || words[0] == "kit" {
                secrets("kit").to_vec()
            } else {
                Vec::new()
            })
            .args(words.iter().copied());
        (self.env().into_iter()).fold(op, |op, (k, v)| op.env(k, v))
    }

    /// The person's trust context as this computer has it.
    fn newest(&self) -> Option<Vec<u8>> {
        let person = self.person.parse().ok()?;
        let pib = Path::new(&self.dir()).join("pib");
        fs::read(ndn_cert::context_file_path(&pib, &person)).ok()
    }

    /// Every program on this computer ends at once.
    fn off(&self) {
        for pid in self.running(None) {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
        }
    }

    /// `ndn-agent <words>`, running beside the scenario.
    fn spawn(&self, cx: &mut Cx<'_>, words: &[&str]) -> StepResult<App> {
        cx.note(&format!(
            "$ ndn-agent {} &  (on {}'s)",
            words.join(" "),
            self.node
        ));
        self.started(self.agent(words).command())
    }

    /// An app on this computer that isn't connected yet.
    fn program(&self, cx: &mut Cx<'_>) -> StepResult<App> {
        cx.note(&format!("$ service-peer &  (on {}'s computer)", self.node));
        let op = Op::new("service-peer", self.root.join("bin/service-peer"))
            .in_netns(self.netns.clone())
            .arg(self.root.join("bin/ndn-agent").display().to_string());
        let op = (self.env().into_iter()).fold(op, |op, (k, v)| op.env(k, v));
        self.started(op.command())
    }

    fn started(&self, mut command: Command) -> StepResult<App> {
        let log = self.root.join("apps.log");
        let stderr = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .map_err(|e| format!("{}: {e}", log.display()))?;
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .map_err(|e| format!("{command:?}: {e}"))?;
        let stdin = child.stdin.take().ok_or("the program has no stdin")?;
        let stdout = child.stdout.take().ok_or("the program has no stdout")?;
        let (tx, lines) = channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(App {
            node: self.node,
            child,
            stdin,
            lines,
        })
    }

    /// A program connected to the agent.
    fn connected(&self, cx: &mut Cx<'_>, name: &str) -> StepResult<App> {
        let mut app = self.program(cx)?;
        app.ok(cx, &format!("open {} {name}", self.dir()))?;
        Ok(app)
    }

    /// An app with the person's collections, which starts `ndn-data` when none runs.
    fn app(&self, cx: &mut Cx<'_>, name: &str) -> StepResult<App> {
        let mut app = self.connected(cx, name)?;
        app.ok(cx, "data")?;
        Ok(app)
    }

    /// The packets that left this computer so far.
    fn sent(&self) -> StepResult<u64> {
        let out = Op::new("cat", PathBuf::from("cat"))
            .in_netns(self.netns.clone())
            .arg("/proc/net/dev")
            .run();
        let line = out.stdout.lines().find(|l| l.trim().starts_with("eth0:"));
        line.and_then(|l| l.split(':').nth(1)?.split_whitespace().nth(9)?.parse().ok())
            .ok_or_else(|| format!("no count of what {} sent: {}", self.node, out.stdout))
    }

    /// The `ndn-data` that runs here.
    fn keepers(&self) -> Vec<u32> {
        self.running(Some("ndn-data"))
    }

    /// The programs that run here, those of the name `program` or all.
    fn running(&self, program: Option<&str>) -> Vec<u32> {
        let mine = format!("HOME={}", self.root.display());
        let all = fs::read_dir("/proc").into_iter().flatten().flatten();
        all.filter_map(|e| e.file_name().to_str()?.parse().ok())
            .filter(|pid: &u32| {
                let of = |what: &str| fs::read(format!("/proc/{pid}/{what}")).unwrap_or_default();
                let words = of("cmdline");
                let runs = String::from_utf8_lossy(words.split(|c| *c == 0).next().unwrap_or(&[]))
                    .into_owned();
                program.is_none_or(|p| Path::new(&runs).ends_with(p))
                    && of("environ")
                        .split(|c| *c == 0)
                        .any(|v| v == mine.as_bytes())
            })
            .collect()
    }
}

/// One program of a person's. Killed when it is dropped, as by a crash.
struct App {
    node: &'static str,
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl App {
    fn tell(&mut self, cx: &mut Cx<'_>, line: &str) -> StepResult<()> {
        cx.note(&format!("{} < {}", self.node, shown(line)));
        self.say(line)
    }

    fn say(&mut self, line: &str) -> StepResult<()> {
        writeln!(self.stdin, "{line}").map_err(|e| format!("{}: {line}: {e}", self.node))
    }

    fn answer(&mut self, line: &str, within: Duration) -> StepResult<String> {
        self.lines
            .recv_timeout(within)
            .map_err(|_| format!("{}: {line}: no answer in {within:?}", self.node))
    }

    /// The answer to `line`, whatever it is; not in the transcript.
    fn ask(&mut self, line: &str) -> StepResult<String> {
        self.say(line)?;
        self.answer(line, ANSWERS)
    }

    fn ok(&mut self, cx: &mut Cx<'_>, line: &str) -> StepResult<String> {
        self.tell(cx, line)?;
        let answer = self.answer(line, ANSWERS)?;
        cx.note(&format!("{} > {answer}", self.node));
        done(self.node, line, &answer)
    }

    /// `line`, asked again for as long as the answer is to try later.
    fn at_last(&mut self, cx: &mut Cx<'_>, line: &str) -> StepResult<String> {
        cx.note(&format!("{} < {}", self.node, shown(line)));
        let start = Instant::now();
        loop {
            let answer = self.ask(line)?;
            if !answer.starts_with("refused RetryLater") || start.elapsed() > COMES {
                cx.note(&format!("{} > {answer}", self.node));
                return done(self.node, line, &answer);
            }
            thread::sleep(Duration::from_millis(200));
        }
    }

    /// The rest of the first line it prints that begins with `what`.
    fn says(&mut self, what: &str) -> StepResult<String> {
        loop {
            let line = self.answer(what, COMES)?;
            if let Some(rest) = line.strip_prefix(what) {
                return Ok(rest.trim().to_owned());
            }
        }
    }

    /// `line` is answered with `want` in the end.
    fn until(&mut self, cx: &mut Cx<'_>, line: &str, want: &str) -> StepResult<()> {
        let what = format!("{}: {} gives {want:?}", self.node, shown(line));
        let mut last = String::new();
        let took = wait_for(cx, &what, COMES, |_| {
            last = self.ask(line)?;
            Ok(last == format!("ok {want}"))
        });
        took.map_err(|e| format!("{e}; at last it was {last:?}"))?;
        cx.evidence(&what);
        Ok(())
    }

    /// What `from` sends live in `collection` is heard. A message nobody listens to yet is lost, so
    /// it is sent until then.
    fn hears(
        &mut self,
        cx: &mut Cx<'_>,
        from: &mut App,
        collection: &str,
        text: &str,
    ) -> StepResult<()> {
        let start = Instant::now();
        for sent in 1.. {
            from.ok(cx, &format!("app-emit {collection} /live {text}"))?;
            loop {
                let next = self.ask("app-heard")?;
                let next = done(self.node, "app-heard", &next)?;
                if next == format!("live /live {text}") {
                    cx.evidence(&format!("{} hears {text}, sent {sent} times", self.node));
                    return Ok(());
                }
                if next == "nothing" {
                    break;
                }
            }
            if start.elapsed() > COMES {
                break;
            }
        }
        Err(format!("{}: {text}, sent live, wasn't heard", self.node))
    }

    /// What is kept in `collection` below one of `under`, by path, once there are `n` of it.
    fn all(
        &mut self,
        cx: &mut Cx<'_>,
        collection: &str,
        under: &[&str],
        n: usize,
    ) -> StepResult<BTreeMap<String, String>> {
        self.ok(cx, &format!("app-get {collection}"))?;
        let mut all = BTreeMap::new();
        let start = Instant::now();
        loop {
            let next = self.ask("app-heard")?;
            let next = done(self.node, "app-heard", &next)?;
            match next.split_once(' ') {
                Some(("live", _)) => {}
                Some(("notice", what)) => {
                    return Err(format!("{}: the stream says {what}", self.node));
                }
                Some((path, value))
                    if path
                        .rsplit_once('/')
                        .is_some_and(|(b, _)| under.contains(&b)) =>
                {
                    all.insert(path.to_owned(), value.to_owned());
                }
                _ => {}
            }
            if all.len() >= n {
                return Ok(all);
            }
            if start.elapsed() > COMES * 5 {
                return Err(format!("{}: {} of {n} came", self.node, all.len()));
            }
        }
    }
}

/// `line` with the collection's name, which says nothing to a reader, left out.
fn shown(line: &str) -> String {
    let words = line.split(' ').map(|w| match w.contains("/keyword=pol/") {
        true => "<trip>",
        false => w,
    });
    words.collect::<Vec<_>>().join(" ")
}

fn done(node: &str, line: &str, answer: &str) -> StepResult<String> {
    match answer.strip_prefix("ok") {
        Some(rest) => Ok(rest.trim().to_owned()),
        None => Err(format!("{node}: {line}: {answer}")),
    }
}

/// `from` writes `text` at `path` and each of `to` reads it.
fn shares(
    cx: &mut Cx<'_>,
    all: &str,
    from: &mut App,
    path: &str,
    text: &str,
    to: &mut [&mut App],
) -> StepResult<()> {
    from.at_last(cx, &format!("app-put {all} {path} {text}"))?;
    for app in to {
        app.until(cx, &format!("app-read {all} {path}"), text)?;
    }
    Ok(())
}

/// How many of `/<below>/0…` hold their own number.
fn numbered(all: &BTreeMap<String, String>, below: &str, n: usize) -> usize {
    (0..n)
        .filter(|i| all.get(&format!("{below}/{i}")) == Some(&i.to_string()))
        .count()
}

/// `n` computers, or why there are none (then the scenario is skipped).
fn computers(sc: &mut Scenario, n: usize) -> Result<bool, Abort> {
    if let Some(why) = Nat::missing() {
        sc.skip("build a network namespace for each computer", &why);
        return Ok(false);
    }
    if let Some(p) = PROGRAMS
        .iter()
        .find(|p| !sc.world.bins.dir.join(p).exists())
    {
        let why = format!("{p} isn't built (the sibling ndn-agent; README.md)");
        sc.skip("take the programs people have from ndn-agent", &why);
        return Ok(false);
    }
    sc.step(
        &format!("build a network namespace for each of {n} computers"),
        |cx| {
            let mut nat = Nat::new(cx.w.dir.join("nat"))?;
            for _ in 0..n {
                nat.add_roamer()?;
            }
            cx.w.nat = Some(nat);
            Ok(())
        },
    )?;
    Ok(true)
}

/// A computer with a person made on it.
fn person(cx: &mut Cx<'_>, node: &'static str, k: u8) -> StepResult<Home> {
    let mut home = Home::new(cx, node, k)?;
    let create = format!("create {}", home.dir());
    home.person = home.program(cx)?.ok(cx, &create)?;
    Ok(home)
}

/// Another computer of `first`'s person, paired over the network.
fn paired(cx: &mut Cx<'_>, first: &Home, node: &'static str, k: u8) -> StepResult<Home> {
    let mut home = Home::new(cx, node, k)?;
    home.person = first.person.clone();
    let mut app = first.connected(cx, "identity")?;
    let made = app.ok(cx, "code")?;
    let (id, code) = made.split_once(' ').ok_or("the code has no id")?;
    let pair = format!("pair {} {node} {code}", home.dir());
    let mut joining = home.program(cx)?;
    joining.tell(cx, &pair)?;
    app.ok(cx, &format!("let-in {id}"))?;
    let answer = joining.answer(&pair, ANSWERS)?;
    done(node, &pair, &answer)?;
    Ok(home)
}

/// The service of `home`, which follows `collection` as `from` on Ann's desk has it.
fn follows(cx: &mut Cx<'_>, home: &Home, collection: &str, from: &mut App) -> StepResult<App> {
    let mut service = home.connected(cx, "ndn-data")?;
    service.ok(cx, &format!("serve {}/data", home.dir()))?;
    let value = from.at_last(cx, &format!("app-put {collection} /rules yes"))?;
    let rules = from.ok(cx, &format!("rules {collection} {value}"))?;
    let desk = format!("{}/admin/desk", home.person);
    service.ok(cx, &format!("follow {collection} {rules} {desk}"))?;
    // What was announced before it listened isn't announced again at once.
    let mut puts = 0;
    let what = format!("{} follows the collection", home.node);
    wait_for(cx, &what, COMES, |cx| {
        puts += 1;
        from.at_last(cx, &format!("app-put {collection} /rules {puts}"))?;
        thread::sleep(Duration::from_secs(1));
        Ok(service.ask(&format!("read {collection} /rules"))? == format!("ok {puts}"))
    })?;
    Ok(service)
}

/// An open relay that is nobody's of the people here: its key.
fn open_relay(sc: &mut Scenario) -> Result<String, Abort> {
    let relay = NodeCfg {
        quic_listen: true,
        ..Default::default()
    };
    sc.world.add("relay", RELAY_HOST, relay);
    sc.step("an open community relay starts", |cx| {
        cx.concept("open community relay");
        let root = init_root(cx, "relay", RELAY, "relay", Enrolment::NewDefault)?;
        let relay = cx.w.node_mut("relay");
        relay.cfg.identity = Some(root.identity);
        relay.cfg.extra_toml = format!(
            "[relays]\nnamespace = false\n\n[relay_service]\nserve = \"open\"\n\n{FAST_LINKS}"
        );
        cx.start("relay")?;
        let key = link_list(cx, "relay")?.key;
        key.ok_or_else(|| "the relay's link list shows no key".to_owned())
    })
}

/// The person of `home` uses the relay with this key too, from the next start of what runs there.
fn uses_relay(home: &Home, key: &str) -> StepResult<()> {
    let endpoint = format!("{}:{QUIC_PORT}", addr(RELAY_HOST));
    // `ndn-agent relay add` advertises a Hub of the person's own; this relay is a stranger's.
    let file = Path::new(&home.dir()).join("person.toml");
    let failed = |e: std::io::Error| format!("{}: {e}", file.display());
    let had = fs::read_to_string(&file).map_err(failed)?;
    let relay = format!("\n[[links.relays]]\nendpoint = \"{endpoint}\"\nkey = \"{key}\"\n");
    fs::write(&file, had + &relay).map_err(failed)
}

/// Where the Hub takes links.
const HUB_PORT: u16 = 6363;

/// `device` runs `ndn-agent pair <code> <how>`, and the person lets it in on `first`, as they do by hand.
fn pair_by_hand(
    cx: &mut Cx<'_>,
    first: &Home,
    device: &Home,
    hub: bool,
    how: &[&str],
) -> StepResult<()> {
    let make = ["pair", "--code-to-stdout", "--node"];
    let mut pairing = first.spawn(cx, &make[..2 + usize::from(hub)])?;
    let code = pairing.says("code ")?;
    let words: Vec<&str> = ["pair"]
        .into_iter()
        .chain(code.split_whitespace())
        .collect();
    let mut joiner = device.spawn(cx, &[&words, how].concat())?;
    let digits = joiner.says("digits ")?;
    let digits: String = digits.split_whitespace().take(2).collect();
    cx.ok(first.agent(&["approve", &digits]), "letting it in")?;
    joiner.says("paired ")?;
    wait_for(cx, "the command ends", COMES, |_| {
        let ended = joiner.child.try_wait().map_err(|e| e.to_string())?;
        Ok(ended.is_some())
    })
    .map(|_| ())
}

/// kept-recovery (da10): Ann's desk, her master device, is destroyed. She recovers with her kit on
/// an empty computer at its address while her laptop is off. Her Hub and then the laptop are paired
/// with it again, each by a code, and what she shared goes on for her and for Bob, who joined by the
/// desk's code and hears of the recovery from the new computer, with no code.
pub fn run_recovery(sc: &mut Scenario) -> Result<(), Abort> {
    if !computers(sc, 4)? {
        return Ok(());
    }
    let (desk, laptop, hub, bob, mut his, trip) = sc.step(
        "Ann has a desk, a Hub and a laptop, and makes a kit; Bob joins the laptop's collection \
         by the desk's code",
        |cx| {
            cx.concept("a kit on a file");
            let (desk, bob) = (person(cx, "ann", 1)?, person(cx, "bob", 3)?);
            let mut hub = Home::new(cx, "hub", 4)?;
            hub.person.clone_from(&desk.person);
            let _open = desk.connected(cx, "identity")?;
            let listen = format!("0.0.0.0:{HUB_PORT}");
            let how = [
                "--device",
                "box",
                "--key-store",
                "file",
                "--listen",
                &listen,
            ];
            pair_by_hand(cx, &desk, &hub, true, &how)?;
            let on = hub.connected(cx, "hub")?;
            let laptop = paired(cx, &desk, "laptop", 2)?;
            let (mut hers, mut his) = (laptop.app(cx, "notes")?, bob.app(cx, "notes")?);
            let trip = hers.at_last(cx, "app-make shared")?;
            hers.at_last(cx, &format!("app-put {trip} /laptop before"))?;
            let mut desks = desk.app(cx, "notes")?;
            desks.until(cx, &format!("app-read {trip} /laptop"), "before")?;
            let code = desks.at_last(cx, &format!("app-invite {trip}"))?;
            his.at_last(cx, &format!("app-join {code}"))?;
            his.until(cx, &format!("app-read {trip} /laptop"), "before")?;
            desks.at_last(cx, &format!("app-put {trip} /ann before"))?;
            his.until(cx, &format!("app-read {trip} /ann"), "before")?;
            hers.until(cx, &format!("app-read {trip} /ann"), "before")?;
            let kit = cx.w.dir.join("kit").display().to_string();
            cx.ok(
                desk.agent(&["kit", "create", "file", &kit]),
                "making the kit",
            )?;
            // Else what is left of her devices knows less than the kit, and nothing is recovered.
            wait_for(cx, "her Hub and her laptop know of the kit", COMES, |_| {
                Ok([&hub, &laptop].iter().all(|h| h.newest() == desk.newest()))
            })?;
            // He joined by the desk. Who he is has to be known elsewhere too, once it is gone.
            let known = Home {
                person: bob.person.clone(),
                ..laptop.clone()
            };
            wait_for(cx, "her laptop knows Bob's trust context", COMES, |_| {
                Ok(known.newest().is_some())
            })?;
            Ok((desk, laptop, (hub, on), bob, his, trip))
        },
    )?;
    let new = sc.step(
        "Ann's laptop is off and her desk destroyed; she recovers with the kit on an empty computer",
        |cx| {
            cx.concept("recovering on an empty computer");
            laptop.off();
            desk.off();
            fs::remove_dir_all(&desk.root).map_err(|e| format!("destroying the desk: {e}"))?;
            let mut new = Home::new(cx, "ann2", 1)?;
            new.person = desk.person.clone();
            let kit = cx.w.dir.join("kit").display().to_string();
            let words = ["recover", "--kit", &kit, "--namespace", &desk.person];
            let how = ["--device", "ann2", "--root-store", "sealed-file"];
            let op = new.agent(&[&words[..], &how, &["--key-store", "file"]].concat());
            cx.ok(op, "recovering")?;
            Ok(new)
        },
    )?;
    let on = sc.step(
        "Bob's computer has heard of the recovery from the new computer, with no code",
        |cx| {
            cx.concept("hearing of a recovery");
            let on = new.connected(cx, "identity")?;
            let ann = Home {
                person: new.person.clone(),
                ..bob.clone()
            };
            wait_for(cx, "Bob has Ann's newest trust context", COMES, |_| {
                Ok(ann.newest().is_some() && ann.newest() == new.newest())
            })?;
            Ok(on)
        },
    )?;
    let _on = sc.step(
        "she pairs her Hub again, and the laptop once it is on, each by a code",
        |cx| {
            cx.concept("pairing again after a recovery");
            pair_by_hand(cx, &new, &hub.0, true, &[])?;
            let laptop_on = laptop.connected(cx, "identity")?;
            pair_by_hand(cx, &new, &laptop, false, &[])?;
            Ok((on, laptop_on))
        },
    )?;
    sc.step(
        "Bob reads what she writes on the laptop, and she what he writes; what the lost desk wrote \
         stands with both",
        |cx| {
            cx.concept("what is shared goes on through another device");
            let mut hers = laptop.app(cx, "notes")?;
            let mut news = new.app(cx, "notes")?;
            hers.until(cx, &format!("app-read {trip} /ann"), "before")?;
            news.until(cx, &format!("app-read {trip} /ann"), "before")?;
            hers.at_last(cx, &format!("app-put {trip} /laptop after"))?;
            his.until(cx, &format!("app-read {trip} /laptop"), "after")?;
            his.until(cx, &format!("app-read {trip} /ann"), "before")?;
            his.at_last(cx, &format!("app-put {trip} /bob after"))?;
            hers.until(cx, &format!("app-read {trip} /bob"), "after")
        },
    )
}

/// kept-found (wy15): Bob joined by the code of Ann's desk and knows no other device of hers that is
/// on. The desk is destroyed, and she recovers on an empty computer at its address, which knows
/// nobody and lets no device ask any more: Bob hears of it there by himself. Once her laptop is paired with it again, what each
/// saves comes to the other through the new computer.
pub fn run_found(sc: &mut Scenario) -> Result<(), Abort> {
    if !computers(sc, 3)? {
        return Ok(());
    }
    let (desk, laptop, bob, mut his, trip) = sc.step(
        "Ann has a desk and a laptop, and makes a kit; Bob joins the laptop's collection by the \
         desk's code",
        |cx| {
            cx.concept("a kit on a file");
            let (desk, bob) = (person(cx, "ann", 1)?, person(cx, "bob", 3)?);
            let laptop = paired(cx, &desk, "laptop", 2)?;
            let (mut laptops, mut his) = (laptop.app(cx, "notes")?, bob.app(cx, "notes")?);
            let trip = laptops.at_last(cx, "app-make shared")?;
            laptops.at_last(cx, &format!("app-put {trip} /laptop before"))?;
            let mut hers = desk.app(cx, "notes")?;
            hers.until(cx, &format!("app-read {trip} /laptop"), "before")?;
            let code = hers.at_last(cx, &format!("app-invite {trip}"))?;
            his.at_last(cx, &format!("app-join {code}"))?;
            his.until(cx, &format!("app-read {trip} /laptop"), "before")?;
            let kit = cx.w.dir.join("kit").display().to_string();
            cx.ok(
                desk.agent(&["kit", "create", "file", &kit]),
                "making the kit",
            )?;
            wait_for(cx, "her laptop knows of the kit", COMES, |_| {
                Ok(laptop.newest() == desk.newest())
            })?;
            // He joined by the desk. Who he is has to be known elsewhere too, once it is gone.
            let known = Home {
                person: bob.person.clone(),
                ..laptop.clone()
            };
            wait_for(cx, "her laptop knows Bob's trust context", COMES, |_| {
                Ok(known.newest().is_some())
            })?;
            Ok((desk, laptop, bob, his, trip))
        },
    )?;
    let new = sc.step(
        "her laptop is off and the desk destroyed; she recovers with the kit on an empty computer \
         at the desk's address",
        |cx| {
            cx.concept("recovering on an empty computer");
            laptop.off();
            desk.off();
            fs::remove_dir_all(&desk.root).map_err(|e| format!("destroying the desk: {e}"))?;
            let mut new = Home::new(cx, "ann2", 1)?;
            new.person = desk.person.clone();
            let kit = cx.w.dir.join("kit").display().to_string();
            let words = ["recover", "--kit", &kit, "--namespace", &desk.person];
            let how = ["--device", "ann2", "--root-store", "sealed-file"];
            let how = [&words[..], &how, &["--key-store", "file"]].concat();
            cx.ok(new.agent(&how), "recovering")?;
            // As it is a day later, and from then on.
            cx.ok(new.agent(&["back", "--close"]), "letting no device ask")?;
            Ok(new)
        },
    )?;
    let on = sc.step(
        "Bob's computer finds the new one where the desk was, and has heard of the recovery with no \
         code",
        |cx| {
            cx.concept("hearing of a recovery");
            let on = new.connected(cx, "identity")?;
            let ann = Home {
                person: new.person.clone(),
                ..bob.clone()
            };
            wait_for(cx, "Bob has Ann's newest trust context", COMES, |_| {
                Ok(ann.newest().is_some() && ann.newest() == new.newest())
            })?;
            Ok(on)
        },
    )?;
    sc.step(
        "her laptop is paired with it again; what Bob saves comes to the new computer, and what she \
         saves there to him",
        |cx| {
            cx.concept("what is shared goes on after a recovery");
            let _on = (on, laptop.connected(cx, "identity")?);
            pair_by_hand(cx, &new, &laptop, false, &[])?;
            let _keeps = laptop.app(cx, "notes")?;
            let mut hers = new.app(cx, "notes")?;
            hers.until(cx, &format!("app-read {trip} /laptop"), "before")?;
            his.at_last(cx, &format!("app-put {trip} /bob after"))?;
            hers.until(cx, &format!("app-read {trip} /bob"), "after")?;
            hers.at_last(cx, &format!("app-put {trip} /new after"))?;
            his.until(cx, &format!("app-read {trip} /new"), "after")
        },
    )
}

/// Recover on `new`, an empty computer, with the kit `given` and no word on a terminal.
fn recovers(cx: &mut Cx<'_>, new: &Home, device: &str, given: &[&str]) -> StepResult<()> {
    let how = ["--namespace", &new.person, "--device", device];
    let kept = ["--root-store", "sealed-file", "--key-store", "file"];
    let all = [&["recover", "--kit"], given, &how, &kept].concat();
    cx.ok(new.agent(&all), "recovering").map(|_| ())
}

/// kept-back (wy15): Ann's laptop and four friends, who know only her desk, are all on when she
/// recovers on an empty computer at its address. They hear of it there by themselves, all at once,
/// and the laptop then asks to be let in: it shows six numbers, and she types them on the new
/// computer. No code is made for anybody.
pub fn run_back(sc: &mut Scenario) -> Result<(), Abort> {
    if !computers(sc, 6)? {
        return Ok(());
    }
    let (desk, laptop, friends) = sc.step(
        "Ann has a desk and a laptop, and makes a kit; four friends join the laptop's collection by \
         codes of the desk",
        |cx| {
            cx.concept("a kit on a file");
            let desk = person(cx, "ann", 1)?;
            let laptop = paired(cx, &desk, "laptop", 2)?;
            let mut laptops = laptop.app(cx, "notes")?;
            let trip = laptops.at_last(cx, "app-make shared")?;
            laptops.at_last(cx, &format!("app-put {trip} /laptop before"))?;
            let mut hers = desk.app(cx, "notes")?;
            hers.until(cx, &format!("app-read {trip} /laptop"), "before")?;
            let mut friends = Vec::new();
            for (node, k) in [("bob", 3), ("carol", 4), ("dan", 5), ("eve", 6)] {
                let friend = person(cx, node, k)?;
                let mut his = friend.app(cx, "notes")?;
                let code = hers.at_last(cx, &format!("app-invite {trip}"))?;
                his.at_last(cx, &format!("app-join {code}"))?;
                his.until(cx, &format!("app-read {trip} /laptop"), "before")?;
                friends.push(friend);
            }
            let kit = cx.w.dir.join("kit").display().to_string();
            cx.ok(
                desk.agent(&["kit", "create", "file", &kit]),
                "making the kit",
            )?;
            wait_for(cx, "her laptop knows of the kit", COMES, |_| {
                Ok(laptop.newest() == desk.newest())
            })?;
            // They joined by the desk. Who they are has to be known elsewhere too, once it is gone.
            for friend in &friends {
                let known = Home {
                    person: friend.person.clone(),
                    ..laptop.clone()
                };
                let what = format!("the laptop knows {}'s trust context", friend.node);
                let took = wait_for(cx, &what, COOLED, |_| Ok(known.newest().is_some()))?;
                cx.evidence(&format!("{what}, {}s after", took.as_secs()));
            }
            Ok((desk, laptop, friends))
        },
    )?;
    let (new, _on) = sc.step(
        "the desk is destroyed, and she recovers with the kit on an empty computer at its address; \
         her laptop and the four find it and have heard of the recovery",
        |cx| {
            cx.concept("hearing of a recovery");
            desk.off();
            fs::remove_dir_all(&desk.root).map_err(|e| format!("destroying the desk: {e}"))?;
            let mut new = Home::new(cx, "ann2", 1)?;
            new.person = desk.person.clone();
            let kit = cx.w.dir.join("kit").display().to_string();
            recovers(cx, &new, "ann2", &[&kit])?;
            let on = new.connected(cx, "identity")?;
            for of in friends.iter().chain([&laptop]) {
                let ann = Home {
                    person: new.person.clone(),
                    ..of.clone()
                };
                let what = format!("{} has Ann's newest trust context", of.node);
                wait_for(cx, &what, COMES, |_| {
                    Ok(ann.newest().is_some() && ann.newest() == new.newest())
                })?;
            }
            Ok((new, on))
        },
    )?;
    sc.step(
        "her laptop shows six numbers, she types them on the new computer, and it is one of hers \
         again",
        |cx| {
            cx.concept("coming back after a recovery");
            let status = || laptop.agent(&["status"]).run().stdout;
            let mut digits = String::new();
            wait_for(cx, "the laptop shows its numbers", COMES, |_| {
                let status = status();
                let shown = status.split_once("there, ndn-agent back ");
                digits = shown.map_or_else(String::new, |(_, d)| d.chars().take(6).collect());
                Ok(digits.len() == 6)
            })?;
            cx.ok(new.agent(&["back", &digits]), "letting it back in")?;
            wait_for(cx, "the laptop isn't cut off any more", COMES, |_| {
                let status = status();
                Ok(!status.is_empty() && !status.contains("cut off"))
            })?;
            Ok(())
        },
    )?;
    sc.step(
        "all four have their full link with the new computer too",
        |cx| {
            cx.concept("known again after a recovery");
            // By it she knows who is in her collections.
            let _hers = new.app(cx, "notes")?;
            let log = new.root.join("person/agent.log");
            for friend in &friends {
                let from = format!("remote={}:", friend.ip);
                let what = format!("the new computer is linked with {}'s", friend.node);
                let took = wait_for(cx, &what, COOLED, |_| {
                    let log = fs::read_to_string(&log).map_err(|e| format!("its log: {e}"))?;
                    let up = |l: &str| l.contains("link up") && l.contains("/admin/desk");
                    Ok(log.lines().any(|l| l.contains(&from) && up(l)))
                })?;
                cx.evidence(&format!("{what}, {}s after", took.as_secs()));
            }
            Ok(())
        },
    )
}

/// kept-twice (wy15): Ann has a desk, a Hub and a kit of words. She recovers with the words, and
/// loses that computer too before the Hub is paired with it again. The Hub, which that recovery cut
/// off, is all there is to recover from with the words once more.
pub fn run_twice(sc: &mut Scenario) -> Result<(), Abort> {
    if !computers(sc, 2)? {
        return Ok(());
    }
    let (desk, hub, _hub_on, words) =
        sc.step("Ann has a desk and a Hub, and a kit of words", |cx| {
            cx.concept("a kit of words");
            let desk = person(cx, "ann", 1)?;
            let mut hub = Home::new(cx, "hub", 2)?;
            hub.person.clone_from(&desk.person);
            let _open = desk.connected(cx, "identity")?;
            let listen = format!("0.0.0.0:{HUB_PORT}");
            let how = ["--device", "box", "--key-store", "file", "--listen"];
            pair_by_hand(cx, &desk, &hub, true, &[&how[..], &[&listen]].concat())?;
            let on = hub.connected(cx, "hub")?;
            let make = ["kit", "create", "words", "--words-to-stdout"];
            let said = cx.ok(desk.agent(&make), "making the kit")?.stdout;
            let is_word = |w: &str| w.bytes().all(|b| b.is_ascii_lowercase());
            let words = said.lines().find(|l| {
                let words: Vec<_> = l.split_whitespace().collect();
                words.len() == 24 && words.into_iter().all(is_word)
            });
            let words = words.ok_or("no line of 24 words")?.trim().to_owned();
            wait_for(cx, "her Hub knows of the kit", COMES, |_| {
                Ok(hub.newest() == desk.newest())
            })?;
            Ok((desk, hub, on, words))
        })?;
    let at = format!("{}:{HUB_PORT}", hub.ip);
    let again = |cx: &mut Cx<'_>, node: &'static str| -> StepResult<(Home, App)> {
        let mut new = Home::new(cx, node, 1)?;
        new.person = hub.person.clone();
        fs::write(new.root.join("secret/kit"), &words).map_err(|e| format!("the words: {e}"))?;
        recovers(cx, &new, node, &["words", "--hub", &at])?;
        let on = new.connected(cx, "identity")?;
        wait_for(cx, "the Hub has heard of it", COMES, |_| {
            Ok(new.newest().is_some() && hub.newest() == new.newest())
        })?;
        Ok((new, on))
    };
    let destroyed = |home: &Home| {
        home.off();
        fs::remove_dir_all(&home.root).map_err(|e| format!("destroying {}: {e}", home.node))
    };
    let first = sc.step(
        "the desk is destroyed; she recovers with the words through the Hub, and that cuts it off",
        |cx| {
            cx.concept("recovering with words through a Hub");
            destroyed(&desk)?;
            let first = again(cx, "ann2")?;
            let status = hub.agent(&["status"]).run().stdout;
            match status.contains("cut off") {
                true => Ok(first),
                false => Err(format!("the Hub isn't cut off: {status}")),
            }
        },
    )?;
    sc.step(
        "that computer is destroyed too; she recovers with the words once more, through the Hub that \
         is cut off",
        |cx| {
            cx.concept("recovering through a Hub that was cut off");
            let before = first.0.newest();
            destroyed(&first.0)?;
            drop(first);
            let (new, _on) = again(cx, "ann3")?;
            match new.newest() == before {
                false => Ok(()),
                true => Err("nothing was recovered".into()),
            }
        },
    )
}

pub fn run(sc: &mut Scenario) -> Result<(), Abort> {
    if !computers(sc, 4)? {
        return Ok(());
    }
    let relay_key = open_relay(sc)?;

    let (ann, laptop, bob, carol) = sc.step(
        "Ann, Bob and Carol are made, and Ann's laptop is paired with her desk over the network; \
         Ann and Carol use the relay",
        |cx| {
            cx.concept("a person made by their first app");
            let ann = person(cx, "ann", 1)?;
            let (bob, carol) = (person(cx, "bob", 3)?, person(cx, "carol", 4)?);
            for home in [&ann, &carol] {
                uses_relay(home, &relay_key)?;
            }
            let laptop = paired(cx, &ann, "laptop", 2)?;
            Ok((ann, laptop, bob, carol))
        },
    )?;

    let (mut hers, mut his, trip) = sc.step(
        "da6: Ann shares a collection by an app; Bob's app joins by her code, and each reads what \
         the other writes",
        |cx| {
            cx.concept("joining a collection by a short code");
            let (mut hers, mut his) = (ann.app(cx, "notes")?, bob.app(cx, "notes")?);
            let trip = hers.at_last(cx, "app-make shared")?;
            shares(cx, &trip, &mut hers, "/first", "packing-list", &mut [])?;
            let code = hers.at_last(cx, &format!("app-invite {trip}"))?;
            if his.at_last(cx, &format!("app-join {code}"))? != trip {
                return Err("Bob joined another collection".into());
            }
            his.until(cx, &format!("app-read {trip} /first"), "packing-list")?;
            shares(cx, &trip, &mut his, "/bob", "hotel", &mut [&mut hers])?;
            shares(cx, &trip, &mut hers, "/ann", "tickets", &mut [&mut his])?;
            Ok((hers, his, trip))
        },
    )?;

    let mut carols = sc.step(
        "da6: Carol's app joins too, then loses the way to Ann and to Bob: by the relay alone she \
         reads both, and they her",
        |cx| {
            cx.concept("a relay between two people who can't reach each other");
            let mut carols = carol.app(cx, "notes")?;
            let code = hers.at_last(cx, &format!("app-invite {trip}"))?;
            carols.at_last(cx, &format!("app-join {code}"))?;
            carols.until(cx, &format!("app-read {trip} /bob"), "hotel")?;
            let nat = cx.w.nat.as_mut().ok_or("no network namespaces")?;
            nat.part(&[
                (carol.ip, ann.ip),
                (carol.ip, bob.ip),
                (carol.ip, laptop.ip),
            ])?;
            let (to, text) = ([&mut hers, &mut his], "by-the-relay");
            let [hers, his] = to;
            shares(cx, &trip, &mut carols, "/carol", text, &mut [hers, his])?;
            shares(cx, &trip, his, "/bob2", "welcome", &mut [&mut carols])?;
            Ok(carols)
        },
    )?;

    let mut his = sc.step(
        "da4: Bob has no app open; what Ann writes comes all the same, and his app shows it when \
         his computer has no network",
        |cx| {
            cx.concept("values arrive with no app open");
            let keeps = bob.keepers();
            drop(his);
            hers.at_last(cx, &format!("app-put {trip} /away while-away"))?;
            thread::sleep(Duration::from_secs(10));
            let nat = cx.w.nat.as_mut().ok_or("no network namespaces")?;
            nat.heal()?;
            let all = [ann.ip, laptop.ip, carol.ip].map(|ip| (bob.ip, ip));
            nat.part(&[&all[..], &[(carol.ip, ann.ip), (carol.ip, laptop.ip)]].concat())?;
            let mut his = bob.app(cx, "notes")?;
            let read = his.ok(cx, &format!("app-read {trip} /away"))?;
            if read != "while-away" {
                return Err(format!(
                    "Bob's app shows {read:?} of what came while he was away"
                ));
            }
            if bob.keepers() != keeps || keeps.len() != 1 {
                let now = bob.keepers();
                return Err(format!(
                    "the ndn-data of Bob's was {keeps:?} and is {now:?}"
                ));
            }
            his.ok(cx, &format!("app-put {trip} /offline from-the-train"))?;
            let nat = cx.w.nat.as_mut().ok_or("no network namespaces")?;
            nat.heal()?;
            hers.until(cx, &format!("app-read {trip} /offline"), "from-the-train")?;
            Ok(his)
        },
    )?;

    sc.step(
        "da9: Ann's laptop follows the collection and writes in it, is lost and removed: what it \
         wrote stands with everybody, what it writes then comes nowhere, it reads nothing new, \
         and the others go on",
        |cx| {
            cx.concept("removing a device that is in collections");
            let mut lost = follows(cx, &laptop, &trip, &mut hers)?;
            let first = lost.ask(&format!("read {trip} /first"))?;
            cx.evidence(&format!("the laptop reads what was there before: {first}"));
            lost.at_last(cx, &format!("put {trip} /before the-laptop's"))?;
            for app in [&mut hers, &mut his, &mut carols] {
                app.until(cx, &format!("app-read {trip} /before"), "the-laptop's")?;
            }
            let asked = ann.connected(cx, "cli")?.ok(cx, "revoke laptop")?;
            cx.evidence(&format!("Ann was asked: {asked}"));
            let _ = lost.ask(&format!("put {trip} /later stolen"))?;
            let text = "without-the-laptop";
            shares(
                cx,
                &trip,
                &mut hers,
                "/new",
                text,
                &mut [&mut his, &mut carols],
            )?;
            shares(
                cx,
                &trip,
                &mut his,
                "/on",
                "on",
                &mut [&mut hers, &mut carols],
            )?;
            thread::sleep(Duration::from_secs(5));
            for app in [&mut hers, &mut his, &mut carols] {
                for (path, want) in [("/before", "the-laptop's"), ("/later", "nothing")] {
                    let read = app.ok(cx, &format!("app-read {trip} {path}"))?;
                    if read != want {
                        return Err(format!("{} reads {read:?} at {path}", app.node));
                    }
                }
            }
            let read = lost.ask(&format!("read {trip} /new"))?;
            if read.contains(text) {
                return Err("the removed laptop reads what was written after it".into());
            }
            cx.evidence(&format!("the removed laptop is told: {read}"));
            Ok(())
        },
    )?;

    sc.step(
        "da2: two apps of Ann's write 1,000 values each at once; one is killed on the way and \
         started again; Bob gets all of them, and hears what both send live",
        |cx| {
            cx.concept("several programs of one device in one collection");
            let mut two = ann.app(cx, "sketch")?;
            let puts = |below: &str| format!("app-put-many {trip} {below} {EACH}");
            hers.tell(cx, &puts("/one"))?;
            two.tell(cx, &puts("/two"))?;
            thread::sleep(Duration::from_millis(1_500));
            if two.lines.try_recv().is_ok() {
                return Err("the second app was done before it could be killed".into());
            }
            drop(two);
            let mut two = ann.app(cx, "sketch")?;
            let start = Instant::now();
            two.ok(cx, &puts("/two"))?;
            let one = hers.answer("app-put-many", COMES * 5)?;
            done("ann", "app-put-many", &one)?;
            cx.evidence(&format!("written after {:?}", start.elapsed()));
            for below in ["/one", "/two"] {
                let all = his.all(cx, &trip, &[below], EACH)?;
                let good = numbered(&all, below, EACH);
                if good != EACH {
                    return Err(format!("of {EACH} values below {below} Bob has {good}"));
                }
            }
            for (app, text) in [(&mut hers, "one"), (&mut two, "two")] {
                his.hears(cx, app, &trip, text)?;
            }
            // Two writers of one device's stream would number two versions alike, which each
            // `ndn-data` tells its person.
            for home in [&ann, &bob, &carol] {
                let file = Path::new(&home.dir()).join("data.log");
                let log =
                    fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
                if let Some(line) = log.lines().find(|l| l.contains("a person should know")) {
                    return Err(format!("{}: {line}", home.node));
                }
            }
            Ok(())
        },
    )?;

    sc.step(
        "da3: of 10,000 values that Bob's computer has, his second app reads each, and nothing \
         leaves the computer for it",
        |cx| {
            cx.concept("what a device holds is never asked of the network");
            let mut below = vec!["/one", "/two"];
            let before = bob.sent()?;
            for more in ["/3", "/4", "/5", "/6", "/7", "/8", "/9", "/10"] {
                let start = Instant::now();
                hers.ok(cx, &format!("app-put-many {trip} {more} {EACH}"))?;
                cx.note(&format!("written in {:?}", start.elapsed()));
                below.push(more);
            }
            his.all(cx, &trip, &below[2..], MANY - 2 * EACH)?;
            let coming = bob.sent()? - before;
            thread::sleep(Duration::from_secs(5));
            let before = bob.sent()?;
            let start = Instant::now();
            let mut second = bob.app(cx, "sketch")?;
            let all = second.all(cx, &trip, &below, MANY)?;
            let read: usize = below.iter().map(|b| numbered(&all, b, EACH)).sum();
            let (took, sent) = (start.elapsed(), bob.sent()? - before);
            thread::sleep(took);
            let idle = bob.sent()? - before - sent;
            let what = format!(
                "{read} values read in {took:?}; {sent} packets left meanwhile, {idle} in as long \
                 a time without reading, {coming} while 8,000 of them came"
            );
            cx.evidence(&what);
            if read < MANY {
                return Err(what);
            }
            // The links' own packets go on; one ask for each value would be 10,000.
            if sent > idle + MANY as u64 / 100 {
                return Err(what);
            }
            Ok(())
        },
    )?;

    sc.step(
        "da6: Ann lets Bob go: he is told so and reads nothing new, and Carol goes on",
        |cx| {
            cx.concept("letting somebody go");
            hers.ok(cx, &format!("app-let-go {trip} {}", bob.person))?;
            wait_for(cx, "Bob is told that he is let go", COMES, |_| {
                let said = his.ask(&format!("app-put {trip} /bob3 more"))?;
                Ok(said.starts_with("refused AskOwner"))
            })?;
            let text = "without-Bob";
            shares(cx, &trip, &mut hers, "/last", text, &mut [&mut carols])?;
            shares(cx, &trip, &mut carols, "/last2", text, &mut [&mut hers])?;
            let read = his.ask(&format!("app-read {trip} /last"))?;
            if read.contains(text) {
                return Err("Bob, let go, reads on".into());
            }
            cx.evidence(&format!("Bob is told: {read}"));
            Ok(())
        },
    )
}
