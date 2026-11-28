//! The traffic of a client that is not our browser, on hosts a person approves:
//! mitmproxy listens for it, a connection to any other host is refused before it is
//! opened, and what was sent is written as a capture file the ledger takes as
//! `session` evidence.
//!
//! mitmproxy runs `tools/mitmproxy/capture.py`, which only refuses and reports. The
//! capture file, its limits and what goes in it are decided here.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{BufRead as _, BufReader, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail, ensure};
use ledger_core::session::{self, Address, CaptureLine, Module, Script, Sent, SourceMap};
use ledger_core::{Body, Header, HttpExchange, Session, ToolRef};
use serde::Deserialize;

use crate::browser::{Process, covered};
use crate::web::{BUDGET, MAX_BODY, list};

/// The variable that holds mitmdump's absolute path. The flake's shell sets it.
pub const MITMPROXY: &str = "LEDGER_TOOL_MITMPROXY";
/// What mitmproxy runs. It is compiled in, so the program and its addon never disagree.
const ADDON: &str = include_str!("../../../tools/mitmproxy/capture.py");
/// How often the capture looks for Ctrl-C and for mitmproxy having ended.
const TICK: Duration = Duration::from_millis(100);
/// Longest mitmproxy may take to stop once asked; then it is killed.
const STOP_LIMIT: Duration = Duration::from_secs(10);
/// The longest line read from mitmproxy: two bodies at the limit, escaped, and their headers.
const MAX_LINE: usize = 6 * MAX_BODY;
/// What the session record holds for an exchange or a script beside its address.
const ENTRY: usize = 160;
/// The digits `at` takes in a line, at most, once it is known.
const AT: usize = 20;
/// The media types a script is served as (WHATWG MIME Sniffing, "JavaScript MIME type").
const JAVASCRIPT: [&str; 16] = [
    "application/ecmascript",
    "application/javascript",
    "application/x-ecmascript",
    "application/x-javascript",
    "text/ecmascript",
    "text/javascript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
    "text/jscript",
    "text/livescript",
    "text/x-ecmascript",
    "text/x-javascript",
];

#[derive(clap::Args)]
pub struct Args {
    /// A host you approve, as an address writes it: `example.com` (its ports 80 and
    /// 443), or `127.0.0.1:8080` with its port. Give one for each host; a connection
    /// to any other is refused.
    #[arg(long = "host", required = true, value_parser = crate::web::host)]
    hosts: Vec<String>,
    /// Where the proxy listens. An address other than loopback, such as
    /// `0.0.0.0:8080`, lets a phone on your network use it, and anyone else there.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// A directory for mitmproxy's own state, kept so a client trusts its certificate
    /// authority once. Without it, a new authority is made and deleted with the capture.
    #[arg(long)]
    state: Option<PathBuf>,
    /// Check the hosts' certificates against this authority instead of the public
    /// ones: a staging server's own.
    #[arg(long)]
    server_ca: Option<PathBuf>,
    /// The file to write. It must not exist yet.
    out: PathBuf,
}

/// Where mitmproxy listens once it does, and what a client trusts for HTTPS.
pub struct Ready {
    pub listening: SocketAddr,
    pub authority: PathBuf,
}

impl Ready {
    /// What the person does now.
    #[must_use]
    pub fn told(&self) -> String {
        format!(
            "mitmproxy listens at {}: make it the client's HTTP and HTTPS proxy.\n\
             For HTTPS the client must trust mitmproxy's certificate authority, {} (a .cer and a \
             .p12 beside it), or open http://mitm.it through the proxy. Nothing on this machine \
             trusts it.\nPress Ctrl-C to end the capture.",
            self.listening,
            self.authority.display()
        )
    }
}

/// Captures through mitmproxy once `answer` gives the first host, until `stop` is set
/// or Ctrl-C sets it, and returns what to tell the person. `ready` is told where the
/// proxy listens. `answer` is `None` when nobody is at a terminal to be asked.
///
/// # Errors
/// Nobody answers, or not with the first host; the file exists already; mitmdump is not
/// where its variable says, or ends before it listens; the capture does not read back.
pub fn capture(
    args: &Args,
    answer: Option<impl FnOnce(&str) -> std::io::Result<String>>,
    mitmdump: Option<OsString>,
    stop: &Arc<AtomicBool>,
    ready: impl FnOnce(&Ready) + Send + 'static,
) -> anyhow::Result<String> {
    let approved: BTreeSet<String> = args.hosts.iter().cloned().collect();
    ensure!(
        !args.out.exists(),
        "{} exists already; a capture is never overwritten",
        args.out.display()
    );
    let program = (mitmdump.map(PathBuf::from).filter(|path| path.is_absolute()))
        .with_context(|| format!("`{MITMPROXY}` does not hold mitmdump's absolute path; run this inside the flake's shell (`nix develop`)"))?;
    if let Some(state) = &args.state {
        let settings = ["config.yaml", "config.yml"].map(|name| state.join(name));
        ensure!(
            !settings.iter().any(|file| file.exists()),
            "{} holds mitmproxy settings of its own, which a capture does not take; give a directory of its own",
            state.display()
        );
    }
    let first = &args.hosts[0];
    let question = format!(
        "About to start mitmproxy at {} for a client you set to use it.\n\
         Connections go to {} and nowhere else; one to any other host is refused and listed.\n\
         Type the first host, `{first}`, to go ahead: ",
        args.listen,
        list(&approved),
    );
    crate::gate(
        answer,
        &question,
        first,
        "the first host",
        "nothing was sent",
    )?;
    ledger_os::on_interrupt(stop).context("taking Ctrl-C to end the capture")?;
    let started = Instant::now();
    let recorder = run(args, &program, Recorder::new(approved), stop, ready)?;
    let report = recorder.report();
    let file = recorder.file()?;
    // What is written is what the ledger reads, or nothing is written.
    let captured = Session::from_capture(&file).map_err(|why| {
        anyhow::anyhow!("the capture does not read back: {why}; nothing was written")
    })?;
    // A session can hold cookies and tokens, so the file is the owner's alone, and whole or absent.
    ledger_os::write_once(&args.out, &file)
        .with_context(|| format!("writing {}", args.out.display()))?;
    let header = captured.session.header();
    let blocked = match header.blocked.len() {
        0 => "none".to_owned(),
        _ => format!(
            "{}; nothing was sent to them. To include one, add `--host` for it and capture again",
            list(&header.blocked)
        ),
    };
    Ok(format!(
        "wrote {}: {} exchanges, {} scripts and {} WebAssembly modules in {:.0?}{report}\n\
         blocked hosts: {blocked}\n\
         give it to the agent as `session` evidence",
        args.out.display(),
        captured.session.exchanges().len(),
        captured.session.scripts().len(),
        captured.session.modules().len(),
        started.elapsed(),
    ))
}

/// Runs mitmproxy until `stop` is set or it ends, and returns what it reported.
fn run(
    args: &Args,
    program: &Path,
    recorder: Recorder,
    stop: &AtomicBool,
    ready: impl FnOnce(&Ready) + Send + 'static,
) -> anyhow::Result<Recorder> {
    // The addon, and mitmproxy's state unless the person keeps it, live and go with this.
    let work = ledger_os::private_temp_dir().context("making a directory for mitmproxy")?;
    let addon = work.path().join("capture.py");
    ledger_os::write_once(&addon, ADDON.as_bytes()).context("writing mitmproxy's addon")?;
    let state = match &args.state {
        Some(state) => {
            ledger_os::create_private_dir(state)
                .with_context(|| format!("making {}", state.display()))?;
            state.clone()
        }
        None => work.path().to_owned(),
    };
    let reach = serde_json::to_string(&reach(&recorder.approved))?;
    let path = |name: &str, path: &Path| {
        let mut option = OsString::from(name);
        option.push(path);
        option
    };
    let mut set = vec![
        path("confdir=", &state),
        format!("listen_host={}", args.listen.ip()).into(),
        format!("listen_port={}", args.listen.port()).into(),
        format!("ledger_reach={reach}").into(),
        // A body over this is passed on as it comes and never held.
        format!("stream_large_bodies={MAX_BODY}").into(),
    ];
    if let Some(ca) = &args.server_ca {
        let ca = ledger_os::absolute(ca).with_context(|| format!("reading {}", ca.display()))?;
        set.push(path("ssl_verify_upstream_trusted_ca=", &ca));
    }
    let mut command = Command::new(program);
    // Nothing of the person's environment reaches it: no proxy of theirs, no key log file.
    command.env_clear().arg("-s").arg(&addon);
    for option in set {
        command.arg("--set").arg(option);
    }
    let child = (command.stdin(Stdio::piped()).stdout(Stdio::piped()))
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("starting mitmproxy at {}", program.display()))?;
    let mut process = Process(child);
    let stdin = process.0.stdin.take().context("mitmproxy's input")?;
    let stdout = process.0.stdout.take().context("mitmproxy's output")?;
    let authority = state.join("mitmproxy-ca-cert.pem");
    let ready = move |listening| {
        ready(&Ready {
            listening,
            authority,
        });
    };
    let reader = std::thread::spawn(move || record(stdout, recorder, ready));
    while !stop.load(Ordering::SeqCst) && process.0.try_wait()?.is_none() {
        std::thread::sleep(TICK);
    }
    // Its end of the input closing is what tells mitmproxy to stop.
    drop(stdin);
    let asked = Instant::now();
    while process.0.try_wait()?.is_none() && asked.elapsed() < STOP_LIMIT {
        std::thread::sleep(TICK);
    }
    drop(process);
    (reader.join()).map_err(|_| anyhow::anyhow!("reading mitmproxy failed"))
}

/// What the addon says, one line each.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Said {
    Ready {
        version: String,
        listening: (IpAddr, u16),
    },
    /// A connection to this address was refused before it was opened.
    Blocked { host: String, port: u16 },
    /// One request, sent at `at` seconds on the clock, and its response if it had one.
    Exchange { at: f64, exchange: HttpExchange },
}

/// Reads what mitmproxy says until it ends. `ready` is told where it listens.
fn record(out: impl Read, mut recorder: Recorder, ready: impl FnOnce(SocketAddr)) -> Recorder {
    let mut out = BufReader::new(out);
    let mut ready = Some(ready);
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut out)
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut line)
        {
            Ok(0) | Err(_) => return recorder,
            Ok(_) if line.len() == MAX_LINE && !line.ends_with(b"\n") => {
                recorder.unread += 1;
                if out.skip_until(b'\n').is_err() {
                    return recorder;
                }
                continue;
            }
            Ok(_) => {}
        }
        match serde_json::from_slice(&line) {
            Ok(Said::Ready { version, listening }) => {
                recorder.tool = Some(ToolRef {
                    id: "mitmproxy".into(),
                    version,
                });
                if let Some(ready) = ready.take() {
                    ready(SocketAddr::from(listening));
                }
            }
            Ok(Said::Blocked { host, port }) => {
                recorder.blocked.insert(written(&host, port));
            }
            Ok(Said::Exchange { at, exchange }) => {
                if recorder.keep(at, exchange).is_err() {
                    recorder.unread += 1;
                }
            }
            Err(_) => recorder.unread += 1,
        }
    }
}

/// The bytes `value` takes in the file, with room for the `at` it gets at the end.
fn size(value: &impl serde::Serialize) -> anyhow::Result<usize> {
    Ok(serde_json::to_vec(value)?.len() + AT)
}

/// The addresses mitmproxy may connect to: those the approved hosts cover, as the
/// browser's resolver lets through.
fn reach(approved: &BTreeSet<String>) -> Vec<(String, u16)> {
    let pairs = approved.iter().flat_map(|host| covered(host));
    // mitmproxy names an IPv6 address without its brackets.
    let bare = |name: &str| {
        name.trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned()
    };
    pairs.map(|(name, port)| (bare(name), port)).collect()
}

/// A host as an address writes it: brackets around an IPv6 address, and no port when
/// it is 80 or 443.
fn written(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match port {
        80 | 443 => host,
        _ => format!("{host}:{port}"),
    }
}

/// Where a script says its source map is: its `SourceMap` header, or else its last
/// `//# sourceMappingURL=` comment, as the browser reads them.
fn source_map(headers: &[Header], source: &str) -> Option<SourceMap> {
    const MARK: &str = "sourceMappingURL=";
    let header = (headers.iter())
        .find(|h| {
            ["sourcemap", "x-sourcemap"]
                .iter()
                .any(|n| h.name.eq_ignore_ascii_case(n))
        })
        .map(|h| h.value.trim());
    let comment = || {
        let (at, _) = (source.rmatch_indices(MARK))
            .find(|(at, _)| ["//# ", "//@ "].iter().any(|c| source[..*at].ends_with(c)))?;
        source[at + MARK.len()..].split_whitespace().next()
    };
    let map = header.or_else(comment).filter(|map| !map.is_empty())?;
    Some(if map.starts_with("data:") {
        SourceMap::Inline
    } else {
        SourceMap::At(map.to_owned())
    })
}

/// Everything mitmproxy reported, kept until the capture ends.
struct Recorder {
    approved: BTreeSet<String>,
    /// mitmproxy and its version, once it listens.
    tool: Option<ToolRef>,
    blocked: BTreeSet<String>,
    /// Each exchange with when it was sent, in seconds on the clock.
    exchanges: Vec<(f64, Sent<HttpExchange>)>,
    scripts: BTreeSet<Script<String>>,
    modules: BTreeSet<Module<String>>,
    /// Bytes of the file and of its record held so far, and the most each may hold.
    held: (usize, usize),
    budget: (usize, usize),
    /// Exchanges not kept because the capture was at its size limit.
    left_out: usize,
    /// Lines from mitmproxy that did not read.
    unread: usize,
}

impl Recorder {
    const fn new(approved: BTreeSet<String>) -> Self {
        Self {
            approved,
            tool: None,
            blocked: BTreeSet::new(),
            exchanges: Vec::new(),
            scripts: BTreeSet::new(),
            modules: BTreeSet::new(),
            held: (0, 0),
            budget: (BUDGET, Session::MAX / 4 * 3),
            left_out: 0,
            unread: 0,
        }
    }

    /// Keeps an exchange on an approved host, with the script or the WebAssembly module
    /// it fetched, if any, when both fit.
    fn keep(&mut self, at: f64, exchange: HttpExchange) -> anyhow::Result<()> {
        let url = exchange.request.url.clone();
        let (host, _) = ledger_core::url_host_and_path(&url);
        // What mitmproxy answered itself, such as its certificate page, or refused.
        if !self.approved.contains(&host.to_ascii_lowercase()) {
            return Ok(());
        }
        let Ok(page) = Address::new(url) else {
            return Ok(());
        };
        let script = (exchange.response.as_ref()).and_then(|response| {
            let media = ledger_core::media_type(response)?;
            let Some(Body::Text(source)) = &response.body else {
                return None;
            };
            JAVASCRIPT.contains(&media.as_str()).then(|| Script {
                address: page.clone(),
                source: source.clone(),
                source_map: source_map(&response.headers, source),
            })
        });
        // A proxy sees a module fetched, not compiled: one served as WebAssembly is kept.
        let module = (exchange.response.as_ref()).and_then(|response| {
            let media = ledger_core::media_type(response)?;
            match &response.body {
                Some(Body::Base64(bytes)) if media == "application/wasm" => Some(Module {
                    address: page.clone(),
                    bytes: bytes.clone(),
                }),
                _ => None,
            }
        });
        // A proxy sees no page: each request is for itself, as a page's own is.
        let sent = Sent {
            exchange,
            at: 0,
            page,
            stack: Vec::new(),
        };
        let mut held = (size(&sent)?, size(&sent.page)? + ENTRY);
        if let Some(script) = &script {
            held.0 += size(script)?;
            held.1 += size(&script.address)? + size(&script.source_map)? + ENTRY;
        }
        if let Some(module) = &module {
            held.0 += size(module)?;
            held.1 += size(&module.address)? + ENTRY;
        }
        if self.held.0 + held.0 > self.budget.0 || self.held.1 + held.1 > self.budget.1 {
            self.left_out += 1;
            return Ok(());
        }
        self.held = (self.held.0 + held.0, self.held.1 + held.1);
        self.exchanges.push((at, sent));
        self.scripts.extend(script);
        self.modules.extend(module);
        Ok(())
    }

    fn report(&self) -> String {
        let left_out = (self.left_out > 0).then(|| {
            let n = self.left_out;
            format!("; {n} exchanges left out, the capture being at its size limit")
        });
        let unread = (self.unread > 0)
            .then(|| format!("; {} lines from mitmproxy did not read", self.unread));
        left_out.into_iter().chain(unread).collect()
    }

    /// The capture file: the session line, every exchange in the order it was sent,
    /// then every script and every module.
    fn file(self) -> anyhow::Result<Vec<u8>> {
        let Some(tool) = self.tool else {
            bail!(
                "mitmproxy ended before it listened, for the reason it gave above; nothing was written"
            );
        };
        let mut exchanges = self.exchanges;
        exchanges.sort_by(|a, b| a.0.total_cmp(&b.0));
        let first = exchanges.first().map_or(0.0, |(at, _)| *at);
        let header = session::Header {
            tool,
            approved: self.approved,
            blocked: self.blocked,
            // A proxy sees the traffic, not the code that sent it.
            no_stacks: true,
        };
        let exchanges = exchanges.into_iter().map(|(at, mut sent)| {
            let since = Duration::try_from_secs_f64(at - first).unwrap_or_default();
            sent.at = u64::try_from(since.as_millis()).unwrap_or(u64::MAX);
            CaptureLine::Exchange(sent)
        });
        let lines = std::iter::once(CaptureLine::Session(header))
            .chain(exchanges)
            .chain(self.scripts.into_iter().map(CaptureLine::Script))
            .chain(self.modules.into_iter().map(CaptureLine::Module));
        let mut file = Vec::new();
        for line in lines {
            serde_json::to_writer(&mut file, &line)?;
            file.push(b'\n');
        }
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ledger_core::EvidenceId;
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Mutex, mpsc};

    type Never = fn(&str) -> std::io::Result<String>;

    fn refusal(result: anyhow::Result<String>) -> String {
        result.map_or_else(|e| format!("{e:#}"), |ok| format!("NOT REFUSED: {ok}"))
    }

    fn args(hosts: &[&str], out: PathBuf) -> Args {
        Args {
            hosts: hosts.iter().map(|&host| host.to_owned()).collect(),
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            state: None,
            server_ca: None,
            out,
        }
    }

    #[test]
    fn nobody_at_a_terminal_and_a_wrong_answer_start_no_proxy() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let shop = args(&["shop.example"], dir.path().join("shop.session"));
        let ending = Arc::default();
        // Were mitmproxy started, the refusal would be that it is not there.
        let nowhere = || Some(OsString::from("/no/such/mitmdump"));
        let with = |args: &Args, answer: Option<Never>, program| {
            refusal(capture(args, answer, program, &ending, |_| {}))
        };
        assert_eq!(
            with(&shop, None, nowhere()),
            "a live capture is taken by a person at a terminal, and this is not one; nothing was sent"
        );
        let yes: Never = |_| Ok("yes\n".into());
        assert_eq!(
            with(&shop, Some(yes), nowhere()),
            "that is not the first host; nothing was sent"
        );
        let right: Never = |_| Ok("shop.example\n".into());
        let started = with(&shop, Some(right), nowhere());
        assert!(
            started.starts_with("starting mitmproxy at /no/such/mitmdump"),
            "{started}"
        );
        assert!(!shop.out.exists());
        // What can be checked before the question is, and nothing is asked then.
        let on_path = with(&shop, None, Some("mitmdump".into()));
        assert!(on_path.contains("absolute path"), "{on_path}");
        let state = dir.path().join("state");
        std::fs::create_dir(&state)?;
        std::fs::write(state.join("config.yaml"), "ssl_insecure: true\n")?;
        let settings = Args {
            state: Some(state),
            ..args(&["shop.example"], dir.path().join("b.session"))
        };
        let refused = with(&settings, None, nowhere());
        assert!(refused.contains("settings of its own"), "{refused}");
        std::fs::write(&shop.out, "")?;
        assert!(with(&shop, None, nowhere()).contains("exists already"));
        Ok(())
    }

    #[test]
    fn only_an_approved_host_s_addresses_are_reached() {
        let approved = ["shop.example", "127.0.0.1:8080", "[::1]:8443", "[::1]"];
        let approved: BTreeSet<String> = approved.iter().map(|&h| h.to_owned()).collect();
        let pairs = |list: &[(&str, u16)]| -> Vec<(String, u16)> {
            list.iter().map(|&(h, p)| (h.to_owned(), p)).collect()
        };
        assert_eq!(
            reach(&approved),
            pairs(&[
                ("127.0.0.1", 8080),
                ("::1", 80),
                ("::1", 443),
                ("::1", 8443),
                ("shop.example", 80),
                ("shop.example", 443),
            ])
        );
        // A refused address is listed as `--host` takes it.
        assert_eq!(written("tracker.example", 443), "tracker.example");
        assert_eq!(written("tracker.example", 80), "tracker.example");
        assert_eq!(written("127.0.0.1", 9000), "127.0.0.1:9000");
        assert_eq!(written("::1", 9000), "[::1]:9000");
    }

    #[test]
    fn a_script_says_where_its_source_map_is() {
        let header = |name: &str, value: &str| Header {
            name: name.into(),
            value: value.into(),
        };
        let at = |map: &str| Some(SourceMap::At(map.into()));
        let source = "f();\n//# sourceMappingURL=old.map\ng();\n//# sourceMappingURL=app.js.map\n";
        assert_eq!(source_map(&[], source), at("app.js.map"));
        let named = [header("SourceMap", "/maps/app.map")];
        assert_eq!(source_map(&named, source), at("/maps/app.map"));
        let inline = "f();\n//@ sourceMappingURL=data:application/json;base64,e30=";
        assert_eq!(source_map(&[], inline), Some(SourceMap::Inline));
        assert_eq!(source_map(&[], "let a = 'sourceMappingURL=x.map';"), None);
        assert_eq!(source_map(&[], "f();"), None);
    }

    fn script(url: &str, source: &str) -> anyhow::Result<HttpExchange> {
        Ok(serde_json::from_value(serde_json::json!({
            "request": {"method": "GET", "url": url},
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "text/javascript; charset=utf-8"}],
                "body": {"text": source},
            },
        }))?)
    }

    #[test]
    fn a_capture_keeps_what_fits_and_still_reads() -> anyhow::Result<()> {
        let mut recorder = Recorder::new(BTreeSet::from(["shop.example".to_owned()]));
        recorder.tool = Some(ToolRef {
            id: "mitmproxy".into(),
            version: "1".into(),
        });
        let source = "x".repeat(400);
        let one = size(&script("https://shop.example/a.js", &source)?)?;
        // Room for two exchanges with their scripts, not for three.
        recorder.budget = (5 * one, usize::MAX);
        recorder.keep(3.0, script("https://shop.example/c.js", &source)?)?;
        recorder.keep(1.0, script("https://shop.example/a.js", &source)?)?;
        recorder.keep(2.0, script("https://shop.example/b.js", &source)?)?;
        // Not the site's: mitmproxy's own page, or a request it refused.
        recorder.keep(0.5, script("http://mitm.it/", "x")?)?;
        assert!(recorder.report().contains("1 exchanges left out"));
        let file = recorder.file()?;
        assert!(file.len() <= 5 * one, "{} > {}", file.len(), 5 * one);
        let captured = Session::from_capture(&file).map_err(anyhow::Error::msg)?;
        let at: Vec<u64> = (captured.session.exchanges().iter())
            .map(|s| s.at)
            .collect();
        assert_eq!(at, [0, 2000]);
        assert_eq!(captured.session.scripts().len(), 2);
        Ok(())
    }

    #[test]
    fn a_response_served_as_webassembly_is_kept_as_a_module_of_the_session() -> anyhow::Result<()> {
        let mut recorder = Recorder::new(BTreeSet::from(["shop.example".to_owned()]));
        recorder.tool = Some(ToolRef {
            id: "mitmproxy".into(),
            version: "1".into(),
        });
        let served = |url: &str, kind: &str| -> anyhow::Result<HttpExchange> {
            Ok(serde_json::from_value(serde_json::json!({
                "request": {"method": "GET", "url": url},
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": kind}],
                    "body": {"base64": "AGFzbQEAAAA="},
                },
            }))?)
        };
        let at = "https://shop.example/pricing.wasm";
        recorder.keep(1.0, served(at, "application/wasm")?)?;
        // The same bytes served as anything else are no module.
        recorder.keep(
            2.0,
            served("https://shop.example/blob", "application/octet-stream")?,
        )?;
        let captured = Session::from_capture(&recorder.file()?).map_err(anyhow::Error::msg)?;
        let modules: Vec<(&str, &EvidenceId)> = (captured.session.modules().iter())
            .map(|m| (m.address.as_str(), &m.bytes))
            .collect();
        assert_eq!(modules, [(at, &EvidenceId::of(b"\0asm\x01\0\0\0"))]);
        assert_eq!(captured.session.exchanges().len(), 2);
        Ok(())
    }

    #[test]
    fn what_mitmproxy_says_is_read_line_by_line_within_a_limit() {
        let exchange = r#"{"exchange": {"at": 5.0, "exchange": {"request": {"method": "GET", "url": "https://shop.example/"}, "response": null}}}"#;
        let mut said = br#"{"ready": {"version": "12.3.1", "listening": ["::1", 8080]}}"#.to_vec();
        said.push(b'\n');
        said.extend(std::iter::repeat_n(b' ', MAX_LINE));
        said.extend(br#"{"blocked": {"host": "hidden.example", "port": 443}}"#);
        said.extend(b"\nnot json\n");
        said.extend(br#"{"blocked": {"host": "::1", "port": 9000}}"#);
        said.push(b'\n');
        said.extend(exchange.as_bytes());
        let mut listening = None;
        let recorder = record(
            said.as_slice(),
            Recorder::new(BTreeSet::from(["shop.example".to_owned()])),
            |at| listening = Some(at),
        );
        assert_eq!(
            listening,
            Some(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 8080)))
        );
        // The line over the limit is passed over whole, the one that is not JSON too.
        assert_eq!(recorder.unread, 2);
        assert_eq!(recorder.blocked, BTreeSet::from(["[::1]:9000".to_owned()]));
        assert_eq!(recorder.exchanges.len(), 1);
        assert!(recorder.file().is_ok());
    }

    /// A site on a loopback port that answers each path from a table, and keeps every
    /// request line and body it was sent and counts every connection made to it.
    struct Site {
        port: u16,
        connections: Arc<AtomicUsize>,
        asked: Arc<Mutex<Vec<(String, String)>>>,
    }

    /// A path, the headers it is answered with, and its body.
    type Page = (&'static str, &'static str, &'static [u8]);

    fn serve(pages: &[Page]) -> std::io::Result<Site> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let site = Site {
            port: listener.local_addr()?.port(),
            connections: Arc::default(),
            asked: Arc::default(),
        };
        let (connections, asked) = (Arc::clone(&site.connections), Arc::clone(&site.asked));
        let pages = pages.to_vec();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                connections.fetch_add(1, Ordering::SeqCst);
                let (pages, asked) = (pages.clone(), Arc::clone(&asked));
                std::thread::spawn(move || answer(&stream, &pages, &asked));
            }
        });
        Ok(site)
    }

    fn answer(
        stream: &TcpStream,
        pages: &[Page],
        asked: &Mutex<Vec<(String, String)>>,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream);
        let (mut line, mut header, mut length) = (String::new(), String::new(), 0);
        reader.read_line(&mut line)?;
        // The rest of the head ends at an empty line.
        while reader.read_line(&mut header)? > 2 {
            if let Some((name, value)) = header.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap_or(0);
            }
            header.clear();
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        let path = line.split_whitespace().nth(1).unwrap_or_default();
        let found = pages.iter().find(|(at, ..)| *at == path);
        let none: Page = ("", "content-type: text/plain", b"");
        let (status, (_, headers, page)) =
            found.map_or(("404 Not Found", none), |p| ("200 OK", *p));
        let body = String::from_utf8_lossy(&body).into_owned();
        if let Ok(mut asked) = asked.lock() {
            asked.push((line.trim().to_owned(), body));
        }
        write!(
            &mut &*stream,
            "HTTP/1.1 {status}\r\n{headers}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            page.len()
        )?;
        (&mut &*stream).write_all(page)
    }

    /// A program the flake's shell names, by its variable.
    fn from_flake(var: &str) -> anyhow::Result<OsString> {
        std::env::var_os(var)
            .with_context(|| format!("`{var}` is not set: run the tests inside `nix develop`"))
    }

    /// A second mitmproxy in front of a site, speaking TLS for it with a certificate
    /// authority of its own. Stopped when dropped.
    struct Front {
        port: u16,
        authority: PathBuf,
        _process: Process,
        _state: tempfile::TempDir,
    }

    fn front(mitmdump: &OsString, site: u16) -> anyhow::Result<Front> {
        let state = tempfile::tempdir()?;
        let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
        let mode = format!("reverse:http://127.0.0.1:{site}@127.0.0.1:{port}");
        let mut confdir = OsString::from("confdir=");
        confdir.push(state.path());
        let child = Command::new(mitmdump)
            .env_clear()
            .args(["--mode", &mode, "--set"])
            .arg(confdir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?;
        let process = Process(child);
        let authority = state.path().join("mitmproxy-ca-cert.pem");
        let started = Instant::now();
        while !(authority.exists() && TcpStream::connect(("127.0.0.1", port)).is_ok()) {
            ensure!(
                started.elapsed() < Duration::from_secs(30),
                "the front did not start"
            );
            std::thread::sleep(TICK);
        }
        Ok(Front {
            port,
            authority,
            _process: process,
            _state: state,
        })
    }

    /// curl through the proxy, trusting `authority`: the response's status, then the
    /// status of the CONNECT it sent first (`000` for none).
    fn curl(proxy: SocketAddr, authority: &Path, args: &[&str]) -> anyhow::Result<String> {
        let output = Command::new(from_flake("LEDGER_TEST_CURL")?)
            .args([
                "-sS",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code} %{http_connect}",
            ])
            .args(["--max-time", "30", "--proxy", &format!("http://{proxy}")])
            .arg("--cacert")
            .arg(authority)
            .args(args)
            .output()?;
        Ok(String::from_utf8(output.stdout)?)
    }

    /// The page's script, as the site serves it.
    const APP: &str = "fetch('/api/items');\n//# sourceMappingURL=app.js.map\n";
    /// `{"items": []}`, gzipped.
    const GZIP: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xab\x56\xca\x2c\x49\xcd\x2d\x56\xb2\x52\x88\x8e\xad\x05\x00\x47\xb2\x6d\xb2\x0d\x00\x00\x00";
    /// 27 bytes of brotli that decode to 9 MiB of zeros, more than a body may be.
    const BOMB: &[u8] = b"\xcb\xff\xff\x3f\xf8\x27\x00\xe2\xb1\x40\x20\xf7\xfe\xaf\xfe\xff\x1f\xff\x04\x40\x1c\x16\x01\xe8\xde\x3f\x00";
    const PAGES: [Page; 6] = [
        (
            "/",
            "content-type: text/html",
            b"<script src=/app.js></script>",
        ),
        ("/app.js", "content-type: text/javascript", APP.as_bytes()),
        (
            "/api/items",
            "content-type: application/json",
            br#"{"items": []}"#,
        ),
        (
            "/items.gz",
            "content-type: application/json\r\ncontent-encoding: gzip",
            GZIP,
        ),
        (
            "/zeros",
            "content-type: application/octet-stream\r\ncontent-encoding: br",
            BOMB,
        ),
        ("/logo.gif", "content-type: image/gif", b"GIF89a\x01\x00"),
    ];

    /// Starts a capture on a thread of its own, answered as a person would, and returns
    /// where the proxy listens, the authority a client trusts, and what ends the capture
    /// as Ctrl-C does.
    fn start(
        args: Args,
        mitmdump: OsString,
    ) -> anyhow::Result<(SocketAddr, PathBuf, impl FnOnce() -> anyhow::Result<String>)> {
        let first = format!("{}\n", args.hosts[0]);
        let ending = Arc::new(AtomicBool::new(false));
        let (tell, ready) = mpsc::channel();
        let (finish, done) = mpsc::channel();
        let flag = Arc::clone(&ending);
        std::thread::spawn(move || {
            let answer = Some(move |_: &str| Ok(first));
            let ready = move |ready: &Ready| {
                let _ = tell.send((ready.listening, ready.authority.clone()));
            };
            let _ = finish.send(capture(&args, answer, Some(mitmdump), &flag, ready));
        });
        let (proxy, authority) = ready.recv_timeout(Duration::from_secs(60))?;
        let end = move || {
            ending.store(true, Ordering::SeqCst);
            // mitmproxy stops when asked, well before it would be killed.
            done.recv_timeout(STOP_LIMIT / 2)?
        };
        Ok((proxy, authority, end))
    }

    #[test]
    fn a_proxy_capture_keeps_what_a_client_sent_and_reaches_no_other_host() -> anyhow::Result<()> {
        let mitmdump = from_flake(MITMPROXY)?;
        let site = serve(&PAGES)?;
        let elsewhere = serve(&[("/pixel", "content-type: image/gif", b"")])?;
        let front = front(&mitmdump, site.port)?;
        let shop = format!("127.0.0.1:{}", site.port);
        let secure = format!("localhost:{}", front.port);
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("shop.session");
        let args = Args {
            server_ca: Some(front.authority.clone()),
            ..args(&[&shop, &secure], out.clone())
        };
        let (proxy, authority, end) = start(args, mitmdump)?;
        let sent = |args: &[&str]| curl(proxy, &authority, args);
        let plain = |path: &str| format!("http://{shop}{path}");
        let (script, api) = (
            format!("https://{secure}/app.js"),
            format!("https://{secure}/api/items"),
        );
        assert_eq!(sent(&[&plain("/")])?, "200 000");
        assert_eq!(sent(&[&script])?, "200 200");
        let post = [
            "-H",
            "content-type: application/json",
            "-d",
            r#"{"q": 1}"#,
            &api,
        ];
        assert_eq!(sent(&post)?, "200 200");
        for path in ["/items.gz", "/zeros", "/logo.gif"] {
            assert_eq!(sent(&[&plain(path)])?, "200 000", "{path}");
        }
        // Nobody approved these: one by its address, one by a name for it.
        let other = format!("127.0.0.1:{}", elsewhere.port);
        let named = format!("localhost:{}", elsewhere.port);
        assert_eq!(sent(&[&format!("http://{other}/pixel")])?, "502 000");
        assert_eq!(sent(&[&format!("https://{named}/pixel")])?, "000 502");
        let told = end()?;

        let captured = Session::from_capture(&std::fs::read(&out)?).map_err(anyhow::Error::msg)?;
        let session = &captured.session;
        let by_id: BTreeMap<EvidenceId, HttpExchange> = (captured.exchanges.iter())
            .map(|bytes| Ok((EvidenceId::of(bytes), serde_json::from_slice(bytes)?)))
            .collect::<anyhow::Result<_>>()?;
        let got: Vec<(String, Option<Body>)> = (session.exchanges().iter())
            .map(|sent| &by_id[&sent.exchange])
            .map(|e| {
                let body = e.response.as_ref().and_then(|r| r.body.clone());
                (format!("{} {}", e.request.method, e.request.url), body)
            })
            .collect();
        let text = |text: &str| Some(Body::Text(text.into()));
        let items = text(r#"{"items": []}"#);
        // Decoded as the client reads it; not kept when that is over the limit; base64
        // when it is not text.
        let gif = Some(Body::Base64("R0lGODlhAQA=".into()));
        let want = [
            (
                format!("GET {}", plain("/")),
                text("<script src=/app.js></script>"),
            ),
            (format!("GET {script}"), text(APP)),
            (format!("POST {api}"), items.clone()),
            (format!("GET {}", plain("/items.gz")), items),
            (format!("GET {}", plain("/zeros")), None),
            (format!("GET {}", plain("/logo.gif")), gif),
        ];
        assert_eq!(got, want);
        let posted = &by_id[&session.exchanges()[2].exchange].request.body;
        assert_eq!(posted, &text(r#"{"q": 1}"#));
        let asked = (site.asked.lock()).map_or_else(|_| Vec::new(), |asked| asked.clone());
        let line = ("POST /api/items HTTP/1.1".into(), r#"{"q": 1}"#.into());
        assert!(asked.contains(&line), "{asked:?}");
        // The session says it records no stacks, so no request reads as the page's own.
        assert!(session.header().no_stacks);

        let parsed: Vec<&Script> = session.scripts().iter().collect();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].address.as_str(), script);
        let map = Some(SourceMap::At("app.js.map".into()));
        assert_eq!(parsed[0].source_map, map);
        let source = (captured.sources.iter()).find(|s| EvidenceId::of(s) == parsed[0].source);
        assert_eq!(source.map(Vec::as_slice), Some(APP.as_bytes()));

        let header = session.header();
        let tool = &header.tool;
        assert!(tool.id == "mitmproxy" && tool.version.starts_with(|c: char| c.is_ascii_digit()));
        assert_eq!(
            header.blocked,
            BTreeSet::from([other.clone(), named.clone()])
        );
        assert!(
            told.contains(&format!("blocked hosts: {other}, {named};")),
            "{told}"
        );
        let contacted = elsewhere.connections.load(Ordering::SeqCst);
        assert_eq!(contacted, 0, "a host that was not approved was contacted");
        // Its certificate authority went with it.
        assert!(!authority.exists());
        Ok(())
    }
}
