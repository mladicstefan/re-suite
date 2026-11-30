//! A browser session on hosts a person approves: Chromium loads the pages, every
//! request to another host is refused before it is sent, and what the pages sent and
//! parsed is written as a capture file the ledger takes as `session` evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context as _, ensure};
use ledger_core::session::{
    self, Address, CaptureLine, Direction, Frame, Message, Module, Script, Sent, Socket, SourceMap,
};
use ledger_core::{Body, Header, HttpExchange, HttpRequest, HttpResponse, Session, ToolRef};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::browser::{Browser, Incoming, Received};

/// The variable that holds Chromium's absolute path. The flake's shell sets it.
pub const CHROMIUM: &str = "LEDGER_TOOL_CHROMIUM";
/// How long one read of the browser waits before the tool looks at the clock.
const TICK: Duration = Duration::from_millis(100);
/// A page has settled once it has loaded and nothing has happened for this long.
const QUIET: Duration = Duration::from_millis(500);
/// Longest one address may take to settle; what it sent by then is kept.
const PAGE_LIMIT: Duration = Duration::from_secs(30);
/// Longest the browser may take to answer a command the tool waits for.
const ANSWER_LIMIT: Duration = Duration::from_secs(30);
/// The largest request or response body kept. The browser keeps none larger.
pub(crate) const MAX_BODY: usize = 8 << 20;
/// Calls kept per stack, counted from the innermost.
const MAX_FRAMES: usize = session::MAX_STACK;
/// Bodies and sources stop being read once this much is held, so the file stays
/// under what the ledger reads.
pub(crate) const BUDGET: usize = Session::MAX_CAPTURE / 4 * 3;

#[derive(clap::Args)]
pub struct Args {
    /// A host you approve, as an address writes it: `example.com`, or `127.0.0.1:8080`
    /// with its port. Give one for each host; a request to any other is refused.
    #[arg(long = "host", required = true, value_parser = host)]
    pub hosts: Vec<String>,
    /// Open a window and use the site yourself; the capture ends when you close it.
    /// Without it, each address is loaded until the page settles.
    #[arg(long)]
    pub headed: bool,
    /// The file to write. It must not exist yet.
    pub out: PathBuf,
    /// The addresses to load, each on a host you approve.
    #[arg(required = true)]
    pub addresses: Vec<String>,
}

pub(crate) fn host(text: &str) -> Result<String, String> {
    let host = text.to_ascii_lowercase();
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b".-:[]".contains(&b);
    if host.is_empty() || !host.bytes().all(allowed) {
        return Err(format!(
            "`{text}` is not a host: write `example.com`, or `127.0.0.1:8080` with a port"
        ));
    }
    Ok(host)
}

/// Captures the session on the hosts `--host` approves, once `tell` has told the person
/// what is about to happen, and returns what to tell them after. `tell` is `None` when
/// nobody is at a terminal.
///
/// # Errors
/// An address is on a host not approved, the file exists, nobody is at a terminal,
/// the browser fails, or what it recorded does not read back.
pub fn capture(
    args: &Args,
    tell: Option<impl FnOnce(&str) -> std::io::Result<()>>,
    chromium: Option<OsString>,
) -> anyhow::Result<String> {
    let approved: BTreeSet<String> = args.hosts.iter().cloned().collect();
    for address in &args.addresses {
        let (host, _) = ledger_core::url_host_and_path(address);
        ensure!(
            address.starts_with("http://") || address.starts_with("https://"),
            "`{address}` is not an http or https address"
        );
        ensure!(
            approved.contains(&host.to_ascii_lowercase()),
            "`{address}` is on {host}, which you have not approved: add `--host {host}`"
        );
    }
    ensure!(
        !args.out.exists(),
        "{} exists already; a capture is never overwritten",
        args.out.display()
    );
    // Without a display Chromium still starts, with no window anyone could close.
    ensure!(
        !args.headed || ledger_os::has_display(|name| std::env::var_os(name)),
        "`--headed` opens a window and this shell has no display, as one reached over SSH \
         has none: run it at the machine's own desktop, or leave `--headed` out to load \
         each address without a window; nothing was sent"
    );
    let program = (chromium.map(PathBuf::from).filter(|path| path.is_absolute()))
        .with_context(|| format!("`{CHROMIUM}` does not hold Chromium's absolute path; run this inside the flake's shell (`nix develop`)"))?;
    let window = if args.headed {
        " in a window for you to use; the capture ends when you close it"
    } else {
        ""
    };
    let notice = format!(
        "About to start Chromium{window} and load {}.\n\
         Requests go to {} and nowhere else; one to any other host is refused and listed.",
        args.addresses.join(", "),
        list(&approved),
    );
    crate::notify(tell, &notice, "nothing was sent")?;
    let started = Instant::now();
    let mut browser = Browser::start(&program, &approved, args.headed, TICK)?;
    let mut recorder = Recorder::new(approved);
    let tool = recorder.version(&mut browser)?;
    let unsettled = if args.headed {
        recorder.headed(&mut browser, &args.addresses)?
    } else {
        recorder.headless(&mut browser, &args.addresses)?
    };
    drop(browser);
    let report = recorder.report();
    let file = recorder.file(tool)?;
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
        "wrote {}: {} exchanges, {} scripts, {} sockets and {} WebAssembly modules in {:.0?}{unsettled}{report}\n\
         blocked hosts: {blocked}\n\
         give it to the agent as `session` evidence",
        args.out.display(),
        captured.session.exchanges().len(),
        captured.session.scripts().len(),
        captured.session.sockets().len(),
        captured.session.modules().len(),
        started.elapsed(),
    ))
}

pub(crate) fn list(hosts: &BTreeSet<String>) -> String {
    hosts.iter().cloned().collect::<Vec<_>>().join(", ")
}

/// One request as the browser reported it, hop by hop through its redirects.
#[derive(Default)]
struct Request {
    /// The session that reported it, which is asked for its body.
    session: String,
    hops: Vec<Hop>,
    /// Headers as they went out, one list per hop.
    wire_requests: Vec<Vec<Header>>,
    /// Status and headers as they came in, one per hop that was answered.
    wire_responses: Vec<(u16, Vec<Header>)>,
    /// The body of the last hop's response.
    body: Option<Body>,
    done: bool,
}

struct Hop {
    /// When it was sent, in seconds on the browser's clock.
    at: f64,
    page: Address,
    stack: Vec<Frame>,
    request: HttpRequest,
    response: Option<HttpResponse>,
}

/// A WebSocket on an approved host, as the browser reported it.
struct Opening {
    address: String,
    page: Option<Address>,
    /// When it started to open, in seconds on the browser's clock; `None` until then.
    opened: Option<f64>,
    messages: Vec<Message>,
    /// Bytes its messages take as stored.
    bytes: usize,
    dropped: u64,
}

/// What the reply to a command fills in.
enum Pending {
    /// A command the tool waits on.
    Answer,
    Body(String),
    Source(Address, Option<SourceMap>),
    /// A WebAssembly module's bytes.
    Module(Address),
    /// The page's requests are held for approval from now on.
    Fence(String),
    /// Another command that readies a page. Chromium carries a tab's settings over to
    /// the process a navigation starts only once the tab has answered: a page opened
    /// sooner loads with some of its events never reported.
    Setup(String),
}

/// Everything the browser reported, kept until the session ends.
struct Recorder {
    approved: BTreeSet<String>,
    blocked: BTreeSet<String>,
    requests: BTreeMap<String, Request>,
    scripts: BTreeSet<Script<String>>,
    modules: BTreeSet<Module<String>>,
    pending: BTreeMap<u64, Pending>,
    answers: BTreeMap<u64, Option<Value>>,
    /// When the browser last said anything.
    last: Instant,
    /// Pages by target, each with its session.
    pages: BTreeMap<String, String>,
    fenced: BTreeSet<String>,
    loaded: BTreeSet<String>,
    /// Bytes of bodies and sources held.
    held: usize,
    /// Bodies and sources not read because the budget was spent.
    left_out: usize,
    /// Sockets on approved hosts, by the browser's id for each.
    sockets: BTreeMap<String, Opening>,
    /// The page each session shows, or the script a worker's session runs.
    documents: BTreeMap<String, Address>,
}

impl Recorder {
    fn new(approved: BTreeSet<String>) -> Self {
        Self {
            approved,
            blocked: BTreeSet::new(),
            requests: BTreeMap::new(),
            scripts: BTreeSet::new(),
            modules: BTreeSet::new(),
            pending: BTreeMap::new(),
            answers: BTreeMap::new(),
            last: Instant::now(),
            pages: BTreeMap::new(),
            fenced: BTreeSet::new(),
            loaded: BTreeSet::new(),
            held: 0,
            left_out: 0,
            sockets: BTreeMap::new(),
            documents: BTreeMap::new(),
        }
    }

    fn approves(&self, url: &str) -> bool {
        let (host, _) = ledger_core::url_host_and_path(url);
        self.approved.contains(&host.to_ascii_lowercase())
    }

    /// The browser's name and version, then every page it opens is attached to,
    /// paused until its requests are held for approval.
    fn version(&mut self, browser: &mut Browser) -> anyhow::Result<ToolRef> {
        #[derive(Deserialize)]
        struct Version {
            product: String,
        }
        let version: Version = read(self.call(browser, "Browser.getVersion", json!({}))?)?;
        let attach = json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true, "filter": [{"type": "page"}]});
        self.call(browser, "Target.setAutoAttach", attach)?;
        let version = version.product.rsplit('/').next().unwrap_or_default();
        Ok(ToolRef {
            id: "chromium".into(),
            version: version.to_owned(),
        })
    }

    /// Loads each address in the first tab in turn, until it settles. Returns which did not.
    fn headless(&mut self, browser: &mut Browser, addresses: &[String]) -> anyhow::Result<String> {
        let session = self.tab(browser, None)?;
        let mut unsettled = Vec::new();
        for address in addresses {
            self.loaded.remove(&session);
            browser.send(Some(&session), "Page.navigate", json!({"url": address}))?;
            if !self.settle(browser, &session)? {
                unsettled.push(address.as_str());
            }
        }
        Ok(match unsettled.len() {
            0 => String::new(),
            _ => format!(
                "; not settled within {PAGE_LIMIT:?}, kept as far as it got: {}",
                unsettled.join(", ")
            ),
        })
    }

    /// Opens each address in a tab of its own, then records until the person closes the browser.
    fn headed(&mut self, browser: &mut Browser, addresses: &[String]) -> anyhow::Result<String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Created {
            target_id: String,
        }
        for (n, address) in addresses.iter().enumerate() {
            let session = if n == 0 {
                self.tab(browser, None)?
            } else {
                let tab = json!({"url": "about:blank"});
                let created: Created = read(self.call(browser, "Target.createTarget", tab)?)?;
                self.tab(browser, Some(&created.target_id))?
            };
            browser.send(Some(&session), "Page.navigate", json!({"url": address}))?;
        }
        while self.step(browser)? {}
        Ok(String::new())
    }

    /// Handles the next message, if one comes within a tick. `false` once the browser
    /// has closed.
    fn step(&mut self, browser: &mut Browser) -> anyhow::Result<bool> {
        match browser.read()? {
            Received::Message(message) => {
                self.last = Instant::now();
                self.on(browser, message)?;
                Ok(true)
            }
            Received::Quiet => Ok(true),
            Received::Closed => Ok(false),
        }
    }

    /// Records until `found` has what it waits for, or `limit` has passed.
    fn until<T>(
        &mut self,
        browser: &mut Browser,
        limit: Duration,
        found: impl Fn(&mut Self) -> Option<T>,
    ) -> anyhow::Result<Option<T>> {
        let started = Instant::now();
        loop {
            if let Some(found) = found(self) {
                return Ok(Some(found));
            }
            if started.elapsed() >= limit {
                return Ok(None);
            }
            ensure!(
                self.step(browser)?,
                "Chromium closed before the capture was done"
            );
        }
    }

    /// Sends a command to the browser and records until its reply comes.
    fn call(
        &mut self,
        browser: &mut Browser,
        method: &str,
        params: Value,
    ) -> anyhow::Result<Value> {
        let id = browser.send(None, method, params)?;
        self.pending.insert(id, Pending::Answer);
        let answer = self.until(browser, ANSWER_LIMIT, |r| r.answers.remove(&id))?;
        let answer = answer.with_context(|| format!("Chromium did not answer {method}"))?;
        answer.with_context(|| format!("Chromium refused {method}"))
    }

    /// The session of a tab, the first one or the one `target` names, once its
    /// requests are held for approval and it has answered the rest of its setup.
    fn tab(&mut self, browser: &mut Browser, target: Option<&str>) -> anyhow::Result<String> {
        let fenced = |r: &mut Self| {
            let session = match target {
                Some(target) => r.pages.get(target),
                None => r.pages.values().next(),
            }?;
            let ready = |p: &Pending| !matches!(p, Pending::Setup(s) if s == session);
            (r.fenced.contains(session) && r.pending.values().all(ready)).then(|| session.clone())
        };
        (self.until(browser, ANSWER_LIMIT, fenced)?).context(
            "Chromium opened no tab that holds its requests for approval; nothing was sent",
        )
    }

    /// Records until the page in `session` has loaded, every request has ended, every
    /// reply asked for has come and nothing has happened for [`QUIET`]. `false` if that
    /// took longer than [`PAGE_LIMIT`].
    fn settle(&mut self, browser: &mut Browser, session: &str) -> anyhow::Result<bool> {
        let settled = |r: &mut Self| {
            let ended =
                (r.requests.values()).all(|request| request.done || request.hops.is_empty());
            let quiet = r.last.elapsed() >= QUIET && r.pending.is_empty();
            (quiet && ended && r.loaded.contains(session)).then_some(())
        };
        Ok(self.until(browser, PAGE_LIMIT, settled)?.is_some())
    }

    fn on(&mut self, browser: &mut Browser, message: Incoming) -> anyhow::Result<()> {
        if let Some(id) = message.id {
            match self.pending.remove(&id) {
                Some(Pending::Answer) => {
                    self.answers.insert(id, message.result);
                }
                Some(pending) => self.replied(pending, message.result),
                None => {}
            }
            return Ok(());
        }
        let (session, params) = (message.session_id, message.params);
        match message.method.as_deref().unwrap_or_default() {
            "Target.attachedToTarget" => self.attached(browser, read(params)?)?,
            "Fetch.requestPaused" => self.paused(browser, &session, &read(params)?)?,
            "Network.requestWillBeSent" => self.sent(session, read(params)?),
            "Network.requestWillBeSentExtraInfo" => {
                let extra: Extra = read(params)?;
                let request = self.requests.entry(extra.request_id).or_default();
                request.wire_requests.push(headers(&extra.headers));
            }
            "Network.responseReceived" => {
                let received: Extra = read(params)?;
                let hop = (self.requests.get_mut(&received.request_id))
                    .and_then(|request| request.hops.last_mut());
                if let (Some(hop), Some(response)) = (hop, received.response) {
                    hop.response = Some(response.into());
                }
            }
            "Network.responseReceivedExtraInfo" => {
                let extra: Extra = read(params)?;
                let request = self.requests.entry(extra.request_id).or_default();
                let status = extra.status_code.unwrap_or_default();
                request
                    .wire_responses
                    .push((status, headers(&extra.headers)));
            }
            "Network.loadingFinished" => self.finished(browser, read(params)?)?,
            "Network.loadingFailed" => {
                let failed: Extra = read(params)?;
                self.requests.entry(failed.request_id).or_default().done = true;
            }
            "Debugger.scriptParsed" => self.parsed(browser, &session, read(params)?)?,
            "Page.loadEventFired" => {
                self.loaded.insert(session);
            }
            "Page.frameNavigated" => {
                let navigated: Navigated = read(params)?;
                let page = Address::new(navigated.frame.url);
                if let (None, Ok(page)) = (navigated.frame.parent_id, page) {
                    self.documents.insert(session, page);
                }
            }
            "Network.webSocketCreated" => self.socket(&session, read(params)?),
            "Network.webSocketWillSendHandshakeRequest" => {
                let opening: SocketEvent = read(params)?;
                if let Some(socket) = self.sockets.get_mut(&opening.request_id) {
                    socket.opened.get_or_insert(opening.timestamp);
                }
            }
            "Network.webSocketFrameSent" => self.message(Direction::Sent, read(params)?),
            "Network.webSocketFrameReceived" => self.message(Direction::Received, read(params)?),
            _ => {}
        }
        Ok(())
    }

    fn replied(&mut self, pending: Pending, result: Option<Value>) {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Content {
            body: Option<String>,
            #[serde(default)]
            base64_encoded: bool,
            script_source: Option<String>,
            /// A WebAssembly module's bytes, in base64.
            bytecode: Option<String>,
        }
        // A command can fail: the page has gone, or the browser kept no body for it.
        let Some(Ok(content)) = result.map(serde_json::from_value::<Content>) else {
            return;
        };
        match (pending, content) {
            (Pending::Fence(session), _) => {
                self.fenced.insert(session);
            }
            (
                Pending::Body(id),
                Content {
                    body: Some(body),
                    base64_encoded,
                    ..
                },
            ) => {
                self.held += body.len();
                if let Some(request) = self.requests.get_mut(&id) {
                    request.body = Some(if base64_encoded {
                        Body::Base64(body)
                    } else {
                        Body::Text(body)
                    });
                }
            }
            (
                Pending::Source(address, source_map),
                Content {
                    script_source: Some(source),
                    ..
                },
            ) => {
                self.held += source.len();
                self.scripts.insert(Script {
                    address,
                    source,
                    source_map,
                });
            }
            (
                Pending::Module(address),
                Content {
                    bytecode: Some(bytes),
                    ..
                },
            ) => {
                self.held += bytes.len();
                self.modules.insert(Module { address, bytes });
            }
            _ => {}
        }
    }

    /// A page, frame or worker, paused before it runs: its requests are held for
    /// approval, its scripts reported, and the same is done for what it opens.
    fn attached(&mut self, browser: &mut Browser, attached: Attached) -> anyhow::Result<()> {
        let session = attached.session_id;
        let network = json!({"maxResourceBufferSize": MAX_BODY, "maxTotalBufferSize": BUDGET, "maxPostDataSize": MAX_BODY});
        let commands = [
            ("Network.enable", network),
            // What a cache or a service worker answers is not what the server sent.
            ("Network.setCacheDisabled", json!({"cacheDisabled": true})),
            ("Network.setBypassServiceWorker", json!({"bypass": true})),
            ("Fetch.enable", json!({"patterns": [{"urlPattern": "*"}]})),
            ("Debugger.enable", json!({})),
            (
                "Debugger.setAsyncCallStackDepth",
                json!({"maxDepth": MAX_FRAMES}),
            ),
            // Without these the browser keeps only the innermost call of a stack.
            ("Runtime.enable", json!({})),
            (
                "Runtime.setMaxCallStackSizeToCapture",
                json!({"size": MAX_FRAMES}),
            ),
            ("Page.enable", json!({})),
            (
                "Target.setAutoAttach",
                json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}),
            ),
            ("Runtime.runIfWaitingForDebugger", json!({})),
        ];
        // A worker has no fetch domain of its own: its page holds its requests.
        for (method, params) in commands {
            let id = browser.send(Some(&session), method, params)?;
            if attached.target_info.kind == "page" {
                let pending = if method == "Fetch.enable" {
                    Pending::Fence(session.clone())
                } else {
                    Pending::Setup(session.clone())
                };
                self.pending.insert(id, pending);
            }
        }
        if let Ok(document) = Address::new(attached.target_info.url) {
            self.documents.insert(session.clone(), document);
        }
        if attached.target_info.kind == "page" {
            self.pages.insert(attached.target_info.target_id, session);
        }
        Ok(())
    }

    /// A socket a page is about to open. One to a host nobody approved is listed as
    /// blocked, and no name but an approved host and port resolves, so it never connects.
    fn socket(&mut self, session: &str, created: Created) {
        if !self.approves(&created.url) {
            let (host, _) = ledger_core::url_host_and_path(&created.url);
            if !host.is_empty() {
                self.blocked.insert(host.to_ascii_lowercase());
            }
            return;
        }
        let socket = Opening {
            address: created.url,
            page: self.documents.get(session).cloned(),
            opened: None,
            messages: Vec::new(),
            bytes: 0,
            dropped: 0,
        };
        self.sockets.insert(created.request_id, socket);
    }

    /// Keeps a message on a socket while it is within the socket's limits and the
    /// capture's budget, and counts it as dropped otherwise.
    fn message(&mut self, direction: Direction, frame: FrameEvent) {
        let Some(socket) = self.sockets.get_mut(&frame.request_id) else {
            return;
        };
        // 1 is text and 2 binary; the browser reports no other kind as a message.
        let payload = match frame.response.opcode {
            1 => Body::Text(frame.response.payload_data),
            2 => Body::Base64(frame.response.payload_data),
            _ => return,
        };
        let opened = *socket.opened.get_or_insert(frame.timestamp);
        let message = Message {
            at: millis(frame.timestamp - opened),
            direction,
            payload,
        };
        let size = serde_json::to_vec(&message).map_or(usize::MAX, |bytes| bytes.len() + 1);
        let page = socket.page.as_ref().map_or(0, |page| page.as_str().len());
        // Room for the rest of the socket as stored, its addresses written out twice over.
        let room = Socket::MAX.saturating_sub(2 * (socket.address.len() + page) + 256);
        let (Body::Text(stored) | Body::Base64(stored)) = &message.payload;
        if socket.messages.len() >= Socket::MAX_MESSAGES
            || stored.len() > Socket::MAX_MESSAGE
            || socket.bytes.saturating_add(size) > room
            || self.held >= BUDGET
        {
            socket.dropped += 1;
            return;
        }
        socket.bytes += size;
        self.held += size;
        socket.messages.push(message);
    }

    fn paused(
        &mut self,
        browser: &mut Browser,
        session: &str,
        paused: &Paused,
    ) -> anyhow::Result<()> {
        let id = json!({"requestId": paused.request_id});
        if self.approves(&paused.request.url) {
            browser.send(Some(session), "Fetch.continueRequest", id)?;
            return Ok(());
        }
        let (host, _) = ledger_core::url_host_and_path(&paused.request.url);
        if !host.is_empty() {
            self.blocked.insert(host.to_ascii_lowercase());
        }
        let mut refusal = id;
        refusal["errorReason"] = "BlockedByClient".into();
        browser.send(Some(session), "Fetch.failRequest", refusal)?;
        Ok(())
    }

    fn sent(&mut self, session: String, sent: WillBeSent) {
        let request = self.requests.entry(sent.request_id).or_default();
        if let (Some(redirect), Some(hop)) = (sent.redirect_response, request.hops.last_mut()) {
            hop.response = Some(redirect.into());
        }
        let url = sent.request.url;
        // A page's own request names no page yet: it is for itself.
        let page = Address::new(sent.document_url).or_else(|_| Address::new(url.clone()));
        let Ok(page) = page else { return };
        request.session = session;
        request.done = false;
        request.hops.push(Hop {
            at: sent.timestamp,
            page,
            stack: frames(&sent.initiator),
            request: HttpRequest {
                method: sent.request.method,
                url,
                headers: headers(&sent.request.headers),
                body: sent.request.post_data.map(Body::Text),
            },
            response: None,
        });
    }

    fn finished(&mut self, browser: &mut Browser, finished: Extra) -> anyhow::Result<()> {
        let Some(request) = self.requests.get_mut(&finished.request_id) else {
            return Ok(());
        };
        request.done = true;
        let (session, url) = match request.hops.last() {
            Some(hop) => (request.session.clone(), hop.request.url.clone()),
            None => return Ok(()),
        };
        if !self.approves(&url) {
            return Ok(());
        }
        if self.held >= BUDGET {
            self.left_out += 1;
            return Ok(());
        }
        let params = json!({"requestId": finished.request_id});
        let id = browser.send(Some(&session), "Network.getResponseBody", params)?;
        self.pending.insert(id, Pending::Body(finished.request_id));
        Ok(())
    }

    /// Asks for the source of a script that has an address, or a WebAssembly module's
    /// bytes, at once: the page may go.
    fn parsed(
        &mut self,
        browser: &mut Browser,
        session: &str,
        parsed: Parsed,
    ) -> anyhow::Result<()> {
        let Ok(address) = Address::new(parsed.url) else {
            return Ok(());
        };
        if self.held >= BUDGET {
            self.left_out += 1;
            return Ok(());
        }
        let source_map = match parsed.source_map_url.as_deref() {
            None | Some("") => None,
            Some(map) if map.starts_with("data:") => Some(SourceMap::Inline),
            Some(map) => Some(SourceMap::At(map.to_owned())),
        };
        // A module has no source text: the browser gives its bytes instead.
        let pending = if parsed.script_language.as_deref() == Some("WebAssembly") {
            Pending::Module(address)
        } else {
            Pending::Source(address, source_map)
        };
        let params = json!({"scriptId": parsed.script_id});
        let id = browser.send(Some(session), "Debugger.getScriptSource", params)?;
        self.pending.insert(id, pending);
        Ok(())
    }

    fn report(&self) -> String {
        let left_out = match self.left_out {
            0 => String::new(),
            n => format!("; {n} bodies and sources left out, the capture being at its size limit"),
        };
        let dropped = match self.sockets.values().map(|socket| socket.dropped).sum() {
            0_u64 => String::new(),
            n => format!("; {n} socket messages left out, past a limit"),
        };
        left_out + &dropped
    }

    /// The capture file: the session line, every exchange on an approved host in the
    /// order it was sent, then every script, socket and module.
    fn file(self, tool: ToolRef) -> anyhow::Result<Vec<u8>> {
        let mut hops: Vec<(f64, Sent<HttpExchange>)> = Vec::new();
        for request in self.requests.into_values() {
            let last = request.hops.len().saturating_sub(1);
            let wire = request.wire_requests.len() == request.hops.len();
            for (n, hop) in request.hops.into_iter().enumerate() {
                let (host, _) = ledger_core::url_host_and_path(&hop.request.url);
                if !hop.request.url.starts_with("http")
                    || !self.approved.contains(&host.to_ascii_lowercase())
                {
                    continue;
                }
                let mut sent = hop.request;
                if wire {
                    sent.headers.clone_from(&request.wire_requests[n]);
                }
                let response = hop.response.map(|mut response| {
                    // Only a status that agrees says the wire headers are this hop's.
                    match request.wire_responses.get(n) {
                        Some((status, wire)) if *status == response.status => {
                            response.headers.clone_from(wire);
                        }
                        _ => {}
                    }
                    if n == last {
                        response.body.clone_from(&request.body);
                    }
                    response
                });
                let exchange = HttpExchange {
                    request: sent,
                    response,
                };
                hops.push((
                    hop.at,
                    Sent {
                        exchange,
                        at: 0,
                        page: hop.page,
                        stack: hop.stack,
                    },
                ));
            }
        }
        hops.sort_by(|a, b| a.0.total_cmp(&b.0));
        let first = hops.first().map_or(0.0, |(at, _)| *at);
        let header = session::Header {
            tool,
            approved: self.approved,
            blocked: self.blocked,
            no_stacks: false,
        };
        let exchanges = hops.into_iter().map(|(at, mut sent)| {
            sent.at = millis(at - first);
            CaptureLine::Exchange(sent)
        });
        // A socket that never started to open sent nothing.
        let sockets = self.sockets.into_values().filter_map(|mut socket| {
            let address = Address::new(socket.address).ok()?;
            socket.messages.sort_by_key(|m| m.at);
            Some(CaptureLine::Socket(Socket {
                page: socket.page.unwrap_or_else(|| address.clone()),
                address,
                at: millis(socket.opened? - first),
                messages: socket.messages,
                dropped: socket.dropped,
            }))
        });
        let lines = std::iter::once(CaptureLine::Session(header))
            .chain(exchanges)
            .chain(self.scripts.into_iter().map(CaptureLine::Script))
            .chain(sockets)
            .chain(self.modules.into_iter().map(CaptureLine::Module));
        let mut file = Vec::new();
        for line in lines {
            serde_json::to_writer(&mut file, &line)?;
            file.push(b'\n');
        }
        Ok(file)
    }
}

/// Seconds on the browser's clock as whole milliseconds; none if negative.
fn millis(seconds: f64) -> u64 {
    let since = Duration::try_from_secs_f64(seconds).unwrap_or_default();
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
}

fn read<T: DeserializeOwned>(params: Value) -> anyhow::Result<T> {
    let what = std::any::type_name::<T>();
    serde_json::from_value(params).with_context(|| format!("an event from Chromium ({what})"))
}

/// Headers as the protocol gives them, one value per name with repeats on lines of
/// their own, as a list.
fn headers(headers: &BTreeMap<String, Value>) -> Vec<Header> {
    let one = |(name, value): (&String, &Value)| {
        let value = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        let lines: Vec<Header> = (value.split('\n'))
            .map(|value| Header {
                name: name.clone(),
                value: value.to_owned(),
            })
            .collect();
        lines
    };
    headers.iter().flat_map(one).collect()
}

/// The calls that sent a request, innermost first, through the calls that scheduled
/// them. Calls in code with no address are left out.
fn frames(initiator: &Initiator) -> Vec<Frame> {
    let mut frames = Vec::new();
    let mut stack = initiator.stack.as_ref();
    while let Some(trace) = stack
        && frames.len() < MAX_FRAMES
    {
        frames.extend(trace.call_frames.iter().filter_map(|call| {
            let from_one = |n: i64| NonZeroU32::new(u32::try_from(n.checked_add(1)?).ok()?);
            Some(Frame {
                script: Address::new(call.url.clone()).ok()?,
                line: from_one(call.line_number)?,
                column: from_one(call.column_number)?,
                function: call.function_name.clone(),
            })
        }));
        stack = trace.parent.as_deref();
    }
    frames.truncate(MAX_FRAMES);
    frames
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Attached {
    session_id: String,
    target_info: TargetInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TargetInfo {
    target_id: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    url: String,
}

#[derive(Deserialize)]
struct Navigated {
    frame: NavigatedFrame,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NavigatedFrame {
    url: String,
    parent_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Created {
    request_id: String,
    url: String,
}

/// An event about a socket that says only when.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SocketEvent {
    request_id: String,
    timestamp: f64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FrameEvent {
    request_id: String,
    timestamp: f64,
    response: WireFrame,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFrame {
    opcode: u8,
    #[serde(default)]
    payload_data: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Paused {
    request_id: String,
    request: CdpRequest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdpRequest {
    url: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    headers: BTreeMap<String, Value>,
    post_data: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdpResponse {
    status: u16,
    #[serde(default)]
    headers: BTreeMap<String, Value>,
}

impl From<CdpResponse> for HttpResponse {
    fn from(response: CdpResponse) -> Self {
        Self {
            status: response.status,
            headers: headers(&response.headers),
            body: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WillBeSent {
    request_id: String,
    request: CdpRequest,
    timestamp: f64,
    #[serde(rename = "documentURL", default)]
    document_url: String,
    initiator: Initiator,
    redirect_response: Option<CdpResponse>,
}

/// Any other event about a request: its response, the headers as on the wire, its end.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Extra {
    request_id: String,
    response: Option<CdpResponse>,
    #[serde(default)]
    headers: BTreeMap<String, Value>,
    status_code: Option<u16>,
}

#[derive(Deserialize)]
struct Initiator {
    stack: Option<Trace>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Trace {
    call_frames: Vec<Call>,
    parent: Option<Box<Trace>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Call {
    function_name: String,
    url: String,
    line_number: i64,
    column_number: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Parsed {
    script_id: String,
    url: String,
    #[serde(rename = "sourceMapURL")]
    source_map_url: Option<String>,
    script_language: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ledger_checkers::check_claim;
    use ledger_core::{ClaimId, ClaimKind, EvidenceId, EvidenceKind, MessageSchema, Verdict};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    type Never = fn(&str) -> std::io::Result<()>;

    fn refusal(result: anyhow::Result<String>) -> String {
        result.map_or_else(|e| format!("{e:#}"), |ok| format!("NOT REFUSED: {ok}"))
    }

    #[test]
    fn nobody_at_a_terminal_starts_no_browser() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let args = |address: &str| Args {
            hosts: vec!["shop.example".into()],
            headed: false,
            out: dir.path().join("shop.session"),
            addresses: vec![address.into()],
        };
        let shop = args("https://shop.example/");
        // Were the browser started, the refusal would be that it is not there.
        let nowhere = || Some(OsString::from("/no/such/chromium"));
        assert_eq!(
            refusal(capture(&shop, None::<Never>, nowhere())),
            "a live capture is taken by a person at a terminal, and this is not one; nothing was sent"
        );
        let mut told = String::new();
        let started = capture(
            &shop,
            Some(|notice: &str| {
                told = notice.to_owned();
                Ok(())
            }),
            nowhere(),
        );
        assert!(
            refusal(started).starts_with("starting Chromium at /no/such/chromium"),
            "the gate let nothing through"
        );
        assert!(
            told.contains("Requests go to shop.example and nowhere else"),
            "{told}"
        );
        assert!(!shop.out.exists());
        // What can be checked before the person is told is, and nothing is told then.
        let elsewhere = args("https://elsewhere.example/");
        let refused = refusal(capture(&elsewhere, None::<Never>, nowhere()));
        assert!(refused.contains("which you have not approved"), "{refused}");
        let on_path = refusal(capture(&shop, None::<Never>, Some("chromium".into())));
        assert!(on_path.contains("absolute path"), "{on_path}");
        assert_eq!(host("Shop.Example:8443"), Ok("shop.example:8443".into()));
        assert!(host("a.example, EXCLUDE b.example").is_err());
        assert!(host("").is_err());
        Ok(())
    }

    /// A site on a loopback port. It answers each path from a table, and keeps every
    /// path it was asked for and every connection made to it.
    struct Site {
        port: u16,
        asked: Arc<Mutex<Vec<String>>>,
        connections: Arc<AtomicUsize>,
    }

    fn serve(pages: Vec<(&'static str, &'static str, Vec<u8>)>) -> std::io::Result<Site> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let site = Site {
            port: listener.local_addr()?.port(),
            asked: Arc::default(),
            connections: Arc::default(),
        };
        let (asked, connections) = (Arc::clone(&site.asked), Arc::clone(&site.connections));
        let pages = Arc::new(pages);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                connections.fetch_add(1, Ordering::SeqCst);
                let (asked, pages) = (Arc::clone(&asked), Arc::clone(&pages));
                std::thread::spawn(move || answer(&stream, &pages, &asked));
            }
        });
        Ok(site)
    }

    fn answer(
        stream: &TcpStream,
        pages: &[(&str, &str, Vec<u8>)],
        asked: &Mutex<Vec<String>>,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream);
        let (mut line, mut rest) = (String::new(), String::new());
        reader.read_line(&mut line)?;
        // The rest of the head ends at an empty line.
        while reader.read_line(&mut rest)? > 2 {
            rest.clear();
        }
        let path = line
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        let found = pages.iter().find(|(at, ..)| *at == path);
        let (status, kind, body) = found.map_or(("404 Not Found", "text/plain", &[][..]), |page| {
            ("200 OK", page.1, page.2.as_slice())
        });
        asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(path);
        write!(
            &mut &*stream,
            "HTTP/1.1 {status}\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )?;
        (&mut &*stream).write_all(body)
    }

    /// A WebSocket server on a loopback address. It counts every connection made to it,
    /// and on each socket reads `reads` messages, then sends `replies`.
    fn socket_server(
        ip: &str,
        reads: usize,
        replies: Vec<tungstenite::Message>,
    ) -> std::io::Result<Site> {
        let listener = TcpListener::bind((ip, 0))?;
        let site = Site {
            port: listener.local_addr()?.port(),
            asked: Arc::default(),
            connections: Arc::default(),
        };
        let connections = Arc::clone(&site.connections);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                connections.fetch_add(1, Ordering::SeqCst);
                let replies = replies.clone();
                std::thread::spawn(move || -> tungstenite::Result<()> {
                    let mut socket = tungstenite::accept(stream).map_err(|e| match e {
                        tungstenite::HandshakeError::Failure(e) => e,
                        tungstenite::HandshakeError::Interrupted(_) => {
                            tungstenite::Error::ConnectionClosed
                        }
                    })?;
                    for _ in 0..reads {
                        socket.read()?;
                    }
                    for reply in replies {
                        socket.send(reply)?;
                    }
                    // Open until the browser goes.
                    loop {
                        socket.read()?;
                    }
                });
            }
        });
        Ok(site)
    }

    /// Captures `page` served at `/` of a loopback site, with the site and `also` approved.
    fn capture_page(
        page: String,
        also: &[String],
    ) -> anyhow::Result<(String, String, session::Captured)> {
        let chromium = std::env::var_os(CHROMIUM).with_context(|| {
            format!("`{CHROMIUM}` is not set: run the tests inside `nix develop`")
        })?;
        let site = serve(vec![("/", "text/html", page.into())])?;
        let shop = format!("127.0.0.1:{}", site.port);
        let dir = tempfile::tempdir()?;
        let args = Args {
            hosts: [shop.clone()]
                .into_iter()
                .chain(also.iter().cloned())
                .collect(),
            headed: false,
            out: dir.path().join("shop.session"),
            addresses: vec![format!("http://{shop}/")],
        };
        let told = capture(&args, Some(|_: &str| Ok(())), Some(chromium))?;
        let captured =
            Session::from_capture(&std::fs::read(&args.out)?).map_err(anyhow::Error::msg)?;
        Ok((shop, told, captured))
    }

    #[test]
    fn a_session_keeps_each_socket_and_its_messages_in_order() -> anyhow::Result<()> {
        use tungstenite::Message as Ws;
        let replies = vec![
            Ws::text(r#"{"type": "price", "price": 101.5}"#),
            Ws::binary(vec![9, 8]),
            Ws::text(r#"{"type": "pong"}"#),
        ];
        let server = socket_server("127.0.0.1", 3, replies)?;
        let chat = format!("127.0.0.1:{}", server.port);
        let page = format!(
            r#"<html><body><script>
const socket = new WebSocket("ws://{chat}/socket");
socket.onopen = () => {{
  socket.send(JSON.stringify({{type: "subscribe", channel: "prices"}}));
  socket.send(new Uint8Array([1, 2, 3]));
  socket.send(JSON.stringify({{type: "ping"}}));
}};
</script></body></html>"#
        );
        let (shop, told, captured) = capture_page(page, std::slice::from_ref(&chat))?;
        assert!(told.contains(", 1 sockets and "), "{told}");
        let [stored] = captured.sockets.as_slice() else {
            anyhow::bail!("{} sockets", captured.sockets.len());
        };
        assert_eq!(
            captured.session.sockets(),
            &BTreeSet::from([EvidenceId::of(stored)])
        );
        let socket = Socket::read(stored).map_err(anyhow::Error::msg)?;
        assert_eq!(socket.address.as_str(), format!("ws://{chat}/socket"));
        assert_eq!(socket.page.as_str(), format!("http://{shop}/"));
        let messages: Vec<(Direction, Body)> = (socket.messages.iter())
            .map(|m| (m.direction, m.payload.clone()))
            .collect();
        let text = |t: &str| Body::Text(t.into());
        assert_eq!(
            messages,
            [
                (
                    Direction::Sent,
                    text(r#"{"type":"subscribe","channel":"prices"}"#)
                ),
                (Direction::Sent, Body::Base64("AQID".into())),
                (Direction::Sent, text(r#"{"type":"ping"}"#)),
                (
                    Direction::Received,
                    text(r#"{"type": "price", "price": 101.5}"#)
                ),
                (Direction::Received, Body::Base64("CQg=".into())),
                (Direction::Received, text(r#"{"type": "pong"}"#)),
            ]
        );
        assert_eq!(socket.dropped, 0);

        // Claims about its messages check on the socket as the ledger stores it.
        let evidence = [(EvidenceId::of(stored), EvidenceKind::Socket, &stored[..])];
        let check = |endpoint: String, direction, schema| {
            let claim = ClaimKind::MessageSchema(MessageSchema {
                endpoint,
                direction,
                schema,
            });
            check_claim(
                &ClaimId::of(b"c"),
                &claim,
                &evidence,
                Duration::from_secs(5),
            )
        };
        let subscribe = format!("WS {chat}/socket body.type=subscribe");
        let channel = serde_json::json!({"required": ["channel"]});
        let held = check(subscribe, Direction::Sent, channel)?;
        assert_eq!(
            held,
            Verdict::Held {
                runs: std::num::NonZeroU64::MIN,
                skipped: None,
            }
        );
        let named = serde_json::json!({"properties": {"price": {"type": "string"}}});
        let wrong = check(format!("WS {chat}/socket"), Direction::Received, named)?;
        let Verdict::Refuted { counterexample } = wrong else {
            anyhow::bail!("a wrong claim was not refuted: {wrong:?}");
        };
        assert_eq!(
            (
                counterexample.evidence,
                counterexample.detail.split(',').next()
            ),
            (EvidenceId::of(stored), Some("message 4 of 6 on the socket"))
        );
        Ok(())
    }

    /// The protocol holds no socket for approval: what stops one is that no host but an
    /// approved host and port resolves. Both an IP that was not approved and another
    /// port of an approved IP are tried.
    #[test]
    fn a_socket_to_a_host_nobody_approved_is_never_opened() -> anyhow::Result<()> {
        let other_port = socket_server("127.0.0.1", 0, Vec::new())?;
        let other_ip = socket_server("127.0.0.2", 0, Vec::new())?;
        let (a, b) = (
            format!("127.0.0.1:{}", other_port.port),
            format!("127.0.0.2:{}", other_ip.port),
        );
        let page = format!(
            r#"<html><body><script>new WebSocket("ws://{a}/socket"); new WebSocket("ws://{b}/socket");</script></body></html>"#
        );
        let (_, told, captured) = capture_page(page, &[])?;
        let contacted = (
            other_port.connections.load(Ordering::SeqCst),
            other_ip.connections.load(Ordering::SeqCst),
        );
        assert_eq!(
            contacted,
            (0, 0),
            "a host that was not approved was contacted"
        );
        assert_eq!(captured.session.header().blocked, BTreeSet::from([a, b]));
        assert!(captured.sockets.is_empty() && captured.session.sockets().is_empty());
        assert!(told.contains(", 0 sockets and "), "{told}");
        Ok(())
    }

    /// The page's script. The test reads the lines of its calls from here.
    const APP: &str = "// The capture names this file, and the line of each call.
function load() {
  return fetch(\"/api/items\").then(() => track());
}
function track() {
  fetch(\"http://ELSEWHERE/pixel\");
}
load();
//# sourceMappingURL=app.js.map
";

    #[test]
    fn a_session_keeps_what_sent_each_request_and_sends_nothing_to_another_host()
    -> anyhow::Result<()> {
        let chromium = std::env::var_os(CHROMIUM).with_context(|| {
            format!("`{CHROMIUM}` is not set: run the tests inside `nix develop`")
        })?;
        let elsewhere = serve(vec![("/pixel", "image/gif", Vec::new())])?;
        let other = format!("127.0.0.1:{}", elsewhere.port);
        let app = APP.replace("ELSEWHERE", &other);
        let page = r#"<html><head><script src="/app.js"></script></head><body>shop</body></html>"#;
        let site = serve(vec![
            ("/", "text/html", page.into()),
            ("/app.js", "text/javascript", app.clone().into_bytes()),
            ("/api/items", "application/json", r#"{"items": []}"#.into()),
        ])?;
        let shop = format!("127.0.0.1:{}", site.port);
        let dir = tempfile::tempdir()?;
        let args = Args {
            hosts: vec![shop.clone()],
            headed: false,
            out: dir.path().join("shop.session"),
            addresses: vec![format!("http://{shop}/")],
        };
        let told = capture(&args, Some(|_: &str| Ok(())), Some(chromium.clone()))?;

        let file = std::fs::read(&args.out)?;
        let captured = Session::from_capture(&file).map_err(anyhow::Error::msg)?;
        let session = &captured.session;
        let exchanges: BTreeMap<EvidenceId, HttpExchange> = (captured.exchanges.iter())
            .map(|bytes| Ok((EvidenceId::of(bytes), serde_json::from_slice(bytes)?)))
            .collect::<anyhow::Result<_>>()?;
        let url = |sent: &Sent| exchanges[&sent.exchange].request.url.as_str();
        // Headless Chromium asks for an icon too, at a moment of its own.
        let sent: Vec<&str> = (session.exchanges().iter())
            .map(url)
            .filter(|url| !url.ends_with("/favicon.ico"))
            .collect();
        let base = format!("http://{shop}");
        let script = format!("{base}/app.js");
        assert_eq!(
            sent,
            [
                format!("{base}/"),
                script.clone(),
                format!("{base}/api/items")
            ]
        );

        let api = (session.exchanges().iter())
            .find(|sent| url(sent).ends_with("/api/items"))
            .context("no API request")?;
        let calls: Vec<(&str, u32, u32, &str)> = (api.stack.iter())
            .map(|f| {
                (
                    f.script.as_str(),
                    f.line.get(),
                    f.column.get(),
                    &*f.function,
                )
            })
            .collect();
        assert_eq!(calls, [(&*script, 3, 10, "load"), (&*script, 8, 1, "")]);
        let body = exchanges[&api.exchange]
            .response
            .as_ref()
            .and_then(|r| r.body.clone());
        assert_eq!(body, Some(Body::Text(r#"{"items": []}"#.into())));

        let parsed = (session.scripts().iter())
            .find(|parsed| parsed.address.as_str() == script)
            .context("the script was not captured")?;
        assert_eq!(parsed.source_map, Some(SourceMap::At("app.js.map".into())));
        let source = (captured.sources.iter()).find(|s| EvidenceId::of(s) == parsed.source);
        assert_eq!(source.map(Vec::as_slice), Some(app.as_bytes()));

        assert_eq!(session.header().blocked, BTreeSet::from([other.clone()]));
        assert!(told.contains(&format!("blocked hosts: {other};")), "{told}");
        let contacted = elsewhere.connections.load(Ordering::SeqCst);
        assert_eq!(contacted, 0, "a host that was not approved was contacted");
        let asked = site
            .asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert!(asked.contains(&"/api/items".to_owned()), "{asked:?}");

        // A capture is never written over another.
        let again = refusal(capture(&args, Some(|_: &str| Ok(())), Some(chromium)));
        assert!(again.contains("exists already"), "{again}");
        assert_eq!(std::fs::read(&args.out)?, file);
        Ok(())
    }

    /// The module the shop page compiles, built from `pricing.wat` beside it.
    const PRICING: &[u8] = include_bytes!("../../ledger-mcp/tests/fixtures/pricing.wasm");

    /// A page that compiles [`PRICING`] twice, gives it what it imports, and sends the
    /// cart's total the module works out: the request shows the module ran.
    const PRICED: &str = r#"<html><head><script>
const env = {now: () => Date.now(), log: () => {}, memory: new WebAssembly.Memory({initial: 1})};
const load = () => WebAssembly.instantiateStreaming(fetch("/pricing.wasm"), {env});
load().then(load).then(({instance}) => fetch("/api/total?cents=" + instance.exports.total(2, 150)));
</script></head><body>shop</body></html>"#;

    #[test]
    fn a_module_the_page_compiles_is_kept_once_as_its_bytes_and_not_as_a_script()
    -> anyhow::Result<()> {
        let chromium = std::env::var_os(CHROMIUM).with_context(|| {
            format!("`{CHROMIUM}` is not set: run the tests inside `nix develop`")
        })?;
        let site = serve(vec![
            ("/", "text/html", PRICED.into()),
            ("/pricing.wasm", "application/wasm", PRICING.to_vec()),
            ("/api/total?cents=300", "application/json", b"{}".to_vec()),
        ])?;
        let shop = format!("127.0.0.1:{}", site.port);
        let dir = tempfile::tempdir()?;
        let args = Args {
            hosts: vec![shop.clone()],
            headed: false,
            out: dir.path().join("priced.session"),
            addresses: vec![format!("http://{shop}/")],
        };
        let told = capture(&args, Some(|_: &str| Ok(())), Some(chromium))?;
        assert!(
            told.contains(", 0 sockets and 1 WebAssembly modules in"),
            "{told}"
        );
        let captured =
            Session::from_capture(&std::fs::read(&args.out)?).map_err(anyhow::Error::msg)?;
        let session = &captured.session;
        let address = format!("http://{shop}/pricing.wasm");
        let modules: Vec<(&str, &EvidenceId)> = (session.modules().iter())
            .map(|m| (m.address.as_str(), &m.bytes))
            .collect();
        assert_eq!(modules, [(&*address, &EvidenceId::of(PRICING))]);
        assert_eq!(captured.modules, [PRICING]);
        let scripts: Vec<&str> = (session.scripts().iter())
            .map(|s| s.address.as_str())
            .collect();
        assert_eq!(scripts, [format!("http://{shop}/")]);
        // The module ran: the page sent what it worked out.
        let exchanges: Vec<HttpExchange> = (captured.exchanges.iter())
            .map(|bytes| serde_json::from_slice(bytes))
            .collect::<Result<_, _>>()?;
        let total = format!("http://{shop}/api/total?cents=300");
        assert!(
            exchanges.iter().any(|e| e.request.url == total),
            "no total sent"
        );
        Ok(())
    }

    /// The protocol as a stand-in for Chromium speaks it.
    type Tab = tungstenite::WebSocket<TcpStream>;

    /// A stand-in for Chromium: a script that writes into the profile it is given that
    /// it listens on `port`, as Chromium does, then waits to be stopped.
    fn stand_in(dir: &std::path::Path, port: u16) -> anyhow::Result<PathBuf> {
        let sh = PathBuf::from(
            std::env::var_os("LEDGER_TEST_SH")
                .context("`LEDGER_TEST_SH` is not set: run the tests inside `nix develop`")?,
        );
        let script = dir.join("chromium");
        let file = r#""${1#--user-data-dir=}/DevToolsActivePort""#;
        let says = format!("printf '{port}\\n/devtools/browser/stand-in\\n' > {file}");
        std::fs::write(
            &script,
            format!("#!{}\n{says}\nexec sleep 60\n", sh.display()),
        )?;
        // The shell's own mode makes the script runnable without naming a system's modes.
        std::fs::set_permissions(&script, std::fs::metadata(&sh)?.permissions())?;
        Ok(script)
    }

    fn say(tab: &mut Tab, message: &Value) -> anyhow::Result<()> {
        Ok(tab.send(tungstenite::Message::text(message.to_string()))?)
    }

    /// The next command the capture sent: its id, method and parameters.
    fn command(tab: &mut Tab) -> anyhow::Result<(u64, String, Value)> {
        let mut command: Value = serde_json::from_str(tab.read()?.to_text()?)?;
        let id = command["id"].as_u64().context("a command with no id")?;
        let method = command["method"].as_str().unwrap_or_default().to_owned();
        Ok((id, method, command["params"].take()))
    }

    /// Asks the capture to approve a request of the tab, and returns the commands it
    /// sent before it did: all it sent before it read the request.
    fn probe(tab: &mut Tab, request: &str) -> anyhow::Result<Vec<(u64, String)>> {
        let paused = json!({"requestId": request, "request": {"url": "http://shop.example/probe"}});
        say(
            tab,
            &json!({"method": "Fetch.requestPaused", "sessionId": "tab", "params": paused}),
        )?;
        let mut sent = Vec::new();
        loop {
            let (id, method, params) = command(tab)?;
            if params["requestId"] == request {
                return Ok(sent);
            }
            sent.push((id, method));
        }
    }

    /// Chromium carries a tab's settings to the process a navigation starts only once
    /// the tab has answered them. A stand-in holds back its answer to one, and is sent
    /// no page to open until it gives it.
    #[test]
    fn a_page_is_opened_only_once_its_tab_has_answered_every_setup_command() -> anyhow::Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let dir = tempfile::tempdir()?;
        let chromium = stand_in(dir.path(), listener.local_addr()?.port())?;
        let args = Args {
            hosts: vec!["shop.example".into()],
            headed: false,
            out: dir.path().join("shop.session"),
            addresses: vec!["http://shop.example/".into()],
        };
        let capturing = std::thread::spawn(move || {
            capture(&args, Some(|_: &str| Ok(())), Some(chromium.into()))
        });
        let (stream, _) = listener.accept()?;
        // A capture that stops talking fails the test instead of hanging it.
        stream.set_read_timeout(Some(ANSWER_LIMIT))?;
        let mut tab = tungstenite::accept(stream).map_err(|e| anyhow::anyhow!("{e}"))?;
        let answer =
            |tab: &mut Tab, id: u64, result: Value| say(tab, &json!({"id": id, "result": result}));
        // `Browser.getVersion`, then `Target.setAutoAttach`.
        for result in [json!({"product": "HeadlessChrome/0"}), json!({})] {
            let (id, ..) = command(&mut tab)?;
            answer(&mut tab, id, result)?;
        }
        let target = json!({"targetId": "t", "type": "page", "url": "about:blank"});
        let attached = json!({"sessionId": "tab", "targetInfo": target});
        say(
            &mut tab,
            &json!({"method": "Target.attachedToTarget", "params": attached}),
        )?;
        let mut held = None;
        for (id, method) in probe(&mut tab, "setup")? {
            if method == "Page.enable" {
                held = Some(id);
            } else {
                answer(&mut tab, id, json!({}))?;
            }
        }
        let held = held.context("the tab was not asked to report its page's events")?;
        let navigate = |sent: &[(u64, String)]| sent.iter().any(|(_, m)| m == "Page.navigate");
        let sent = probe(&mut tab, "unanswered")?;
        assert!(
            !navigate(&sent),
            "a page was opened in a tab not set up: {sent:?}"
        );
        answer(&mut tab, held, json!({}))?;
        let (_, method, params) = command(&mut tab)?;
        assert_eq!(
            (method.as_str(), &params["url"]),
            ("Page.navigate", &json!("http://shop.example/"))
        );
        drop(tab);
        let ended = capturing
            .join()
            .map_err(|_| anyhow::anyhow!("the capture panicked"))?;
        assert!(ended.is_err(), "the capture went on without its browser");
        Ok(())
    }
}
