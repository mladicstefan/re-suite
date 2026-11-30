//! The whole chain on what a real browser records: Chromium from the flake loads a page
//! on loopback whose bundle sends a request, the session is imported, Wakaru recovers
//! the bundle's modules, the request is traced to the module that sent it, and a
//! claim that the endpoint's requests are sent from there is checked. Lines,
//! columns, byte offsets and module ranges all meet here, so this is where they are
//! proven on positions the browser counted, not on ones written by hand.
//!
//! And the same for a WebAssembly module: Chromium compiles it, the session keeps its
//! bytes, wasm-tools reads its interface, and a claim on it is checked.
//!
//! And for playbooks 7, 8a and 8b: a page signs in, sends GraphQL with the token it was
//! given, talks over a WebSocket and signs a request, and what Chromium recorded of the
//! cookies, headers, bodies and frames is traced and checked as an agent would.

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ledger_cli::web::{self, Args};
use ledger_core::module_facts::{Item, Way};
use ledger_core::session::Direction;
use ledger_core::{
    Claim, ClaimKind, EvidenceId, EvidenceKind, FlowsFrom, GraphqlOperation, MessageSchema,
    ModuleInterface, OperationType, RequestBodySchema, RequestSignature, SentFrom, Session,
    SigAlgorithm, SigEncoding, Verdict,
};
use ledger_store::Store;
use rmcp::serde_json::json;

use crate::runner::{self, WAKARU, WASM_TOOLS};
use crate::tools::{self, About};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The bundle of the Wakaru tests, its API's base address made relative so that its
/// request goes to the page's own host: no other host is approved.
fn bundle() -> String {
    let bundle = include_str!("../tests/fixtures/cart.bundle.js");
    bundle.replace("https://api.shop.example/v1", "/v1")
}

/// One route of a loopback site: the requests it answers, and how.
struct Route {
    /// The request line it answers, as `POST /graphql`, with the query if there is one.
    line: String,
    /// Text the request's body holds, so that one address answers each operation apart.
    holds: &'static str,
    answer: Answer,
}

enum Answer {
    /// A status, header lines such as `set-cookie: sid=…`, and a body.
    Http(&'static str, Vec<String>, Vec<u8>),
    /// A WebSocket that reads this many messages, sends these, then reads until closed.
    Socket(usize, Vec<tungstenite::Message>),
}

/// The route that answers a `GET` of `path` with a body of type `kind`.
fn page(path: &str, kind: &str, body: Vec<u8>) -> Route {
    let headers = vec![format!("content-type: {kind}")];
    Route {
        line: format!("GET {path}"),
        holds: "",
        answer: Answer::Http("200 OK", headers, body),
    }
}

/// A site on a loopback port that answers each request from a table of routes.
fn serve(routes: Vec<Route>) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let routes = Arc::new(routes);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let routes = Arc::clone(&routes);
            std::thread::spawn(move || answer(&stream, &routes));
        }
    });
    Ok(port)
}

fn answer(stream: &TcpStream, routes: &[Route]) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut headers = Vec::new();
    // The rest of the head ends at an empty line.
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        let Some((name, value)) = header.split_once(':') else {
            break;
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    let header = |name: &str| (headers.iter()).find_map(|(n, v)| (n == name).then_some(&**v));
    let length = header("content-length").and_then(|n| n.parse().ok());
    // The body is read whole: closing with some of it unread would reset the connection.
    let mut body = vec![0; length.unwrap_or(0)];
    reader.read_exact(&mut body)?;
    let line: Vec<&str> = line.split_whitespace().take(2).collect();
    let line = line.join(" ");
    let body = String::from_utf8_lossy(&body);
    let route = (routes.iter()).find(|r| r.line == line && body.contains(r.holds));
    let (status, lines, body) = match route.map(|route| &route.answer) {
        Some(Answer::Http(status, lines, body)) => (*status, lines.as_slice(), body.as_slice()),
        Some(Answer::Socket(reads, replies)) => {
            let key = header("sec-websocket-key").unwrap_or_default();
            return talk(stream, key, *reads, replies).map_err(std::io::Error::other);
        }
        None => ("404 Not Found", &[][..], &[][..]),
    };
    let mut head = format!("HTTP/1.1 {status}\r\n");
    for line in lines {
        head.push_str(line);
        head.push_str("\r\n");
    }
    write!(
        &mut &*stream,
        "{head}content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )?;
    (&mut &*stream).write_all(body)
}

/// Opens a WebSocket on `stream`, whose handshake asked with `key`; reads `reads`
/// messages, sends `replies`, then reads until the page closes it.
fn talk(
    stream: &TcpStream,
    key: &str,
    reads: usize,
    replies: &[tungstenite::Message],
) -> tungstenite::Result<()> {
    let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
    write!(
        &mut &*stream,
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {accept}\r\n\r\n"
    )?;
    let role = tungstenite::protocol::Role::Server;
    let mut socket = tungstenite::WebSocket::from_raw_socket(stream, role, None);
    for _ in 0..reads {
        socket.read()?;
    }
    for reply in replies {
        socket.send(reply.clone())?;
    }
    loop {
        socket.read()?;
    }
}

/// The rows of a trace's calls, each as its function and the rest of its line.
fn calls(trace: &str) -> Vec<(&str, &str)> {
    let rows = trace.lines().filter_map(|line| line.strip_prefix("  "));
    rows.filter_map(|row| row.split_once("  ")).collect()
}

/// Chromium loads the shop on loopback twice, so its bundle sends the same request from
/// the same calls twice; the session it wrote, and the shop's host.
fn captured(
    dir: &std::path::Path,
) -> Result<(std::path::PathBuf, String), Box<dyn std::error::Error>> {
    let chromium = std::env::var_os(web::CHROMIUM)
        .ok_or("`LEDGER_TOOL_CHROMIUM` is not set: run the tests inside `nix develop`")?;
    let html =
        r#"<html><head><script src="/static/js/main.js"></script></head><body>shop</body></html>"#;
    let port = serve(vec![
        page("/", "text/html", html.into()),
        page(
            "/static/js/main.js",
            "text/javascript; charset=utf-8",
            bundle().into_bytes(),
        ),
        page(
            "/v1/cart/me",
            "application/json",
            r#"{"items": [], "total": 0}"#.into(),
        ),
    ])?;
    let shop = format!("127.0.0.1:{port}");
    let args = Args {
        hosts: vec![shop.clone()],
        headed: false,
        out: dir.join("shop.session"),
        addresses: vec![format!("http://{shop}/"), format!("http://{shop}/")],
    };
    web::capture(&args, Some(|_: &str| Ok(())), Some(chromium)).map_err(|e| format!("{e:#}"))?;
    Ok((args.out, shop))
}

/// The session at `path` imported into `store`, and the tree Wakaru recovers from the
/// bundle it parsed from `address`, laid out as files.
async fn recovered(
    store: &Arc<Store>,
    path: &std::path::Path,
    address: &str,
) -> Result<(Session, EvidenceId), Box<dyn std::error::Error>> {
    let path = path.to_str().ok_or("path")?;
    tools::add_evidence(store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
    let session = (store.snapshot().ledger)
        .evidence_of(EvidenceKind::Session)
        .next()
        .cloned()
        .ok_or("no session")?;
    let record = tools::session(store, &session).map_err(|r| r.to_string())?;
    let script = (record.scripts().iter())
        .find(|script| script.address.as_str() == address)
        .ok_or("the bundle was not captured")?;
    assert_eq!(
        &store.evidence(&script.source)?.ok_or("no source")?[..],
        bundle().as_bytes(),
        "the browser did not parse the bundle as it was served"
    );
    let inputs = [script.source.clone()].into();
    let tree = runner::derive(Arc::clone(store), &WAKARU, inputs).await;
    let tree = tree.map_err(|r| r.to_string())?;
    tools::made(store, &tree).map_err(|r| r.to_string())?;
    Ok((record, tree))
}

/// The last verdict on a `sent_from` claim of `module`, proposed on all captures.
fn verdict(
    store: &Store,
    endpoint: &str,
    script: &str,
    module: &str,
) -> Result<Option<Verdict>, String> {
    on_all(
        store,
        ClaimKind::SentFrom(SentFrom {
            endpoint: endpoint.into(),
            script: script.into(),
            module: Some(module.into()),
            function: None,
        }),
    )
}

/// The last verdict on a claim of `kind`, proposed on all captures.
fn on_all(store: &Store, kind: ClaimKind) -> Result<Option<Verdict>, String> {
    let claim = Claim {
        kind,
        premises: BTreeSet::new(),
    };
    let reply = tools::propose_on_all(store, claim, &[]).map_err(|r| r.to_string())?;
    let ledger = &store.snapshot().ledger;
    let short = reply
        .lines()
        .nth(1)
        .and_then(|row| row.split_whitespace().nth(1));
    let id = short.and_then(|short| ledger.claims_starting(short).next());
    Ok(id.and_then(|id| ledger.verdicts(id).last().cloned()))
}

#[tokio::test]
async fn a_request_chromium_sent_is_traced_to_its_module_and_held_to_come_from_there() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let (path, shop) = captured(dir.path())?;
    let store = Arc::new(Store::open(dir.path().join("l.db"))?);
    let address = format!("http://{shop}/static/js/main.js");
    let (record, tree) = recovered(&store, &path, &address).await?;

    let endpoint = format!("GET {shop}/v1/cart/{{id}}");
    let trace = tools::ask(&store, About::Trace, None, Some(&endpoint), None);
    let trace = trace.map_err(|r| r.to_string())?;
    assert!(
        trace.contains(": 2 requests with 1 stack\n"),
        "the two loads did not send one request each from the same calls:\n{trace}"
    );
    let files = ledger_os::absolute(&store.sources_dir().join(tree.as_str()))?;
    // The tree's directory is given once, and each row names its file under it.
    let line = format!(": files in {}", files.display());
    let short = (trace.lines())
        .find_map(|l| l.strip_prefix("tree ")?.strip_suffix(&*line))
        .filter(|s| tree.as_str().starts_with(s))
        .ok_or_else(|| format!("no line gives the tree's directory:\n{trace}"))?;
    let module = |name: &str| format!("{name} in {short}/{name}");
    // The fetch is in module 318, called from module 907, which webpack's `r` runs
    // from outside every module once the entry asks for it.
    let placed: Vec<(&str, bool)> = calls(&trace)
        .into_iter()
        .map(|(function, rest)| {
            let found = match function {
                "o" => {
                    rest.contains(&module("module-318.js"))
                        && rest.ends_with("`fetch(n+\"/cart/\"+e,{credentials:\"include…`")
                }
                "s" | "907" => rest.contains(&module("module-907.js")),
                "r" => rest.contains("in no module of tree"),
                _ => true,
            };
            (function, found)
        })
        .collect();
    let functions: Vec<&str> = placed.iter().map(|(function, _)| *function).collect();
    assert_eq!(functions[..4], ["o", "s", "907", "r"], "{trace}");
    assert!(placed.iter().all(|(_, found)| *found), "{trace}");
    assert!(
        calls(&trace)
            .iter()
            .any(|(_, rest)| rest.contains(&module("entry.js"))),
        "the entry's call is not placed in entry.js:\n{trace}"
    );
    let text = std::fs::read_to_string(files.join("module-318.js"))?;
    assert!(text.contains("fetch("), "{text}");

    // The claim the trace leads to holds on both requests; one naming another module
    // is refuted by one of them.
    let held = verdict(&store, &endpoint, &address, "module-318.js")?;
    assert!(
        matches!(held, Some(Verdict::Held { runs, .. }) if runs.get() == 2),
        "{held:?}"
    );
    let refuted = verdict(&store, &endpoint, &address, "module-642.js")?;
    let Some(Verdict::Refuted { counterexample }) = refuted else {
        return Err(format!("not refuted: {refuted:?}").into());
    };
    let sent: Vec<&EvidenceId> = (record.exchanges().iter())
        .filter(|sent| !sent.stack.is_empty())
        .map(|sent| &sent.exchange)
        .collect();
    assert!(
        sent.contains(&&counterexample.evidence),
        "{counterexample:?}"
    );
    assert!(
        counterexample.detail.contains("`o` at ")
            && counterexample.detail.contains(" in module-318.js"),
        "{counterexample:?}"
    );
    Ok(())
}

/// The module the WebAssembly tests compile, built from `pricing.wat` beside it.
const PRICING: &[u8] = include_bytes!("../tests/fixtures/pricing.wasm");

/// A page that compiles [`PRICING`], gives it what it imports, and sends the cart's
/// total the module works out.
const PRICED: &str = r#"<html><head><script>
const env = {now: () => Date.now(), log: () => {}, memory: new WebAssembly.Memory({initial: 1})};
WebAssembly.instantiateStreaming(fetch("/pricing.wasm"), {env})
  .then(({instance}) => fetch("/api/total?cents=" + instance.exports.total(2, 150)));
</script></head><body>shop</body></html>"#;

/// The last verdict on a `module_interface` claim, proposed on `evidence`.
fn interface(
    store: &Store,
    claim: ModuleInterface,
    evidence: &[&EvidenceId],
) -> Result<Option<Verdict>, String> {
    let claim = Claim {
        kind: ClaimKind::ModuleInterface(claim),
        premises: BTreeSet::new(),
    };
    let evidence: Vec<String> = evidence.iter().map(ToString::to_string).collect();
    let reply = tools::propose(store, claim, &evidence).map_err(|r| r.to_string())?;
    let ledger = &store.snapshot().ledger;
    let short = (reply.lines().nth(1)).and_then(|row| row.split_whitespace().nth(1));
    let id = short.and_then(|short| ledger.claims_starting(short).next());
    Ok(id.and_then(|id| ledger.verdicts(id).last().cloned()))
}

#[tokio::test]
async fn a_module_chromium_compiled_is_read_and_claims_on_its_interface_are_checked() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let chromium = std::env::var_os(web::CHROMIUM)
        .ok_or("`LEDGER_TOOL_CHROMIUM` is not set: run the tests inside `nix develop`")?;
    let port = serve(vec![
        page("/", "text/html", PRICED.into()),
        page("/pricing.wasm", "application/wasm", PRICING.to_vec()),
        page("/api/total?cents=300", "application/json", b"{}".to_vec()),
    ])?;
    let shop = format!("127.0.0.1:{port}");
    let args = Args {
        hosts: vec![shop.clone()],
        headed: false,
        out: dir.path().join("priced.session"),
        addresses: vec![format!("http://{shop}/")],
    };
    web::capture(&args, Some(|_: &str| Ok(())), Some(chromium)).map_err(|e| format!("{e:#}"))?;

    let store = Arc::new(Store::open(dir.path().join("l.db"))?);
    let path = args.out.to_str().ok_or("path")?;
    let imported = tools::add_evidence(&store, EvidenceKind::Session, path);
    let imported = imported.map_err(|r| r.to_string())?;
    assert!(imported.contains(", WebAssembly modules 1, "), "{imported}");
    let session = (store.snapshot().ledger)
        .evidence_of(EvidenceKind::Session)
        .next()
        .cloned()
        .ok_or("no session")?;
    let module = EvidenceId::of(PRICING);
    let kind = store.snapshot().ledger.evidence_kind(&module);
    assert_eq!(
        kind,
        Some(EvidenceKind::Artifact),
        "the module is no evidence"
    );
    let facts = runner::derive(Arc::clone(&store), &WASM_TOOLS, [module].into()).await;
    let facts = facts.map_err(|r| r.to_string())?;
    let read = tools::made(&store, &facts).map_err(|r| r.to_string())?;
    for line in [
        "imports 3, exports 3, memories 1: 1; custom sections: build_id, name",
        "import \"env\" \"now\"  func () -> (f64)",
        "import \"env\" \"log\"  func (i32, i32) -> ()",
        "import \"env\" \"memory\"  memory 1",
        "export \"tax_rate\"  global f32",
        "export \"total\"  func (i32, i32) -> (i32)",
        "export \"discount\"  func (f64) -> (f64)",
    ] {
        assert!(read.lines().any(|l| l == line), "{line} is not in\n{read}");
    }

    let claim = |way, from: Option<&str>, name: &str, item, signature: &str| ModuleInterface {
        module: format!("http://{shop}/pricing.wasm"),
        direction: way,
        from: from.map(Into::into),
        name: name.into(),
        item,
        signature: Some(signature.into()),
    };
    let given = [&facts, &session];
    let total = claim(
        Way::Export,
        None,
        "total",
        Item::Func,
        "(i32, i32) -> (i32)",
    );
    let held = interface(&store, total, &given)?;
    assert!(matches!(held, Some(Verdict::Held { .. })), "{held:?}");
    let memory = claim(Way::Import, Some("env"), "memory", Item::Memory, "1");
    let held = interface(&store, memory, &given)?;
    assert!(matches!(held, Some(Verdict::Held { .. })), "{held:?}");
    let wrong = claim(Way::Export, None, "total", Item::Func, "(f64) -> (f64)");
    let Some(Verdict::Refuted { counterexample }) = interface(&store, wrong, &given)? else {
        return Err("the wrong signature was not refuted".into());
    };
    assert_eq!(
        counterexample.detail,
        "the module exports `total`, a func `(i32, i32) -> (i32)`, not `(f64) -> (f64)`"
    );
    Ok(())
}

/// The key the trader's page signs its orders with. It is in the page's script, where an
/// agent would find it and add it as a secret.
const KEY: &str = "order-signing-key-0001";
/// The CSRF value the first page sets, the token the login gives, and its session cookie.
const CSRF: &str = "csrf-5f1e0d2a9b84c37e";
const TOKEN: &str = "tok-7d1e4b9a2c6f0e83b5d1";
const SID: &str = "sid-6b1e9d3f0a2c4e58";

/// A trader's page. It signs in with the CSRF value its cookie holds, asks for a quote and
/// places an order over GraphQL with the token the login gave, listens for prices on a
/// socket, then sends an order signed with HMAC-SHA256, each step once the last is done.
const TRADER: &str = r#"<html><head><script>
const csrf = document.cookie.split("; ").find((c) => c.startsWith("csrf=")).slice(5);
const post = (path, headers, body) => fetch(path, {
  method: "POST",
  headers: {"content-type": "application/json", ...headers},
  body: typeof body === "string" ? body : JSON.stringify(body),
}).then((r) => r.json());
const prices = (token) => new Promise((closed) => {
  const socket = new WebSocket(`ws://${location.host}/live`);
  let seen = 0;
  socket.onopen = () => {
    socket.send(JSON.stringify({type: "auth", token}));
    socket.send(JSON.stringify({type: "subscribe", channel: "prices"}));
  };
  socket.onmessage = ({data}) => {
    if (JSON.parse(data).type === "price" && ++seen === 3) socket.close();
  };
  socket.onclose = closed;
});
const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
async function trade() {
  const login = {user: "ann", password: "correct-horse-battery"};
  const {token} = await post("/api/login", {"x-csrf-token": csrf}, login);
  const bearer = {authorization: `Bearer ${token}`};
  await post("/graphql", bearer, {
    operationName: "Quote",
    query: "query Quote($symbol: String!) { quote(symbol: $symbol) { symbol price } }",
    variables: {symbol: "ABC"},
  });
  await post("/graphql", bearer, {
    operationName: "PlaceOrder",
    query: "mutation PlaceOrder($symbol: String!, $quantity: Int!) { placeOrder(symbol: $symbol, quantity: $quantity) { id } }",
    variables: {symbol: "ABC", quantity: 2},
  });
  await prices(token);
  const order = JSON.stringify({symbol: "ABC", quantity: 2});
  const text = new TextEncoder();
  const hmac = {name: "HMAC", hash: "SHA-256"};
  const key = await crypto.subtle.importKey("raw", text.encode("SIGNING_KEY"), hmac, false, ["sign"]);
  const signature = hex(await crypto.subtle.sign("HMAC", key, text.encode(order)));
  await post("/api/order", {...bearer, "x-signature": signature}, order);
}
trade();
</script></head><body>trader</body></html>"#;

/// Chromium loads the trader's page from its site on loopback until it settles, and
/// writes what it recorded to `out`; the site's host.
fn traded(out: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let chromium = std::env::var_os(web::CHROMIUM)
        .ok_or("`LEDGER_TOOL_CHROMIUM` is not set: run the tests inside `nix develop`")?;
    let http = |line: &str, holds, status, lines: &[String], body: &str| Route {
        line: line.into(),
        holds,
        answer: Answer::Http(status, lines.to_vec(), body.into()),
    };
    let json = || "content-type: application/json".to_owned();
    let text = |text: &str| tungstenite::Message::text(text);
    let price = |p: f64| {
        text(&format!(
            r#"{{"type": "price", "symbol": "ABC", "price": {p}}}"#
        ))
    };
    let csrf = format!("set-cookie: csrf={CSRF}; Path=/; SameSite=Strict");
    let sid = format!("set-cookie: sid={SID}; Path=/; HttpOnly; SameSite=Strict");
    let port = serve(vec![
        http(
            "GET /",
            "",
            "200 OK",
            &["content-type: text/html".into(), csrf],
            &TRADER.replace("SIGNING_KEY", KEY),
        ),
        http(
            "POST /api/login",
            "",
            "200 OK",
            &[json(), sid],
            &format!(r#"{{"token": "{TOKEN}", "expires_in": 3600}}"#),
        ),
        http(
            "POST /graphql",
            r#""operationName":"Quote""#,
            "200 OK",
            &[json()],
            r#"{"data": {"quote": {"symbol": "ABC", "price": 101.5}}}"#,
        ),
        http(
            "POST /graphql",
            r#""operationName":"PlaceOrder""#,
            "200 OK",
            &[json()],
            r#"{"data": {"placeOrder": {"id": "order-0001"}}}"#,
        ),
        Route {
            line: "GET /live".into(),
            holds: "",
            answer: Answer::Socket(
                2,
                vec![
                    text(r#"{"type": "ack", "channel": "prices"}"#),
                    price(101.5),
                    price(101.75),
                    price(101.25),
                ],
            ),
        },
        http(
            "POST /api/order",
            "",
            "201 Created",
            &[json()],
            r#"{"id": "order-0002"}"#,
        ),
    ])?;
    let site = format!("127.0.0.1:{port}");
    let args = Args {
        hosts: vec![site.clone()],
        headed: false,
        out: out.to_owned(),
        addresses: vec![format!("http://{site}/")],
    };
    web::capture(&args, Some(|_: &str| Ok(())), Some(chromium)).map_err(|e| format!("{e:#}"))?;
    Ok(site)
}

/// The ids of the captures of `endpoint`, as `ask about=evidence` lists them.
fn captures(store: &Store, endpoint: &str) -> Result<Vec<String>, String> {
    let listed = tools::ask(store, About::Evidence, None, Some(endpoint), None);
    let listed = listed.map_err(|r| r.to_string())?;
    let ids = (listed.lines()).filter_map(|row| row.strip_prefix("evidence ")?.split(' ').next());
    Ok(ids.map(str::to_owned).collect())
}

/// Whether `ask about=playbooks` lists the playbook `id`.
fn listed(store: &Store, id: &str) -> Result<bool, String> {
    let all = tools::ask(store, About::Playbooks, None, None, None).map_err(|r| r.to_string())?;
    Ok(all.lines().any(|row| row.starts_with(&format!("{id}  "))))
}

/// `ask about=flows` on the quote names the login's response as where its token and its
/// session cookie came from, and a flow claim on the token holds where a wrong one fails.
fn signed_in(store: &Store, shop: &str) -> TestResult {
    let logins = captures(store, &format!("POST {shop}/api/login"))?;
    let quotes = captures(
        store,
        &format!("POST {shop}/graphql body.operationName=Quote"),
    )?;
    let ([login], [quote]) = (logins.as_slice(), quotes.as_slice()) else {
        return Err(format!("not one login and one quote: {logins:?}, {quotes:?}").into());
    };
    let flows = tools::ask(store, About::Flows, None, Some(quote), None);
    let flows = flows.map_err(|r| r.to_string())?;
    let login_gave = format!("from the response of evidence {login} (POST {shop}/api/login, ");
    for (place, there) in [
        ("header:authorization", "body:/token"),
        ("cookie:sid", "set-cookie:sid"),
    ] {
        let from_login = |row: &&str| {
            row.starts_with(&format!("{place}  "))
                && row.contains(&login_gave)
                && row.ends_with(&format!(" at {there}"))
        };
        assert!(
            flows.lines().any(|row| from_login(&row)),
            "{place} did not come from the login's {there}:\n{flows}"
        );
    }
    let token = |source_place: &str| {
        ClaimKind::FlowsFrom(FlowsFrom {
            endpoint: format!("POST {shop}/graphql"),
            place: "header:authorization".into(),
            source: format!("POST {shop}/api/login"),
            source_place: source_place.into(),
        })
    };
    let held = on_all(store, token("body:/token"))?;
    assert!(
        matches!(held, Some(Verdict::Held { runs, .. }) if runs.get() == 2),
        "{held:?}"
    );
    let wrong = on_all(store, token("set-cookie:sid"))?;
    assert!(matches!(wrong, Some(Verdict::Refuted { .. })), "{wrong:?}");
    Ok(())
}

/// A claim on each GraphQL operation holds and one of the wrong type fails; the graphql
/// playbook is listed until each operation has a claim. The order's variables hold too.
fn operations(store: &Store, shop: &str) -> TestResult {
    let operation = |name: &str, operation_type, field: &str| {
        ClaimKind::GraphqlOperation(GraphqlOperation {
            endpoint: format!("POST {shop}/graphql"),
            operation: name.into(),
            operation_type,
            fields: [field.to_owned()].into(),
        })
    };
    let quote = on_all(store, operation("Quote", OperationType::Query, "quote"))?;
    assert!(matches!(quote, Some(Verdict::Held { .. })), "{quote:?}");
    let wrong = on_all(
        store,
        operation("PlaceOrder", OperationType::Query, "placeOrder"),
    )?;
    let Some(Verdict::Refuted { counterexample }) = wrong else {
        return Err(format!("the wrong type was not refuted: {wrong:?}").into());
    };
    assert!(
        counterexample.detail.contains("`PlaceOrder` is a mutation"),
        "{counterexample:?}"
    );
    assert!(
        listed(store, "graphql")?,
        "an operation with no claim is left"
    );
    let order = on_all(
        store,
        operation("PlaceOrder", OperationType::Mutation, "placeOrder"),
    )?;
    assert!(matches!(order, Some(Verdict::Held { .. })), "{order:?}");
    assert!(!listed(store, "graphql")?, "every operation has a claim");
    let variables = ClaimKind::RequestBodySchema(RequestBodySchema {
        endpoint: format!("POST {shop}/graphql body.operationName=PlaceOrder"),
        schema: json!({"required": ["variables"], "properties": {"variables": {
            "required": ["symbol", "quantity"],
            "properties": {"quantity": {"type": "integer"}},
        }}}),
    });
    let held = on_all(store, variables)?;
    assert!(matches!(held, Some(Verdict::Held { .. })), "{held:?}");
    Ok(())
}

/// Claims on one kind of message each way hold on the socket, and a wrong one fails.
fn messages(store: &Store, shop: &str) -> TestResult {
    let message = |kind: &str, direction, schema| {
        ClaimKind::MessageSchema(MessageSchema {
            endpoint: format!("WS {shop}/live body.type={kind}"),
            direction,
            schema,
        })
    };
    let token = json!({"required": ["token"], "properties": {"token": {"type": "string"}}});
    let auth = on_all(store, message("auth", Direction::Sent, token))?;
    assert!(
        matches!(auth, Some(Verdict::Held { runs, .. }) if runs.get() == 1),
        "{auth:?}"
    );
    let price =
        json!({"required": ["symbol", "price"], "properties": {"price": {"type": "number"}}});
    let prices = on_all(store, message("price", Direction::Received, price))?;
    assert!(
        matches!(prices, Some(Verdict::Held { runs, .. }) if runs.get() == 3),
        "{prices:?}"
    );
    let named = json!({"properties": {"price": {"type": "string"}}});
    let wrong = on_all(store, message("price", Direction::Received, named))?;
    let Some(Verdict::Refuted { counterexample }) = wrong else {
        return Err(format!("the wrong schema was not refuted: {wrong:?}").into());
    };
    // The page's two messages, the ack, then the first price.
    assert!(
        counterexample
            .detail
            .starts_with("message 4 of 6 on the socket"),
        "{counterexample:?}"
    );
    Ok(())
}

/// The order's signature is HMAC-SHA256 of its body, in hex, with the page's key.
fn signed(store: &Store, shop: &str, dir: &Path) -> TestResult {
    let file = dir.join("order.key");
    std::fs::write(&file, KEY)?;
    let path = file.to_str().ok_or("path")?;
    tools::add_evidence(store, EvidenceKind::Secret, path).map_err(|r| r.to_string())?;
    let signature = ClaimKind::RequestSignature(RequestSignature {
        endpoint: format!("POST {shop}/api/order"),
        header: "x-signature".into(),
        algorithm: SigAlgorithm::HmacSha256,
        encoding: SigEncoding::Hex,
        key: EvidenceId::of(KEY.as_bytes()),
        signed: Vec::new(),
    });
    let held = on_all(store, signature)?;
    assert!(
        matches!(held, Some(Verdict::Held { runs, .. }) if runs.get() == 1),
        "{held:?}"
    );
    Ok(())
}

#[test]
fn a_login_graphql_and_a_socket_chromium_recorded_are_traced_and_checked() -> TestResult {
    let dir = tempfile::tempdir()?;
    // A directory in `LEDGER_TEST_KEEP` keeps the session checked here, for a model to read after.
    let kept = std::env::var_os("LEDGER_TEST_KEEP").map(PathBuf::from);
    let out = kept.as_deref().unwrap_or(dir.path()).join("trader.session");
    let shop = traded(&out)?;
    let store = Store::open(dir.path().join("l.db"))?;
    let path = out.to_str().ok_or("path")?;
    tools::add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
    for id in ["sessions-and-login", "graphql", "websocket"] {
        assert!(listed(&store, id)?, "{id} is not listed");
    }
    signed_in(&store, &shop)?;
    operations(&store, &shop)?;
    messages(&store, &shop)?;
    signed(&store, &shop, dir.path())
}
