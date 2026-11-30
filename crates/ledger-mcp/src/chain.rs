//! The whole chain on what a real browser records: Chromium from the flake loads a page
//! on loopback whose bundle sends a request, the session is imported, Wakaru recovers
//! the bundle's modules, the request is traced to the module that sent it, and a
//! claim that the endpoint's requests are sent from there is checked. Lines,
//! columns, byte offsets and module ranges all meet here, so this is where they are
//! proven on positions the browser counted, not on ones written by hand.
//!
//! And the same for a WebAssembly module: Chromium compiles it, the session keeps its
//! bytes, wasm-tools reads its interface, and a claim on it is checked.

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use ledger_cli::web::{self, Args};
use ledger_core::module_facts::{Item, Way};
use ledger_core::{
    Claim, ClaimKind, EvidenceId, EvidenceKind, ModuleInterface, SentFrom, Session, Verdict,
};
use ledger_store::Store;

use crate::runner::{self, WAKARU, WASM_TOOLS};
use crate::tools::{self, About};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The bundle of the Wakaru tests, its API's base address made relative so that its
/// request goes to the page's own host: no other host is approved.
fn bundle() -> String {
    let bundle = include_str!("../tests/fixtures/cart.bundle.js");
    bundle.replace("https://api.shop.example/v1", "/v1")
}

/// A site on a loopback port that answers each path from a table.
fn serve(pages: Vec<(&'static str, &'static str, Vec<u8>)>) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let pages = Arc::new(pages);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let pages = Arc::clone(&pages);
            std::thread::spawn(move || answer(&stream, &pages));
        }
    });
    Ok(port)
}

fn answer(stream: &TcpStream, pages: &[(&str, &str, Vec<u8>)]) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let (mut line, mut rest) = (String::new(), String::new());
    reader.read_line(&mut line)?;
    // The rest of the head ends at an empty line.
    while reader.read_line(&mut rest)? > 2 {
        rest.clear();
    }
    let path = line.split_whitespace().nth(1).unwrap_or_default();
    let found = pages.iter().find(|(at, ..)| *at == path);
    let (status, kind, body) = found.map_or(("404 Not Found", "text/plain", &[][..]), |page| {
        ("200 OK", page.1, page.2.as_slice())
    });
    write!(
        &mut &*stream,
        "HTTP/1.1 {status}\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )?;
    (&mut &*stream).write_all(body)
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
    let page =
        r#"<html><head><script src="/static/js/main.js"></script></head><body>shop</body></html>"#;
    let port = serve(vec![
        ("/", "text/html", page.into()),
        (
            "/static/js/main.js",
            "text/javascript; charset=utf-8",
            bundle().into_bytes(),
        ),
        (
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
    let claim = Claim {
        kind: ClaimKind::SentFrom(SentFrom {
            endpoint: endpoint.into(),
            script: script.into(),
            module: Some(module.into()),
            function: None,
        }),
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
        ("/", "text/html", PRICED.into()),
        ("/pricing.wasm", "application/wasm", PRICING.to_vec()),
        ("/api/total?cents=300", "application/json", b"{}".to_vec()),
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
