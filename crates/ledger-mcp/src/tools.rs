//! The five verbs as plain synchronous functions over a `Store`. Everything an
//! agent reads is produced here: short, paged, and stamped with the sequence
//! number it was computed at.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::io::Read as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ledger_checkers::rerun::{Build, Outcome, rerun};
use ledger_checkers::{
    CHECKERS, CheckError, MAX_PARSED_EVIDENCE, capture_for, check_claim, checker_of, covered,
    endpoint_of, endpoints_of, har_exchanges, is_about, socket_is_about,
};
use ledger_core::changes::{Endpoints, Modules, ScriptChange, Side, Sockets, Version, compare};
use ledger_core::code_facts::{named_in, uncaptured};
use ledger_core::flow;
use ledger_core::session::{
    Direction, Frame, MAX_STACK, Module, Place, Script, Sent, Socket, SourceMap,
};
use ledger_core::source_tree::{ModulePath, Split};
use ledger_core::traffic::{self, Indexed};
use ledger_core::{
    BinaryFacts, Capture, CheckerRef, Claim, ClaimId, ClaimKind, CodeFacts, CoreError, Endpoint,
    Event, EvidenceId, EvidenceKind, HttpExchange, HttpRequest, Ledger, ModuleFacts, Session,
    SourceTree, Status, TechnologyFacts, Verdict, admit, url_host_and_path,
};
use ledger_store::{Snapshot, Store, StoreError};
use schemars::JsonSchema;

use crate::playbooks;
use crate::runner::{self, Adapter, RIZIN};

/// Rows per page of any list.
pub const PAGE: usize = 50;
/// Characters of an id shown to agents. Any unique prefix is accepted back.
const SHORT: usize = 12;
/// Stacks on a page of `ask about=trace`; each takes a line per call.
const STACKS: usize = 5;
/// Calls of a stack an endpoint's trace shows, innermost first, before the rest are
/// counted and the trace of one of its captures is named for them.
const CALLS: usize = 8;
/// Characters of a script shown where a call is: a module is laid out anew, so this is
/// how the call is found in it.
const AT_CALL: usize = 40;
/// Characters of a function's name shown, as the browser recorded it.
const FUNCTION: usize = 60;
/// Longest sentence shown in a row.
const SENTENCE: usize = 160;
/// Verdicts and premises listed by `explain` before it summarises the rest.
const LISTED: usize = 5;
/// Differences from a refuted claim listed before the rest are counted.
const SHOWN: usize = 3;
/// Addresses no capture shows that the reply to code facts lists before it counts the rest.
const UNCAPTURED: usize = 10;
const CHECK_LIMIT: Duration = Duration::from_secs(5);
/// Largest HAR file `add_evidence` reads. A HAR file records a whole browser session,
/// many exchanges each within [`MAX_PARSED_EVIDENCE`], so it may be larger than any
/// one capture; it is parsed whole, which takes a few times its size in memory.
const MAX_HAR: u64 = 256 << 20;
/// Largest live capture `add_evidence` reads: its first line and its memory.
const MAX_CAPTURE: u64 = (Capture::MAX_HEADER + Capture::MAX_MEMORY) as u64;

/// A refusal an agent can act on: a stable code, what it is about, and what to do next.
#[derive(Debug)]
pub struct Rejection {
    pub code: &'static str,
    pub subject: String,
    pub message: String,
    pub next: &'static str,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            code,
            subject,
            message,
            next,
        } = self;
        write!(f, "{code} [{subject}]: {message} Next: {next}")
    }
}

pub fn reject(
    code: &'static str,
    subject: impl fmt::Display,
    message: impl fmt::Display,
    next: &'static str,
) -> Rejection {
    Rejection {
        code,
        subject: short(&subject.to_string()).to_owned(),
        message: message.to_string(),
        next,
    }
}

impl From<StoreError> for Rejection {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Core(CoreError::Inadmissible(why)) => reject(
                "claim_inadmissible",
                "claim",
                format!("{why}."),
                "Fix the claim and propose it again.",
            ),
            StoreError::Core(CoreError::UnknownClaim(id)) => unknown_claim(id.as_str()),
            StoreError::Core(CoreError::UnknownEvidence(id)) => unknown_evidence(id.as_str()),
            StoreError::Corrupt(id) => reject(
                "evidence_corrupt",
                id,
                "The stored file no longer matches its hash.",
                "Add the capture again from its original file and tell the human.",
            ),
            StoreError::OtherKind(id, kind) => reject(
                "evidence_other_kind",
                id,
                format!(
                    "These bytes are already stored as {}, and stored evidence keeps its kind.",
                    kind_name(kind)
                ),
                "Nothing was recorded. Cite the evidence under the kind it has, or tell the human if that kind is wrong.",
            ),
            StoreError::Io(e) => reject(
                "evidence_unreadable",
                "path",
                format!("{e}."),
                "Check that the path is a local file this server can read.",
            ),
            other => reject(
                "store_failed",
                "ledger",
                format!("{other}."),
                "Nothing was recorded. Retry once, then tell the human.",
            ),
        }
    }
}

impl From<CheckError> for Rejection {
    fn from(e: CheckError) -> Self {
        let next = "The claim is filed but unchecked. Propose it again with evidence of the right kind and format.";
        match e {
            CheckError::WrongEvidence(kind) => reject(
                "evidence_wrong_kind",
                format!("{kind:?}"),
                "This kind of evidence cannot check this kind of claim.",
                next,
            ),
            CheckError::Malformed(id, _) => reject(
                "evidence_malformed",
                id,
                "The file is not in the format its kind requires.",
                next,
            ),
            CheckError::MissingKey(id) => reject(
                "key_missing",
                id,
                "The claim's key is not secret evidence in this ledger.",
                "Add the key file with add_evidence kind=secret and cite its id as `key`.",
            ),
            CheckError::NotApplicable(id, what) => reject(
                "evidence_not_applicable",
                id,
                format!("It is {what}, which the claim says nothing about."),
                "The claim is filed but unchecked. Replay only evidence the claim is about: captures of its endpoint and status, an analysis that recovered its caller, code or module facts with the session that loaded their script or module, or sessions with the captures they recorded.",
            ),
            CheckError::ScriptMissing(id) => reject(
                "script_missing",
                id,
                "The claim names a module, and placing a call in one needs the source of this script, which was not given.",
                "The claim is filed but unchecked. Propose it again with all_captures=true, which gives each script and its tree.",
            ),
            CheckError::TreeMissing(id) => reject(
                "tree_missing",
                id,
                "The claim names a module, and no source tree recovered from this script was given.",
                "The claim is filed but unchecked. Recover one with add_evidence kind=source_tree tool=wakaru inputs=[\"<this script's id>\"], then propose it again with all_captures=true.",
            ),
            CheckError::TooLarge(id, size, max) => reject(
                "evidence_too_large",
                id,
                format!("{size} bytes, limit {max}."),
                next,
            ),
            CheckError::InvalidClaim(why) => reject(
                "claim_uncheckable",
                "claim",
                format!("{why}."),
                "Fix the claim and propose it again.",
            ),
        }
    }
}

fn unknown_claim(text: &str) -> Rejection {
    reject(
        "claim_unknown",
        text,
        "No claim has this id.",
        "Use ask with about=all to list claims, or propose the claim first.",
    )
}

/// An evidence kind as agents write it, `memory_snapshot`, not as the code names it.
pub fn kind_name(kind: EvidenceKind) -> String {
    let kind = rmcp::serde_json::to_value(kind).unwrap_or_default();
    kind.as_str().unwrap_or("another kind").to_owned()
}

pub fn unknown_evidence(text: &str) -> Rejection {
    reject(
        "evidence_unknown",
        text,
        "No evidence has this id.",
        "Call add_evidence with the capture file first.",
    )
}

/// An id in the short form shown to agents; anything that is not an id is left alone.
fn short(id: &str) -> &str {
    if id.len() > SHORT && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        &id[..SHORT]
    } else {
        id
    }
}

/// The one id starting with `text`, or a rejection saying why there is not exactly one.
fn only<'a, T: fmt::Display>(
    mut matches: impl Iterator<Item = &'a T>,
    text: &str,
    unknown: fn(&str) -> Rejection,
) -> Result<&'a T, Rejection> {
    // Every id starts with the empty string, so it would name the only one there is.
    if text.is_empty() {
        return Err(unknown(text));
    }
    match (matches.next(), matches.next()) {
        (Some(id), None) => Ok(id),
        (None, _) => Err(unknown(text)),
        (Some(_), Some(_)) => Err(reject(
            "id_ambiguous",
            text,
            "More than one id starts with this.",
            "Give more characters of the id.",
        )),
    }
}

fn find_claim(ledger: &Ledger, text: &str) -> Result<ClaimId, Rejection> {
    only(ledger.claims_starting(text), text, unknown_claim).cloned()
}

const fn word(status: Status) -> &'static str {
    match status {
        Status::Unchecked => "unchecked",
        Status::Held => "held",
        Status::Refuted => "refuted",
        Status::Inconclusive => "inconclusive",
        Status::Blocked => "on_hold",
        Status::Retracted => "retracted",
    }
}

fn row(id: &ClaimId, claim: &Claim, status: Status) -> String {
    let mut sentence = claim.sentence();
    if let Some((at, _)) = sentence.char_indices().nth(SENTENCE) {
        sentence.truncate(at);
        sentence.push('…');
    }
    format!("{:<12} {}  {sentence}", word(status), short(id.as_str()))
}

fn row_of(ledger: &Ledger, id: &ClaimId) -> String {
    match (ledger.claim(id), ledger.status(id)) {
        (Some(claim), Some(status)) => row(id, claim, status),
        _ => format!("unknown      {}", short(id.as_str())),
    }
}

/// The first premise that does not hold: the reason a claim is on hold.
fn holding(ledger: &Ledger, claim: &Claim) -> Option<String> {
    claim.premises.iter().find_map(|p| {
        let status = ledger.status(p)?;
        (status != Status::Held)
            .then(|| format!("waiting on {} ({})", short(p.as_str()), word(status)))
    })
}

/// Checks being run right now, by what identifies them: claim, evidence and checker.
static RUNNING: Mutex<BTreeMap<String, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());

/// A place in line for one check. Dropping it lets the next request for the same check in,
/// and clears the entry once nobody is waiting, whichever way the check ended.
struct Turn {
    key: String,
    gate: Arc<Mutex<()>>,
}

impl Turn {
    fn at(claim: &ClaimId, read: &BTreeSet<EvidenceId>, checker: &CheckerRef) -> Self {
        let read: Vec<&str> = read.iter().map(EvidenceId::as_str).collect();
        let key = format!(
            "{claim}|{}@{}|{}",
            checker.id,
            checker.version,
            read.join(",")
        );
        let mut running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
        let gate = Arc::clone(running.entry(key.clone()).or_default());
        Self { key, gate }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
        // The table and this turn hold one reference each when nobody else is in line.
        if Arc::strong_count(&self.gate) == 2 {
            running.remove(&self.key);
        }
    }
}

/// One line saying which refuted claim this one replaces and what it gave up, if any.
fn lineage(ledger: &Ledger, id: &ClaimId) -> Option<String> {
    let (earlier, revision) = ledger.revised_from(id)?;
    let shown = |items: &[String]| {
        let first: Vec<&str> = items.iter().take(SHOWN).map(String::as_str).collect();
        match items.len().saturating_sub(SHOWN) {
            0 => first.join("; "),
            more => format!("{}; and {more} more", first.join("; ")),
        }
    };
    let earlier = short(earlier.as_str());
    Some(
        match (revision.weaker.is_empty(), revision.other.is_empty()) {
            (false, true) => format!("weaker than refuted {earlier}: {}", shown(&revision.weaker)),
            (false, false) => format!(
                "replaces refuted {earlier}; weaker in: {}; also changed: {}",
                shown(&revision.weaker),
                shown(&revision.other)
            ),
            _ => format!(
                "replaces refuted {earlier}; changed: {}",
                shown(&revision.other)
            ),
        },
    )
}

fn stamp(snapshot: &Snapshot, body: &str) -> String {
    format!("seq {}\n{body}", snapshot.seq)
}

/// Replays a filed claim on `evidence` and records the verdict. Returns true, and
/// replays nothing, if that verdict is recorded already.
fn check(
    store: &Store,
    id: &ClaimId,
    kind: &ClaimKind,
    evidence: &[EvidenceId],
) -> Result<bool, Rejection> {
    // A check is the same check if the claim, the evidence it reads and the checker's
    // version are the same; its recorded verdict then stands and nothing is replayed.
    // An inconclusive verdict is not reused: it may only have run out of time.
    let checker = checker_of(kind);
    let read: BTreeSet<EvidenceId> = evidence.iter().cloned().collect();
    // Two requests for the same check share one run: the second waits here, then
    // finds the first one's verdict recorded.
    let turn = Turn::at(id, &read, &checker);
    let _mine = turn.gate.lock().unwrap_or_else(PoisonError::into_inner);
    // The snapshot is let go at the end of this statement: see `propose`.
    let (reused, kinds): (bool, Vec<_>) = {
        let ledger = &store.snapshot().ledger;
        let recorded = ledger.checked(id, &read, &checker);
        (
            recorded.is_some_and(|v| !matches!(v, Verdict::Inconclusive { .. })),
            evidence.iter().map(|e| ledger.evidence_kind(e)).collect(),
        )
    };
    if reused {
        return Ok(true);
    }
    let mut mapped = Vec::with_capacity(evidence.len());
    for (e, kind) in evidence.iter().zip(kinds) {
        let unknown = || unknown_evidence(e.as_str());
        let kind = kind.ok_or_else(unknown)?;
        mapped.push((e.clone(), kind, store.evidence(e)?.ok_or_else(unknown)?));
    }
    let raw: Vec<_> = (mapped.iter())
        .map(|(e, kind, bytes)| (e.clone(), *kind, &bytes[..]))
        .collect();
    let verdict = check_claim(id, kind, &raw, CHECK_LIMIT)?;
    store.append(Event::Checked {
        claim: id.clone(),
        evidence: read,
        verdict,
        checker: Some(checker),
    })?;
    Ok(false)
}

/// The claim `propose` was given, read here and not by the protocol, so that one that
/// does not read is refused with a next step.
///
/// # Errors
/// It is not an object with the `kind` of a claim and that kind's fields.
pub fn claim_of(given: rmcp::serde_json::Value) -> Result<Claim, Rejection> {
    let nested = given.get("claim").is_some();
    rmcp::serde_json::from_value(given).map_err(|e| {
        let next = if nested {
            "This claim holds another `claim`: give the claim itself as `claim`, an object with its `kind`, and put `evidence` and `all_captures` beside `claim`, not inside it."
        } else {
            "A claim is an object with its `kind` and that kind's fields, as the propose schema lists them; `evidence` and `all_captures` go beside `claim`, not inside it."
        };
        reject("claim_malformed", "claim", format!("{e}."), next)
    })
}

/// Files a claim, and replays it against `evidence` if any is given.
///
/// # Errors
/// The claim, its premises or the evidence are refused; nothing is recorded
/// unless the rejection says the claim was filed.
pub fn propose(store: &Store, mut claim: Claim, evidence: &[String]) -> Result<String, Rejection> {
    let before = store.snapshot();
    let ledger = &before.ledger;
    // The gate: a claim may only rest on claims that exist and are not refuted.
    let mut premises = BTreeSet::new();
    for given in &claim.premises {
        let text = given.as_str();
        let premise = only(ledger.claims_starting(text), text, |text| {
            reject(
                "premise_unknown",
                text,
                "No claim has this id.",
                "Propose the premise first, or drop it from this claim.",
            )
        })?;
        if ledger.status(premise) == Some(Status::Refuted) {
            return Err(reject(
                "premise_refuted",
                premise,
                "This premise has a counterexample.",
                "Do not build on it. Use explain to see the counterexample.",
            ));
        }
        premises.insert(premise.clone());
    }
    claim.premises = premises;
    let mut evidence: Vec<EvidenceId> = (evidence.iter())
        .map(|text| only(ledger.evidence_starting(text), text, unknown_evidence).cloned())
        .collect::<Result<_, _>>()?;
    // A signing key is cited by id, never written into the claim. It is read
    // by every check of the claim, so it counts as evidence of that check.
    if let ClaimKind::RequestSignature(signature) = &mut claim.kind {
        const NEXT: &str =
            "Add the key file with add_evidence kind=secret and cite its id as `key`.";
        let text = signature.key.to_string();
        let found = only(ledger.evidence_starting(&text), &text, |text| {
            reject("key_unknown", text, "No evidence has this id.", NEXT)
        });
        let key = found?.clone();
        if ledger.evidence_kind(&key) != Some(EvidenceKind::Secret) {
            let message = "This evidence is not of kind secret.";
            return Err(reject("key_not_secret", &key, message, NEXT));
        }
        if !evidence.is_empty() && !evidence.contains(&key) {
            evidence.push(key.clone());
        }
        signature.key = key;
    }
    let claim = admit(claim).map_err(StoreError::Core)?;
    let id = claim.get().id().map_err(StoreError::Core)?;
    let kind = claim.get().kind.clone();
    // The snapshot is let go before any write: while a reader still holds an old
    // snapshot, every write has to copy the whole ledger.
    drop(before);
    tracing::info!(claim = %id, "proposing");
    store.append(Event::Proposed { claim })?;

    let reused = !evidence.is_empty() && check(store, &id, &kind, &evidence)?;
    let after = store.snapshot();
    let mut out = row_of(&after.ledger, &id);
    // The first refutation is why the claim is refuted, whatever was checked after it.
    let refuted = (after.ledger.current_verdicts(&id))
        .find(|(v, counts)| *counts && matches!(v, Verdict::Refuted { .. }));
    if let Some((Verdict::Refuted { counterexample: c }, _)) = refuted {
        let _ = write!(
            out,
            "\nrefuted by {}: {}",
            short(c.evidence.as_str()),
            c.detail
        );
    }
    let held = after
        .ledger
        .current_verdicts(&id)
        .filter(|(_, counts)| *counts);
    if let Some((
        Verdict::Held {
            runs,
            skipped: Some(n),
        },
        _,
    )) = held.last()
    {
        let _ = write!(
            out,
            "\nheld on {runs} runs; {n} more of the captures it is about had nothing to check"
        );
    }
    if reused {
        out.push_str("\nalready checked on exactly this evidence; not replayed");
    }
    if let Some(line) = lineage(&after.ledger, &id) {
        let _ = write!(out, "\n{line}");
    }
    Ok(stamp(&after, &out))
}

/// [`propose`] on every capture in the ledger that the claim is about: its endpoint
/// with its scope, and the responses it covers, or for a message claim the sockets at
/// its address with a message it keeps; for a claim checked on sessions, with the
/// sessions that recorded them. The agent does not have to pick them out, and a
/// capture of another status cannot get in by mistake. For claims about snapshots,
/// which are not indexed by what they show, it files the claim unchecked.
///
/// A claim of a kind no capture or socket is ever about, such as one read from a
/// tool's facts, is replayed on the evidence `named` instead. A web claim that no
/// capture in this ledger is about is filed unchecked, whatever is named.
///
/// # Errors
/// As [`propose`].
pub fn propose_on_all(store: &Store, claim: Claim, named: &[String]) -> Result<String, Rejection> {
    let mut about = Vec::new();
    // The operation of a GraphQL claim, and how many captures name it with no document.
    let operation = match &claim.kind {
        ClaimKind::GraphqlOperation(c) => Some(c.operation.clone()),
        _ => None,
    };
    let bare = std::cell::Cell::new(0);
    if let ClaimKind::MessageSchema(_) = &claim.kind {
        // Sockets are few and not indexed: each is read.
        let sockets: Vec<EvidenceId> = (store.snapshot().ledger)
            .evidence_of(EvidenceKind::Socket)
            .cloned()
            .collect();
        for id in sockets {
            if socket_is_about(&claim.kind, &stored_socket(store, &id)?) {
                about.push(id.to_string());
            }
        }
    }
    // A claim about snapshots or binaries has no endpoint, and no capture is about it;
    // a flow claim has two.
    {
        let ledger = &store.snapshot().ledger;
        let mut seen = BTreeSet::new();
        for endpoint in endpoints_of(&claim.kind).filter_map(|e| Endpoint::parse(e).ok()) {
            let keep = |e: &HttpExchange| {
                let about = is_about(&claim.kind, e);
                if !about && operation.is_some() && traffic::graphql(&e.request).1.is_none() {
                    bare.set(bare.get() + 1);
                }
                about
            };
            let found = captures_where(store, ledger, &endpoint, Some(&claim.kind), keep)?;
            about.extend(found.into_iter().filter(|id| seen.insert(id.clone())));
        }
    }
    let found = about.len();
    let never_about = endpoints_of(&claim.kind).next().is_none()
        && !matches!(claim.kind, ClaimKind::MessageSchema(_));
    if never_about && !named.is_empty() {
        return propose(store, claim, named);
    }
    match &claim.kind {
        ClaimKind::SentFrom(sent) => {
            about = sent_from_evidence(store, &store.snapshot().ledger, sent, about);
        }
        // A flow claim is checked in the order its sessions sent their requests.
        ClaimKind::FlowsFrom(_) => {
            about = recorded_by_sessions(store, &store.snapshot().ledger, about, |_, _| {});
        }
        _ => {}
    }
    let recorded = about.len();
    let flows = matches!(claim.kind, ClaimKind::FlowsFrom(_));
    let mut out = propose(store, claim, &about)?;
    if found == 0 {
        out.push_str("\nno capture in this ledger is about this claim");
    } else if recorded == 0 && flows {
        out.push_str("\nno session in this ledger recorded the captures this claim is about, so the order they were sent in is unknown: add the session they were captured in with add_evidence kind=session");
    } else if recorded == 0 {
        out.push_str("\nno session in this ledger recorded what sent the captures this claim is about: add the session they were captured in with add_evidence kind=session");
    }
    let bare = bare.get();
    if let (Some(operation), 1..) = (operation, bare) {
        let (captures, name, carry, are) = if bare == 1 {
            ("capture", "names", "carries", "it is")
        } else {
            ("captures", "name", "carry", "they are")
        };
        let _ = write!(
            out,
            "\n{bare} {captures} that {name} `{operation}` {carry} no document, as a persisted query does, so {are} not about this claim; claim bodies and responses with request_body_schema and response_schema"
        );
    }
    Ok(out)
}

/// Each session that recorded one of `captures`, and those of them it recorded, with
/// what `also` adds for a session: what a claim checked on sessions is given. Empty when
/// no session recorded any.
fn recorded_by_sessions(
    store: &Store,
    ledger: &Ledger,
    captures: Vec<String>,
    mut also: impl FnMut(&Session, &mut BTreeSet<String>),
) -> Vec<String> {
    let captures: BTreeSet<String> = captures.into_iter().collect();
    let mut evidence = BTreeSet::new();
    for id in ledger.evidence_of(EvidenceKind::Session) {
        // A session that does not read records nothing.
        let Ok(record) = session(store, id) else {
            continue;
        };
        let sent = record.exchanges().iter().map(|sent| sent.exchange.as_str());
        let recorded: Vec<&str> = sent.filter(|e| captures.contains(*e)).collect();
        if recorded.is_empty() {
            continue;
        }
        evidence.insert(id.to_string());
        evidence.extend(recorded.into_iter().map(str::to_owned));
        also(&record, &mut evidence);
    }
    evidence.into_iter().collect()
}

/// What a `sent_from` claim is checked on, from the `captures` it is about: each session
/// that recorded one of them, and those of them it recorded; for a claim that names a
/// module, also the source of every script those sessions parsed from the claim's
/// address, and the tree recovered from each. Empty when no session recorded any.
fn sent_from_evidence(
    store: &Store,
    ledger: &Ledger,
    claim: &ledger_core::SentFrom,
    captures: Vec<String>,
) -> Vec<String> {
    let trees = recovered(ledger);
    recorded_by_sessions(store, ledger, captures, |record, evidence| {
        if claim.module.is_none() {
            return;
        }
        let there =
            |s: &&Script| s.address.as_str().split(['?', '#']).next() == Some(&*claim.script);
        for script in record.scripts().iter().filter(there) {
            evidence.insert(script.source.to_string());
            evidence.extend(trees.get(&script.source).map(ToString::to_string));
        }
    })
}

/// The ids of the indexed captures of `endpoint` that `keep` keeps, in id order. The
/// index rules out what it can, for `claim` when one is given; the rest is read from
/// the store.
fn captures_where(
    store: &Store,
    ledger: &Ledger,
    endpoint: &Endpoint<'_>,
    claim: Option<&ClaimKind>,
    keep: impl Fn(&HttpExchange) -> bool,
) -> Result<Vec<String>, Rejection> {
    let (mut found, mut cursor) = (Vec::new(), None::<String>);
    loop {
        let chunk = store.http_evidence(cursor.as_deref(), 500)?;
        for (id, line) in &chunk {
            let read = || stored_exchange(store, ledger, id);
            let capture = match claim {
                Some(claim) => capture_for(claim, endpoint, line, read)?,
                None => line.for_endpoint(endpoint, read)?,
            };
            if capture.is_some_and(|exchange| keep(&exchange)) {
                found.push(id.clone());
            }
        }
        match chunk.last() {
            Some((id, _)) if chunk.len() == 500 => cursor = Some(id.clone()),
            _ => return Ok(found),
        }
    }
}

/// The stored capture `id`, read and parsed.
fn stored_exchange(store: &Store, ledger: &Ledger, id: &str) -> Result<HttpExchange, Rejection> {
    let id = only(ledger.evidence_starting(id), id, unknown_evidence)?;
    let bytes = store
        .evidence(id)?
        .ok_or_else(|| unknown_evidence(id.as_str()))?;
    rmcp::serde_json::from_slice(&bytes).map_err(|_| {
        reject(
            "evidence_malformed",
            id,
            "The file is not in the format its kind requires.",
            "Tell the human: an indexed capture no longer reads.",
        )
    })
}

/// Which fixed question `ask` answers.
#[derive(Debug, Clone, Copy, rmcp::serde::Deserialize, JsonSchema)]
#[serde(crate = "rmcp::serde", rename_all = "snake_case")]
pub enum About {
    /// Every claim, in the order proposed.
    All,
    /// One claim: needs `claim`.
    Claim,
    /// What is known about a type name or an endpoint: needs `subject`.
    Subject,
    /// What is on hold, and the premise each one waits on.
    OnHold,
    /// What would be put on hold if a claim failed: needs `claim`.
    Affected,
    /// Without `subject`, the sessions this ledger holds and their ids. With an
    /// endpoint such as `GET api.example.com/users/{id}`, its captures; with a
    /// session's id, its scripts and sockets; with a socket's id, its messages summed up.
    Evidence,
    /// Which playbooks apply to what this ledger holds; with `subject`, the text of
    /// the playbook of that id.
    Playbooks,
    /// Which captured endpoints no claim covers yet, most captures first.
    Uncovered,
    /// What changed from one session to a later one: endpoints, scripts and their
    /// modules, technology versions. Needs `subject`.
    Changes,
    /// Which code sent the requests of an endpoint, or of one capture given by id:
    /// needs `subject`. Each call stack once, most requests first.
    Trace,
    /// Where each value of 8 bytes or more a request sends first appeared earlier in
    /// its session: needs `subject`, the exchange's id.
    Flows,
}

/// Whether a claim belongs in the list being asked for.
type Filter<'a> = Box<dyn Fn(&ClaimId, &Claim, Status) -> bool + 'a>;

fn needs(about: &str, field: &str) -> Rejection {
    reject(
        "argument_missing",
        field,
        format!("about={about} needs `{field}`."),
        "Call ask again with that argument.",
    )
}

/// Answers one of the fixed question shapes, one page at a time.
///
/// # Errors
/// A missing argument, or an id that names no claim or more than one.
pub fn ask(
    store: &Store,
    about: About,
    claim: Option<&str>,
    subject: Option<&str>,
    after: Option<&str>,
) -> Result<String, Rejection> {
    let snapshot = store.snapshot();
    let ledger = &snapshot.ledger;
    // An empty argument is a missing one: a model often fills every field it is shown.
    let [claim, subject, after] = [claim, subject, after].map(|a| a.filter(|a| !a.is_empty()));
    let wanted: Filter<'_> = match about {
        About::All => Box::new(|_, _, _| true),
        About::Claim => {
            let id = find_claim(ledger, claim.ok_or_else(|| needs("claim", "claim"))?)?;
            return Ok(stamp(&snapshot, &row_of(ledger, &id)));
        }
        About::Subject => {
            let subject = subject.ok_or_else(|| needs("subject", "subject"))?;
            Box::new(move |_, claim, _| claim.subject() == subject)
        }
        // An endpoint always has a space after its method; an id is hex alone.
        About::Evidence => {
            return match subject {
                None => sessions(store, &snapshot, after),
                Some(id) if id.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    scripts_of(store, &snapshot, id, after)
                }
                Some(endpoint) => captures_of(store, &snapshot, endpoint, after),
            };
        }
        About::Playbooks => {
            let answer = playbooks::answer(store, ledger, subject)?;
            return Ok(stamp(&snapshot, &answer));
        }
        About::OnHold => Box::new(|_, _, status| status == Status::Blocked),
        About::Uncovered => return uncovered(store, &snapshot, after),
        About::Changes => return changes(store, &snapshot, subject, after),
        About::Trace => {
            let subject = subject.ok_or_else(|| needs("trace", "subject"))?;
            return trace(store, &snapshot, subject, after);
        }
        About::Flows => {
            let subject = subject.ok_or_else(|| needs("flows", "subject"))?;
            return flows_of(store, &snapshot, subject, after);
        }
        About::Affected => {
            let id = find_claim(ledger, claim.ok_or_else(|| needs("affected", "claim"))?)?;
            let affected: BTreeSet<&ClaimId> = ledger.dependents(&id).into_iter().collect();
            Box::new(move |id, _, _| affected.contains(id))
        }
    };
    // Paged by key: the cursor is the last id of the previous page, never an offset.
    let cursor = after.map(|text| find_claim(ledger, text)).transpose()?;
    let mut past_cursor = cursor.is_none();
    let rows = ledger
        .claims()
        .zip(ledger.statuses())
        .filter(|((id, _), _)| {
            let include = past_cursor;
            past_cursor |= cursor.as_ref() == Some(*id);
            include
        });
    let mut rows = rows.filter(|((id, claim), (_, status))| wanted(id, claim, *status));
    let mut out = String::new();
    let mut last = None;
    for ((id, claim), (_, status)) in rows.by_ref().take(PAGE) {
        let _ = write!(out, "{}", row(id, claim, status));
        if let (About::OnHold, Some(why)) = (about, holding(ledger, claim)) {
            let _ = write!(out, "  [{why}]");
        }
        out.push('\n');
        last = Some(id);
    }
    match (last, rows.next()) {
        (Some(last), Some(_)) => {
            let _ = write!(out, "more: ask again with after={}", short(last.as_str()));
        }
        (None, _) => out.push_str("nothing"),
        _ => out.push_str("end"),
    }
    Ok(stamp(&snapshot, &out))
}

/// The longest endpoint shown in a row of `ask about=uncovered`. A captured path is
/// untrusted and can be long; what is shown is also what `after` takes back.
const SHOWN_ENDPOINT: usize = 200;
/// The longest field name shown in a socket's summary.
const SHOWN_FIELD: usize = 40;
/// Statuses and media types listed in a row before the rest are counted.
const LISTED_VALUES: usize = 3;

/// Every indexed capture, grouped by method, host, path template and the operation
/// it names, and whether a claim covers each group: one that is about a capture of it
/// and is neither refuted nor withdrawn.
///
/// # Errors
/// The index cannot be read, or a capture a body condition reads cannot.
pub fn coverage(
    store: &Store,
    ledger: &Ledger,
) -> Result<(usize, Vec<traffic::Group>, Vec<bool>), Rejection> {
    let (ids, captured) = indexed(store)?;
    let groups = traffic::group(&captured);
    let standing: Vec<&ClaimKind> = (ledger.claims().zip(ledger.statuses()))
        .filter(|(_, (_, status))| !matches!(status, Status::Refuted | Status::Retracted))
        .map(|((_, claim), _)| &claim.kind)
        .collect();
    let covered = covered(&groups, &captured, &standing, |at| {
        stored_exchange(store, ledger, &ids[at])
    })?;
    Ok((captured.len(), groups, covered))
}

/// Captured endpoints grouped by method, host, path template and operation, those no
/// claim covers first and most captures first, one page at a time.
fn uncovered(store: &Store, snapshot: &Snapshot, after: Option<&str>) -> Result<String, Rejection> {
    let (captures, groups, covered) = coverage(store, &snapshot.ledger)?;
    let mut order: Vec<usize> = (0..groups.len()).collect();
    order.sort_by_key(|&g| {
        (
            covered[g],
            Reverse(groups[g].captures.len()),
            &groups[g].endpoint,
        )
    });
    let shown = |g: usize| cut(&groups[g].endpoint, SHOWN_ENDPOINT);
    let from = match after {
        None => 0,
        Some(text) => order.iter().position(|&g| shown(g) == text).map(|at| at + 1).ok_or_else(|| {
            reject(
                "endpoint_unknown",
                text,
                "No row of the list shows this endpoint.",
                "Give `after` the endpoint on the last row of the previous page, or ask again without it.",
            )
        })?,
    };
    let open: Vec<usize> = order.iter().copied().filter(|&g| !covered[g]).collect();
    let open_captures: usize = open.iter().map(|&g| groups[g].captures.len()).sum();
    let mut out = format!(
        "uncovered: {} of {} endpoints, {open_captures} of {} captures\n",
        open.len(),
        groups.len(),
        captures
    );
    let page: Vec<usize> = order.iter().copied().skip(from).take(PAGE).collect();
    for &g in &page {
        let covered = if covered[g] { "covered" } else { "uncovered" };
        let _ = writeln!(out, "{}", group_row(&groups[g], &shown(g), covered));
    }
    match (page.last(), order.len() > from + PAGE) {
        (Some(&last), true) => {
            let _ = writeln!(out, "more: ask again with after={}", shown(last));
        }
        (None, _) => out.push_str("nothing\n"),
        _ => out.push_str("end\n"),
    }
    out.push_str(if open.is_empty() {
        "next: no captured endpoint is left uncovered; export what holds with `ledger-cli <ledger> --openapi <file>`"
    } else {
        "next: for an uncovered endpoint, propose a status_set, response_schema, response_header or request_header claim on it as the row writes it, and for a GraphQL operation a graphql_operation claim, with all_captures=true; where one endpoint mixes pages and files, add `type=...` after its path"
    });
    Ok(stamp(snapshot, &out))
}

/// `text` cut to `max` characters, with `…` where it was cut.
fn cut(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_owned(),
    }
}

/// One row about a group of captures: what it is (`covered`, `only older`), its
/// endpoint, then what [`seen`] says of it.
fn group_row(group: &traffic::Group, endpoint: &str, label: &str) -> String {
    format!("{label:<9}  {endpoint}  {}", seen(group))
}

/// How many captures a group has and what was seen of them, each list bounded.
fn seen(group: &traffic::Group) -> String {
    let listed = |values: Vec<String>| {
        let more = values.len().saturating_sub(LISTED_VALUES);
        let mut text = values
            .into_iter()
            .take(LISTED_VALUES)
            .collect::<Vec<_>>()
            .join(" ");
        if more > 0 {
            let _ = write!(text, " and {more} more");
        }
        text
    };
    let statuses = (group.statuses.iter())
        .map(|s| s.map_or_else(|| "none".to_owned(), |s| s.to_string()))
        .collect();
    let captures = match group.captures.len() {
        1 => "1 capture".to_owned(),
        n => format!("{n} captures"),
    };
    let mut row = format!("{captures}  status {}", listed(statuses));
    if !group.media_types.is_empty() {
        let _ = write!(
            row,
            "  type {}",
            listed(group.media_types.iter().cloned().collect())
        );
    }
    row
}

/// Every indexed capture: their ids, and in step what the index holds of each.
fn indexed(store: &Store) -> Result<(Vec<String>, Vec<Indexed>), Rejection> {
    let (mut ids, mut captured) = (Vec::new(), Vec::new());
    let mut cursor: Option<String> = None;
    loop {
        let chunk = store.http_evidence(cursor.as_deref(), 500)?;
        let more = chunk.len() == 500;
        cursor = chunk.last().map(|(id, _)| id.clone());
        for (id, indexed) in chunk {
            ids.push(id);
            captured.push(indexed);
        }
        if !more {
            return Ok((ids, captured));
        }
    }
}

/// A row of a list: the key `after` takes back to continue after it, and its text.
type Row = (String, String);

/// One page of `rows`, after the row whose key is `after`, and the line saying how to
/// get the next.
fn page_of(rows: &[Row], after: Option<&str>) -> Result<String, Rejection> {
    let from = match after {
        None => 0,
        Some(text) => rows.iter().position(|(key, _)| key == text).map(|at| at + 1).ok_or_else(|| {
            reject(
                "row_unknown",
                text,
                "No row of the list has this key.",
                "Give `after` what the `more:` line of the previous page gives, or ask again without it.",
            )
        })?,
    };
    let mut out = String::new();
    for (_, text) in rows.iter().skip(from).take(PAGE) {
        let _ = writeln!(out, "{text}");
    }
    if rows.len() > from + PAGE {
        let _ = writeln!(
            out,
            "more: ask again with after={}",
            rows[from + PAGE - 1].0
        );
    } else {
        out.push_str(if rows.is_empty() {
            "nothing\n"
        } else {
            "end\n"
        });
    }
    Ok(out)
}

/// The two sessions `subject` names, the older first.
fn two_sessions<'l>(
    ledger: &'l Ledger,
    subject: &'l str,
) -> Result<[&'l EvidenceId; 2], Rejection> {
    let named: Vec<&str> = subject.split_whitespace().collect();
    let &[older, newer] = named.as_slice() else {
        let held: Vec<&str> = (ledger.evidence_of(EvidenceKind::Session))
            .map(|id| short(id.as_str()))
            .collect();
        let held = match held.len() {
            0 => "none".to_owned(),
            n if n > LISTED => format!("{} and {} more", held[..LISTED].join(", "), n - LISTED),
            _ => held.join(", "),
        };
        return Err(reject(
            "argument_missing",
            "subject",
            format!(
                "about=changes needs `subject`: two session ids, the older first. Sessions in this ledger: {held}."
            ),
            "Call ask again with both ids, the one captured earlier first.",
        ));
    };
    let find = |text: &'l str| {
        let id = only(ledger.evidence_starting(text), text, unknown_evidence)?;
        if ledger.evidence_kind(id) == Some(EvidenceKind::Session) {
            return Ok(id);
        }
        let message = format!(
            "about=changes compares two sessions, and this is not one: it is {}.",
            what_is(ledger, id)
        );
        let next = "Give the ids of two sessions, the older first.";
        Err(reject("evidence_not_a_session", text, message, next))
    };
    Ok([find(older)?, find(newer)?])
}

/// The stored source tree `id`.
fn source_tree(store: &Store, id: &EvidenceId) -> Result<SourceTree, Rejection> {
    let bytes = store
        .evidence(id)?
        .ok_or_else(|| unknown_evidence(id.as_str()))?;
    SourceTree::read(&bytes).map_err(|why| {
        let next = "Tell the human: the stored record no longer reads.";
        reject("evidence_malformed", id, format!("{why}."), next)
    })
}

/// What the rules read in the responses of the session `id`, if a fingerprint run read
/// them; of several runs, the first by id.
fn facts_of(
    store: &Store,
    ledger: &Ledger,
    id: &EvidenceId,
) -> Result<Option<TechnologyFacts>, Rejection> {
    let read = |facts: &&EvidenceId| {
        (ledger.derivation_of(facts)).is_some_and(|(_, inputs)| inputs.contains(id))
    };
    let Some(facts) = ledger.evidence_of(EvidenceKind::TechnologyFacts).find(read) else {
        return Ok(None);
    };
    let bytes = (store.evidence(facts)?).ok_or_else(|| unknown_evidence(facts.as_str()))?;
    let facts = rmcp::serde_json::from_slice(&bytes).map_err(|e| StoreError::Core(e.into()))?;
    Ok(Some(facts))
}

/// What changed from one session to a later one, one page at a time: the endpoints
/// their captures show, their scripts, the modules of each changed script and the
/// versions of the technologies the rules read. `subject` is the two sessions' ids,
/// the older first.
fn changes(
    store: &Store,
    snapshot: &Snapshot,
    subject: Option<&str>,
    after: Option<&str>,
) -> Result<String, Rejection> {
    let ledger = &snapshot.ledger;
    let ids = two_sessions(ledger, subject.unwrap_or_default())?;
    let records = [session(store, ids[0])?, session(store, ids[1])?];
    let (stored, all) = indexed(store)?;
    let index: BTreeMap<&str, &Indexed> = (stored.iter().map(String::as_str)).zip(&all).collect();
    // An exchange the index lacks did not parse when it was stored, and shows nothing.
    let per_session = records.each_ref().map(|record| {
        let sent = record.exchanges().iter();
        let found = sent.filter_map(|sent| index.get(sent.exchange.as_str()));
        found.map(|indexed| (*indexed).clone()).collect::<Vec<_>>()
    });
    let recovered = recovered(ledger);
    let mut trees = BTreeMap::new();
    for script in records.iter().flat_map(Session::scripts) {
        if let Some(tree) = recovered.get(&script.source) {
            trees.insert(script.source.clone(), source_tree(store, tree)?);
        }
    }
    let facts = [
        facts_of(store, ledger, ids[0])?,
        facts_of(store, ledger, ids[1])?,
    ];
    let [old_sockets, new_sockets] = records.each_ref().map(|record| {
        let named = record.sockets().iter();
        named
            .map(|id| stored_socket(store, id))
            .collect::<Result<Vec<_>, _>>()
    });
    let sockets = [old_sockets?, new_sockets?];
    let side = |n: usize| Side {
        captured: &per_session[n],
        scripts: records[n].scripts(),
        trees: &trees,
        sockets: &sockets[n],
        technologies: facts[n].as_ref(),
    };
    let found = compare(side(0), side(1));
    let (older, newer) = (short(ids[0].as_str()), short(ids[1].as_str()));
    let mut out = format!("changes from session {older} to session {newer}\n");
    let mut rows = Vec::new();
    out.push_str(&endpoint_rows(&found.endpoints, &mut rows));
    out.push_str(&script_rows(store, ledger, &found.scripts, &mut rows));
    out.push_str(&socket_rows(&found.sockets, &mut rows));
    if let Some(versions) = &found.versions {
        out.push_str(&version_rows(versions, &mut rows));
    } else {
        let lacking = (ids.iter().zip(&facts)).filter(|(_, facts)| facts.is_none());
        let calls: Vec<String> = lacking
            .map(|(id, _)| format!("inputs=[\"{}\"]", short(id.as_str())))
            .collect();
        let _ = writeln!(
            out,
            "technologies: not compared until both sessions are fingerprinted: add_evidence kind=technology_facts tool=fingerprint {}",
            calls.join(" and ")
        );
    }
    out.push_str(&rerun_rows(store, ledger, &records[1], &mut rows)?);
    out.push_str(&page_of(&rows, after)?);
    out.push_str("next: recover a changed or added script with add_evidence kind=source_tree tool=wakaru, then read its changed modules in the two trees' files; a script renamed and changed shows as removed and added until both have a tree with a module in common. The rerun recorded nothing: a claim it refutes still holds on the captures it was checked on");
    Ok(stamp(snapshot, &out))
}

/// The rows of what became of each held claim about HTTP exchanges when it is replayed on
/// the captures of the session `newer` alone, and the line that counts them. As every
/// rerun, it records nothing: a claim's status stays what its own checks made it.
fn rerun_rows(
    store: &Store,
    ledger: &Ledger,
    newer: &Session,
    rows: &mut Vec<Row>,
) -> Result<String, Rejection> {
    let mut build = Build::default();
    for sent in newer.exchanges() {
        if let Some(bytes) = store.evidence(&sent.exchange)? {
            build.add_stored(sent.exchange.clone(), bytes.to_vec());
        }
    }
    for (_, claim) in ledger.claims() {
        if let ClaimKind::RequestSignature(signature) = &claim.kind
            && let Some(key) = store.evidence(&signature.key)?
        {
            build.add_secret(signature.key.clone(), key.to_vec());
        }
    }
    let (mut counts, mut other) = ([0_usize; 5], 0);
    for replayed in rerun(ledger, &build, CHECK_LIMIT) {
        // A claim about snapshots, binaries, technologies, code or socket messages has no
        // exchange to replay. A `sent_from` claim has, but is about the stacks a session
        // recorded, which a build of exchanges does not hold. A `flows_from` claim has no
        // one endpoint and is about the order a session sent its requests in, which a
        // build does not hold either.
        let stacks = matches!(replayed.claim.kind, ClaimKind::SentFrom(_));
        if stacks || endpoint_of(&replayed.claim.kind).is_none() {
            other += 1;
            continue;
        }
        let on = |runs: u64| match runs {
            1 => "on 1 capture".to_owned(),
            n => format!("on {n} captures"),
        };
        let (n, label, how) = match replayed.outcome {
            Outcome::Holds { runs } => (0, "holds", on(runs)),
            Outcome::Failed { evidence, detail } => (
                1,
                "refuted",
                format!("by {}: {detail}", short(evidence.as_str())),
            ),
            Outcome::Moved { to, runs } => (2, "moved", format!("{to}, {}", on(runs))),
            Outcome::NoEvidence => (
                3,
                "no capture",
                "the newer session has none it is about".into(),
            ),
            Outcome::Unknown { reason } => (4, "unknown", reason),
        };
        counts[n] += 1;
        let id = short(replayed.id.as_str());
        let sentence = cut(&replayed.claim.sentence(), SENTENCE);
        let how = cut(&how, SHOWN_ENDPOINT + SENTENCE);
        rows.push((
            format!("claim {id}"),
            format!("{label:<10} {id}  {sentence}  {how}"),
        ));
    }
    let [holds, refuted, moved, none, unknown] = counts;
    let mut line = match counts.iter().sum::<usize>() {
        0 => "claims: no held claim about HTTP exchanges to replay".to_owned(),
        all => format!(
            "claims: {all} held claims about HTTP exchanges replayed on the newer session's: {holds} still holding, {refuted} refuted, {moved} moved, {none} without a capture there"
        ),
    };
    if unknown > 0 {
        let _ = write!(line, ", {unknown} not checked");
    }
    if other > 0 {
        let _ = write!(
            line,
            "; not rerun: {other} held claims about other evidence (snapshots, code, technologies, socket messages, call stacks, values that flow through a session)"
        );
    }
    line.push('\n');
    Ok(line)
}

/// The rows of the endpoints the two sessions show differently, and the line that counts them.
fn endpoint_rows(endpoints: &Endpoints, rows: &mut Vec<Row>) -> String {
    let shown = |group: &traffic::Group| cut(&group.endpoint, SHOWN_ENDPOINT);
    for (label, groups) in [
        ("only older", &endpoints.only_older),
        ("only newer", &endpoints.only_newer),
    ] {
        for group in groups {
            let endpoint = shown(group);
            rows.push((
                format!("{label} {endpoint}"),
                group_row(group, &endpoint, label),
            ));
        }
    }
    for (was, now) in &endpoints.differ {
        let endpoint = shown(was);
        let row = format!(
            "{}; now {}",
            group_row(was, &endpoint, "differs"),
            seen(now)
        );
        rows.push((format!("differs {endpoint}"), row));
    }
    format!(
        "endpoints: {} only in the older, {} only in the newer, {} seen differently, {} alike\n",
        endpoints.only_older.len(),
        endpoints.only_newer.len(),
        endpoints.differ.len(),
        endpoints.alike
    )
}

/// Where the modules of the tree `id` are laid out as files.
fn tree_dir(store: &Store, id: &EvidenceId) -> String {
    let dir = store.sources_dir().join(id.as_str());
    ledger_os::absolute(&dir)
        .unwrap_or(dir)
        .display()
        .to_string()
}

/// Where a script was loaded from, as it is shown.
fn address_of(script: &Script) -> &str {
    shown(script.address.as_str())
}

/// The call that recovers a script's source.
fn recover(script: &Script) -> String {
    let id = short(script.source.as_str());
    format!("add_evidence kind=source_tree tool=wakaru inputs=[\"{id}\"]")
}

/// The rows of the scripts that changed, each changed one followed by its modules, and
/// the line that counts them.
fn script_rows(
    store: &Store,
    ledger: &Ledger,
    scripts: &[ScriptChange<'_>],
    rows: &mut Vec<Row>,
) -> String {
    let trees = recovered(ledger);
    let id = |script: &Script| short(script.source.as_str()).to_owned();
    let tree = |script: &Script| {
        trees.get(&script.source).map_or_else(
            || format!("no tree yet: {}", recover(script)),
            |tree| format!("tree {}", short(tree.as_str())),
        )
    };
    let row = |label: &str, at: &str, text: String| -> Row {
        (format!("{label} {at}"), format!("{label:<10} {text}"))
    };
    let mut counts = [0_usize; 5];
    for change in scripts {
        match change {
            ScriptChange::Unchanged(_) => counts[0] += 1,
            ScriptChange::Moved { older, newer } => {
                let (was, now) = (address_of(older), address_of(newer));
                rows.push(row(
                    "moved",
                    now,
                    format!("{was}  now {now}  script {}", id(newer)),
                ));
                counts[1] += 1;
            }
            ScriptChange::Changed {
                older,
                newer,
                modules,
            } => {
                let (was, now) = (address_of(older), address_of(newer));
                let place = if was == now {
                    now.to_owned()
                } else {
                    format!("{was}  now {now}")
                };
                let script = format!("{place}  script {} now {}", id(older), id(newer));
                let dir = |s: &Script| trees.get(&s.source).map(|t| tree_dir(store, t));
                let text = if let (Some(m), Some(was), Some(now)) =
                    (modules, dir(older), dir(newer))
                {
                    // Text that moved to another path is how far the tool's names held.
                    let renamed = match m.unchanged.iter().filter(|(a, b)| a != b).count() {
                        0 => String::new(),
                        n => format!(" ({n} under another path)"),
                    };
                    format!(
                        "{script}  modules {} unchanged{renamed}, {} changed, {} removed, {} added; files in {was} and {now}",
                        m.unchanged.len(),
                        m.changed.len(),
                        m.removed.len(),
                        m.added.len(),
                    )
                } else {
                    let lacking = [older, newer]
                        .into_iter()
                        .filter(|s| !trees.contains_key(&s.source));
                    let calls: Vec<String> = lacking.map(|s| recover(s)).collect();
                    format!(
                        "{script}  modules not compared until both have a tree: {}",
                        calls.join(" and ")
                    )
                };
                rows.push(row("changed", now, text));
                if let Some(modules) = modules {
                    module_rows(now, &id(newer), modules, rows);
                }
                counts[2] += 1;
            }
            ScriptChange::Removed(script) => {
                let at = address_of(script);
                let text = format!("{at}  script {}  {}", id(script), tree(script));
                rows.push(row("removed", at, text));
                counts[3] += 1;
            }
            ScriptChange::Added(script) => {
                let at = address_of(script);
                let text = format!("{at}  script {}  {}", id(script), tree(script));
                rows.push(row("added", at, text));
                counts[4] += 1;
            }
        }
    }
    let [unchanged, moved, changed, removed, added] = counts;
    format!(
        "scripts: {unchanged} unchanged, {moved} moved, {changed} changed, {removed} removed, {added} added\n"
    )
}

/// One row per module of a changed script that changed, went or came, after the
/// script's own row.
fn module_rows(at: &str, script: &str, modules: &Modules<'_>, rows: &mut Vec<Row>) {
    let path = |path: &ModulePath| cut(path.as_str(), SENTENCE);
    let changed = (modules.changed.iter()).map(|(was, now)| {
        let named = if was == now {
            path(now)
        } else {
            format!("{} now {}", path(was), path(now))
        };
        ("changed", named)
    });
    let removed = (modules.removed.iter()).map(|was| ("removed", path(was)));
    let added = (modules.added.iter()).map(|now| ("added", path(now)));
    for (label, named) in changed.chain(removed).chain(added) {
        rows.push((
            format!("module {label} {at} {named}"),
            format!("{:<10} {label} {named}  in script {script}", "module"),
        ));
    }
}

/// The rows of the sockets only one session opened, and the line that counts them.
fn socket_rows(sockets: &Sockets<'_>, rows: &mut Vec<Row>) -> String {
    for (side, addresses) in [
        ("older", &sockets.only_older),
        ("newer", &sockets.only_newer),
    ] {
        for address in addresses {
            let address = shown(address);
            let text = format!("{:<10} only in the {side}  {address}", "socket");
            rows.push((format!("socket {side} {address}"), text));
        }
    }
    let (older, newer) = (sockets.only_older.len(), sockets.only_newer.len());
    format!(
        "sockets: {older} only in the older, {newer} only in the newer, {} in both\n",
        sockets.both
    )
}

/// The rows of the technologies read at other versions, and the line that counts them.
fn version_rows(versions: &[Version<'_>], rows: &mut Vec<Row>) -> String {
    let named = |versions: &BTreeSet<String>| match versions.len() {
        0 => "no version".to_owned(),
        _ => cut(
            &versions.iter().cloned().collect::<Vec<_>>().join("/"),
            SENTENCE,
        ),
    };
    for version in versions {
        let (host, name) = (cut(version.host, SENTENCE), cut(version.name, SENTENCE));
        rows.push((
            format!("technology {host} {name}"),
            format!(
                "{:<10} {name} on {host}  {} now {}",
                "technology",
                named(version.older),
                named(version.newer)
            ),
        ));
    }
    format!("technologies: {} at another version\n", versions.len())
}

/// The longest place shown in a row of `ask about=flows`. A place names a header, a
/// cookie or a JSON key of a capture: untrusted, and possibly long.
const SHOWN_PLACE: usize = 100;

/// A place as a row shows it and `after` takes it back: cut, with control characters as `?`.
fn shown_place(place: &str) -> String {
    let plain: String = (place.chars())
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    cut(&plain, SHOWN_PLACE)
}

/// The first session by id that names the exchange `id`, where it is in it, and how
/// many more sessions name it.
fn session_naming(
    store: &Store,
    ledger: &Ledger,
    id: &EvidenceId,
) -> Result<Option<(EvidenceId, Session, usize, usize)>, Rejection> {
    let mut found = None;
    let mut others = 0;
    for session_id in ledger.evidence_of(EvidenceKind::Session) {
        let record = session(store, session_id)?;
        let Some(at) = record.exchanges().iter().position(|s| s.exchange == *id) else {
            continue;
        };
        if found.is_none() {
            found = Some((session_id.clone(), record, at));
        } else {
            others += 1;
        }
    }
    Ok(found.map(|(session, record, at)| (session, record, at, others)))
}

/// The stored exchange `id`, or `None` if it is over the size limit or does not read.
pub fn readable_exchange(store: &Store, id: &EvidenceId) -> Option<HttpExchange> {
    let bytes = store.evidence(id).ok()??;
    (bytes.len() <= MAX_PARSED_EVIDENCE)
        .then(|| rmcp::serde_json::from_slice(&bytes).ok())
        .flatten()
}

/// One row of `ask about=flows`: a place in the request, its value's length, and where
/// the value first appeared. `sent` names the session's exchanges.
fn flow_row(store: &Store, origin: &flow::Origin, sent: &[Sent]) -> String {
    let (place, len) = (shown_place(&origin.place), origin.len);
    let Some(seen) = &origin.seen else {
        return format!("{place}  {len} bytes  not seen earlier in this session");
    };
    let id = &sent[seen.at].exchange;
    let endpoint = readable_exchange(store, id).map_or_else(
        || "unreadable".to_owned(),
        |e| {
            cut(
                &traffic::endpoint(&e.request.method, &e.request.url),
                SHOWN_ENDPOINT,
            )
        },
    );
    let at = format!(
        "evidence {} ({endpoint}, exchange {})",
        short(id.as_str()),
        seen.at + 1
    );
    let there = shown_place(&seen.place);
    if seen.response {
        format!("{place}  {len} bytes  from the response of {at} at {there}")
    } else {
        format!(
            "{place}  {len} bytes  first sent by the request of {at} at {there}; no earlier response gave it"
        )
    }
}

/// Where each value of at least [`flow::MIN_VALUE`] bytes that the request `id` sends
/// first appeared earlier in its session, a value seen in a response first, one page
/// at a time. Places and lengths only, never a value.
fn flows_of(
    store: &Store,
    snapshot: &Snapshot,
    id: &str,
    after: Option<&str>,
) -> Result<String, Rejection> {
    let ledger = &snapshot.ledger;
    let exchange_id = only(ledger.evidence_starting(id), id, unknown_evidence)?;
    if ledger.evidence_kind(exchange_id) != Some(EvidenceKind::HttpExchange) {
        let message = format!(
            "about=flows reads a request, and this is not one: it is {}.",
            what_is(ledger, exchange_id)
        );
        let next =
            "Give a captured exchange's id: ask about=evidence subject=<endpoint> lists them.";
        return Err(reject("evidence_not_an_exchange", id, message, next));
    }
    let Some((session_id, record, at, others)) = session_naming(store, ledger, exchange_id)? else {
        let message =
            "No session in this ledger names this exchange, so nothing is known to come before it.";
        let next = "Import the capture it came from with add_evidence kind=session.";
        return Err(reject("exchange_in_no_session", id, message, next));
    };
    let subject = stored_exchange(store, ledger, exchange_id.as_str())?;
    let sent = record.exchanges();
    let mut unread = 0_usize;
    let earlier = sent[..at].iter().map(|s| {
        readable_exchange(store, &s.exchange).unwrap_or_else(|| {
            unread += 1;
            HttpExchange {
                request: HttpRequest {
                    method: String::new(),
                    url: String::new(),
                    headers: Vec::new(),
                    body: None,
                },
                response: None,
            }
        })
    });
    let mut origins = flow::origins(&subject.request, earlier);
    // Seen in a response first: that is where a flow claim's source is.
    origins.sort_by_key(|o| o.seen.as_ref().map_or(2, |s| u8::from(!s.response)));
    let request = &subject.request;
    let endpoint = traffic::endpoint(&request.method, &request.url);
    let mut out = format!(
        "flows into evidence {} ({}), exchange {} of {} in session {}; values of {} bytes or more: {}\n",
        short(exchange_id.as_str()),
        cut(&endpoint, SHOWN_ENDPOINT),
        at + 1,
        sent.len(),
        short(session_id.as_str()),
        flow::MIN_VALUE,
        origins.len(),
    );
    if others > 0 {
        let _ = writeln!(
            out,
            "{others} more sessions name it; this reads the first by id"
        );
    }
    if unread > 0 {
        let _ = writeln!(
            out,
            "{unread} earlier exchanges could not be read and were not searched"
        );
    }
    let from = match after {
        None => 0,
        Some(text) => (origins.iter().position(|o| shown_place(&o.place) == text))
            .map(|at| at + 1)
            .ok_or_else(|| {
                let next = "Give `after` the place on the last row of the previous page, or ask again without it.";
                reject("place_unknown", text, "No row of the list shows this place.", next)
            })?,
    };
    let page: Vec<&flow::Origin> = origins.iter().skip(from).take(PAGE).collect();
    for origin in &page {
        let _ = writeln!(out, "{}", flow_row(store, origin, sent));
    }
    match (page.last(), origins.len() > from + PAGE) {
        (Some(last), true) => {
            let _ = writeln!(
                out,
                "more: ask again with after={}",
                shown_place(&last.place)
            );
        }
        (None, _) => out.push_str("nothing\n"),
        _ => out.push_str("end\n"),
    }
    out.push_str(&flow_next(store, &endpoint, &origins, sent));
    Ok(stamp(snapshot, &out))
}

/// The last line of `ask about=flows`: a flow claim to propose for the first value seen
/// in a response, or what to do when none was.
fn flow_next(store: &Store, endpoint: &str, origins: &[flow::Origin], sent: &[Sent]) -> String {
    let given = origins.iter().find_map(|o| {
        let seen = o.seen.as_ref().filter(|s| s.response)?;
        let source = readable_exchange(store, &sent[seen.at].exchange)?;
        let source = traffic::endpoint(&source.request.method, &source.request.url);
        Some((o, seen, source))
    });
    let Some((origin, seen, source)) = given else {
        return "next: no value of this request was seen in an earlier response; ask about another request, or tell the person the value comes from outside the session".into();
    };
    let claim = rmcp::serde_json::json!({
        "kind": "flows_from",
        "endpoint": endpoint,
        "place": origin.place,
        "source": source,
        "source_place": seen.place,
    });
    format!("next: propose claim={claim} all_captures=true")
}

/// One page of the indexed captures whose request line belongs to `endpoint`.
fn captures_of(
    store: &Store,
    snapshot: &Snapshot,
    endpoint: &str,
    after: Option<&str>,
) -> Result<String, Rejection> {
    let parsed = Endpoint::parse(endpoint).map_err(|why| {
        reject(
            "endpoint_malformed",
            endpoint,
            format!("{why}."),
            "Write the subject as an endpoint and ask again, or leave it out to list the sessions and their ids.",
        )
    })?;
    let ledger = &snapshot.ledger;
    let mut cursor = (after
        .map(|text| only(ledger.evidence_starting(text), text, unknown_evidence)))
    .transpose()?
    .map(ToString::to_string);
    let mut out = String::new();
    let mut shown = 0;
    // The index is read in id order, a chunk at a time, until one page of matches is found.
    let more = 'scan: loop {
        let chunk = store.http_evidence(cursor.as_deref(), 500)?;
        for (id, line) in &chunk {
            let capture = line.for_endpoint(&parsed, || stored_exchange(store, ledger, id))?;
            if !capture.is_some_and(|exchange| parsed.matches(&exchange)) {
                continue;
            }
            if shown == PAGE {
                break 'scan true;
            }
            // The query string can hold keys, so only the path is shown.
            let url = line.url.split(['?', '#']).next().unwrap_or_default();
            let status = line
                .status
                .map_or_else(|| "no response".into(), |s| s.to_string());
            let _ = writeln!(
                out,
                "evidence {}  {status}  {} {url}",
                short(id),
                line.method
            );
            shown += 1;
            cursor = Some(id.clone());
        }
        match chunk.last() {
            Some((id, _)) if chunk.len() == 500 => cursor = Some(id.clone()),
            _ => break false,
        }
    };
    match (shown, more, cursor) {
        (0, _, _) => out.push_str("nothing"),
        (_, true, Some(last)) => {
            let _ = write!(out, "more: ask again with after={}", short(&last));
        }
        _ => out.push_str("end"),
    }
    Ok(stamp(snapshot, &out))
}

/// The requests that one call stack sent, of those traced.
struct Traced<'s> {
    stack: &'s [Frame],
    /// Whether its session's tool records stacks; without, an empty one says nothing.
    recorded: bool,
    /// The session, by its place in the list, and the request in it that came first.
    session: usize,
    request: usize,
    requests: usize,
}

/// The captures `subject` names, by id, how the reply calls them, and whether they are
/// one capture: the captures of an endpoint, or the one capture whose id it is.
fn traced(
    store: &Store,
    ledger: &Ledger,
    subject: &str,
) -> Result<(BTreeSet<String>, String, bool), Rejection> {
    if subject.bytes().all(|b| b.is_ascii_hexdigit()) {
        let id = only(ledger.evidence_starting(subject), subject, unknown_evidence)?;
        if ledger.evidence_kind(id) != Some(EvidenceKind::HttpExchange) {
            return Err(reject(
                "evidence_not_a_capture",
                subject,
                format!(
                    "about=trace with an id traces one captured exchange, and this is not one: it is {}.",
                    what_is(ledger, id)
                ),
                "Give an http_exchange's id, or an endpoint such as `GET api.example.com/users/{id}`.",
            ));
        }
        let title = format!("capture {}", short(id.as_str()));
        return Ok((BTreeSet::from([id.to_string()]), title, true));
    }
    let endpoint = Endpoint::parse(subject).map_err(|why| {
        reject(
            "endpoint_malformed",
            subject,
            format!("{why}."),
            "Write the subject as an endpoint and ask again.",
        )
    })?;
    let found = captures_where(store, ledger, &endpoint, None, |e| endpoint.matches(e))?;
    let title = format!("`{}`", cut(subject, SHOWN_ENDPOINT));
    Ok((found.into_iter().collect(), title, false))
}

/// Each distinct stack that sent a request of `wanted`, most requests first, and the
/// captures of `wanted` that some session names.
fn stacks<'s>(
    sessions: &'s [(&EvidenceId, Session)],
    wanted: &BTreeSet<String>,
) -> (Vec<Traced<'s>>, BTreeSet<&'s str>) {
    let mut groups: BTreeMap<(bool, &[Frame]), Traced<'s>> = BTreeMap::new();
    let mut named = BTreeSet::new();
    for (at, (_, record)) in sessions.iter().enumerate() {
        let recorded = !record.header().no_stacks;
        let sent = record.exchanges().iter().enumerate();
        for (n, sent) in sent.filter(|(_, sent)| wanted.contains(sent.exchange.as_str())) {
            named.insert(sent.exchange.as_str());
            let group = groups.entry((recorded, &sent.stack)).or_insert(Traced {
                stack: &sent.stack,
                recorded,
                session: at,
                request: n,
                requests: 0,
            });
            group.requests += 1;
        }
    }
    let mut order: Vec<Traced<'s>> = groups.into_values().collect();
    order.sort_by_key(|t| (Reverse(t.requests), t.session, t.request));
    (order, named)
}

/// The sources of the scripts a page of stacks calls into, and the tree recovered from
/// each with the directory its files are in, while they are there; each read once.
#[derive(Default)]
struct Scripts {
    sources: BTreeMap<EvidenceId, String>,
    trees: BTreeMap<EvidenceId, (EvidenceId, SourceTree, Option<std::path::PathBuf>)>,
}

impl Scripts {
    fn load(
        store: &Store,
        ledger: &Ledger,
        sessions: &[(&EvidenceId, Session)],
        page: &[(&Traced<'_>, usize)],
        calls: usize,
    ) -> Result<Self, Rejection> {
        let recovered = recovered(ledger);
        let mut scripts = Self::default();
        for (traced, skipped) in page {
            let record = &sessions[traced.session].1;
            for frame in traced.stack.iter().skip(*skipped).take(calls) {
                for script in record.sources_at(&frame.script) {
                    if scripts.sources.contains_key(script) {
                        continue;
                    }
                    let text = store.evidence(script)?;
                    // A source that is not text is placed nowhere, as a missing one is.
                    let text = text.and_then(|t| String::from_utf8(t.to_vec()).ok());
                    scripts.sources.extend(text.map(|t| (script.clone(), t)));
                    let Some(&tree) = recovered.get(script) else {
                        continue;
                    };
                    let record = store.evidence(tree)?;
                    let Some(read) = record.and_then(|r| SourceTree::read(&r).ok()) else {
                        continue;
                    };
                    let dir = ledger_os::absolute(&store.sources_dir().join(tree.as_str())).ok();
                    scripts
                        .trees
                        .insert(script.clone(), (tree.clone(), read, dir));
                }
            }
        }
        Ok(scripts)
    }

    /// The directory of each tree whose files are there, once: a row names its file
    /// under it as `<tree's short id>/<module path>`.
    fn files(&self) -> String {
        let mut out = String::new();
        for (id, _, dir) in self.trees.values() {
            if let Some(dir) = dir {
                let _ = writeln!(
                    out,
                    "tree {}: files in {}",
                    short(id.as_str()),
                    dir.display()
                );
            }
        }
        out
    }

    /// One call, on one line: its function, where it is in its script, the module that
    /// holds it with its file (under the directory [`Self::files`] gives its tree), or
    /// what is missing and the call that adds it, and the script's text at the call.
    fn row(&self, record: &Session, frame: &Frame) -> String {
        let place = record.place(
            frame,
            |id| self.sources.get(id).map(String::as_str),
            |id| self.trees.get(id).map(|(_, tree, _)| tree),
        );
        let wakaru = |script: &EvidenceId| {
            format!(
                "add_evidence kind=source_tree tool=wakaru inputs=[\"{}\"]",
                short(script.as_str())
            )
        };
        let tree = |script: &EvidenceId| self.trees.get(script);
        let (at, found) = match place {
            Place::NoScript => (
                None,
                "no script from this address is in the session: only the person can capture it, with playbook 1".into(),
            ),
            Place::InPage => (
                None,
                "this address is also a page's: the browser counts the lines of a script written inside a page in the page, and the session does not keep where the script starts, so the call is not placed".into(),
            ),
            Place::Several(n) => (
                None,
                format!(
                    "{n} scripts in the session have this address, as a page's inline scripts have the page's, so which one ran is not known"
                ),
            ),
            Place::NoSource(script) => (
                None,
                format!(
                    "script {} is not in this ledger: add the session again with add_evidence kind=session",
                    short(script.as_str())
                ),
            ),
            Place::OffSource(script) => (
                None,
                format!(
                    "this line and column are not in script {}",
                    short(script.as_str())
                ),
            ),
            Place::NoTree(script, at) => (
                Some((script, at)),
                format!("no source tree yet: {}", wakaru(script)),
            ),
            Place::NoModule(script, at) => {
                let id = tree(script).map_or("", |(id, ..)| short(id.as_str()));
                (
                    Some((script, at)),
                    format!(
                        "in no module of tree {id}: code the tool kept out of every module, such as a bundler's runtime"
                    ),
                )
            }
            Place::Module(script, at, path) => {
                let path = cut(path.as_str(), SHOWN_ENDPOINT);
                let found = match tree(script) {
                    Some((id, _, Some(_))) => format!("{path} in {}/{path}", short(id.as_str())),
                    _ => format!(
                        "{path}, whose files are gone: {} lays them out again",
                        wakaru(script)
                    ),
                };
                (Some((script, at)), found)
            }
        };
        let text = at.and_then(|(script, at)| self.sources.get(script)?.get(at..));
        let code = text.map_or_else(String::new, |text| {
            // A minified script is one long line: only what is shown is read of it.
            let ends = |c: &char| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}');
            let line: String = text
                .chars()
                .take(AT_CALL + 1)
                .take_while(|c| !ends(c))
                .collect();
            format!("  `{}`", one_line(&line, AT_CALL))
        });
        let function = match frame.function.as_str() {
            "" => "(top level)".to_owned(),
            name => one_line(name, FUNCTION),
        };
        let (line, column) = (frame.line, frame.column);
        format!(
            "{function}  {}:{line}:{column}  {found}{code}",
            shown(frame.script.as_str())
        )
    }
}

/// Where a page of a trace starts, from `after`: past the stack it names by its first
/// request, `<session>:<request>`, or inside that stack past the calls a page showed of
/// it, `<session>:<request>:<calls>`. The stack's place in `order`, and the calls of it
/// to leave out.
fn trace_start(
    order: &[Traced<'_>],
    key: impl Fn(&Traced<'_>) -> String,
    after: Option<&str>,
) -> Result<(usize, usize), Rejection> {
    let Some(text) = after else {
        return Ok((0, 0));
    };
    let unknown = || {
        reject(
            "stack_unknown",
            text,
            "No stack of this trace has its first request there, or calls past that many.",
            "Give `after` what a `more:` or `further out:` line of the previous page gives, or ask again without it.",
        )
    };
    let (stack, shown) = match text.match_indices(':').nth(1) {
        Some((at, _)) => (&text[..at], Some(&text[at + 1..])),
        None => (text, None),
    };
    let at = order
        .iter()
        .position(|t| key(t) == stack)
        .ok_or_else(unknown)?;
    let Some(shown) = shown else {
        return Ok((at + 1, 0));
    };
    let calls = order[at].stack.len();
    let shown = shown.parse().ok().filter(|n| (1..calls).contains(n));
    Ok((at, shown.ok_or_else(unknown)?))
}

/// Which code sent the captures `subject` names: each distinct stack the sessions
/// recorded for them once, most requests first, each call placed in the module of its
/// script's source tree, a page at a time.
fn trace(
    store: &Store,
    snapshot: &Snapshot,
    subject: &str,
    after: Option<&str>,
) -> Result<String, Rejection> {
    let ledger = &snapshot.ledger;
    let (wanted, title, one) = traced(store, ledger, subject)?;
    // An endpoint's trace shows each stack's innermost calls. One capture's shows as many
    // as a browser capture keeps, so a stack it recorded comes whole, and pages the rest.
    let calls = if one { MAX_STACK } else { CALLS };
    // A session that does not read records nothing.
    let sessions: Vec<(&EvidenceId, Session)> = (ledger.evidence_of(EvidenceKind::Session))
        .filter_map(|id| Some((id, session(store, id).ok()?)))
        .collect();
    let (order, named) = stacks(&sessions, &wanted);
    let key = |t: &Traced<'_>| {
        format!(
            "{}:{}",
            short(sessions[t.session].0.as_str()),
            t.request + 1
        )
    };
    let (from, skip) = trace_start(&order, key, after)?;
    let requests = order.iter().map(|t| t.requests).sum();
    let mut out = format!(
        "trace of {title}: {} with {}\n",
        counted(requests, "request"),
        counted(order.len(), "stack")
    );
    if let Some(unnamed) = wanted.len().checked_sub(named.len()).filter(|n| *n > 0) {
        let _ = writeln!(
            out,
            "named by no session: {unnamed} of the {}, so nothing recorded what sent them; add the session they were captured in with add_evidence kind=session",
            counted(wanted.len(), "capture"),
        );
    }
    // Each stack of the page, with the calls of it an earlier page showed.
    let page: Vec<(&Traced<'_>, usize)> = (order.iter().skip(from).take(STACKS).enumerate())
        .map(|(n, traced)| (traced, if n == 0 { skip } else { 0 }))
        .collect();
    let scripts = Scripts::load(store, ledger, &sessions, &page, calls)?;
    out.push_str(&scripts.files());
    for (rank, &(traced, skipped)) in (from + 1..).zip(&page) {
        let (id, record) = &sessions[traced.session];
        let _ = writeln!(
            out,
            "stack {rank}: {}, first request {} of session {}",
            counted(traced.requests, "request"),
            traced.request + 1,
            short(id.as_str())
        );
        if !traced.recorded {
            let tool = &record.header().tool.id;
            let _ = writeln!(
                out,
                "  no call recorded: the session's tool, {tool}, records no call stacks; only a browser capture (`ledger-capture web`) shows what sent it"
            );
        } else if traced.stack.is_empty() {
            out.push_str("  no call: the browser sent it for the page itself, as it sends the page, a tag in it or a redirect\n");
        }
        if skipped > 0 {
            let _ = writeln!(out, "  after {} nearer in", counted(skipped, "call"));
        }
        for frame in traced.stack.iter().skip(skipped).take(calls) {
            let _ = writeln!(out, "  {}", scripts.row(record, frame));
        }
        let further = traced.stack.len().saturating_sub(skipped + calls);
        if further > 0 {
            let rest = if one {
                format!("ask again with after={}:{}", key(traced), skipped + calls)
            } else {
                let capture = &record.exchanges()[traced.request].exchange;
                let capture = short(capture.as_str());
                format!("ask about=trace subject={capture} for the whole stack")
            };
            let _ = writeln!(
                out,
                "  and {} further out: {rest}",
                counted(further, "call")
            );
        }
    }
    match (page.last(), order.len() > from + STACKS) {
        (Some((last, _)), true) => {
            let _ = writeln!(out, "more: ask again with after={}", key(last));
        }
        (None, _) => out.push_str("nothing\n"),
        _ => out.push_str("end\n"),
    }
    out.push_str("next: read the module of the innermost call that is the site's own code, not a library's, then propose sent_from with that script and module and all_captures=true; a call in no module is in the script, at the text shown");
    Ok(stamp(snapshot, &out))
}

/// `n` things, in the singular for one.
fn counted(n: usize, thing: &str) -> String {
    match n {
        1 => format!("1 {thing}"),
        n => format!("{n} {thing}s"),
    }
}

/// Untrusted text on one line, each control character a space, cut to `max` characters.
fn one_line(text: &str, max: usize) -> String {
    let mut chars = text.chars();
    let mut line: String = (chars.by_ref().take(max))
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    if chars.next().is_some() {
        line.push('…');
    }
    line
}

/// Why a claim has its status: its premises, its recent verdicts and any counterexample.
///
/// # Errors
/// The id names no claim or more than one.
pub fn explain(store: &Store, claim: &str) -> Result<String, Rejection> {
    let snapshot = store.snapshot();
    let ledger = &snapshot.ledger;
    let id = find_claim(ledger, claim)?;
    let mut out = row_of(ledger, &id);
    let Some(claim) = ledger.claim(&id) else {
        return Ok(stamp(&snapshot, &out));
    };
    if let Some(why) = ledger.lapsed(&id) {
        let _ = write!(out, "\nwithdrawn: today's rules no longer admit it: {why}");
    }
    if let Some(why) = holding(ledger, claim) {
        let _ = write!(out, "\n{why}");
    }
    if let Some(line) = lineage(ledger, &id) {
        let _ = write!(out, "\n{line}");
    }
    for premise in claim.premises.iter().take(LISTED) {
        let _ = write!(out, "\npremise: {}", row_of(ledger, premise));
    }
    // Each verdict with whether it still counts: one from a checker version that is
    // no longer current does not.
    let verdicts: Vec<(&Verdict, bool)> = ledger.current_verdicts(&id).collect();
    let mut earlier = verdicts.len().saturating_sub(LISTED);
    // The first refutation that counts is why the claim is refuted, so it is listed
    // even when older.
    let refuted = verdicts
        .iter()
        .position(|(v, counts)| *counts && matches!(v, Verdict::Refuted { .. }));
    let first = refuted.filter(|&at| at < earlier);
    let listed = first.into_iter().chain(earlier..verdicts.len());
    earlier -= usize::from(first.is_some());
    for (verdict, counts) in listed.map(|at| verdicts[at]) {
        let _ = match verdict {
            Verdict::Held { runs, skipped } => {
                let skipped = skipped.map_or_else(String::new, |n| {
                    format!("; {n} more of the captures it is about had nothing to check")
                });
                write!(out, "\nheld on {runs} runs (replayed, not proved){skipped}")
            }
            Verdict::Refuted { counterexample: c } => {
                write!(
                    out,
                    "\nrefuted by {}: {}",
                    short(c.evidence.as_str()),
                    c.detail
                )
            }
            Verdict::Inconclusive { reason } => write!(out, "\ninconclusive: {reason}"),
        };
        if !counts {
            out.push_str(" (by an older checker version: does not count)");
        }
    }
    let read: BTreeSet<&EvidenceId> = ledger.evidence_read(&id).collect();
    // Evidence an outside tool made, with the run that made it.
    let derived = read
        .into_iter()
        .filter_map(|e| Some((e, derivation(ledger, e)?)));
    for (evidence, line) in derived.take(LISTED) {
        let _ = write!(out, "\nevidence {} was {line}", short(evidence.as_str()));
    }
    let more_premises = claim.premises.len().saturating_sub(LISTED);
    if earlier + more_premises > 0 {
        let _ = write!(
            out,
            "\n({earlier} earlier verdicts and {more_premises} more premises not shown)"
        );
    }
    if verdicts.is_empty() {
        out.push_str("\nno checks yet: propose it again with evidence to replay it");
    } else if !verdicts.iter().any(|(_, counts)| *counts) {
        out.push_str(
            "\nno check by a current checker: propose it again with evidence to replay it",
        );
    }
    Ok(stamp(&snapshot, &out))
}

/// Writes this build's checkers and their versions to the log, unless the log lists
/// exactly these already. From then on only their verdicts count, so a verdict from
/// a checker that has since been fixed no longer decides a claim's status.
///
/// # Errors
/// The write fails.
pub fn record_checkers(store: &Store) -> Result<(), StoreError> {
    let current: BTreeMap<String, u32> = (CHECKERS.iter())
        .map(|(id, version)| ((*id).to_owned(), *version))
        .collect();
    if *store.snapshot().ledger.checkers() != current {
        store.append(Event::CheckersSet { current })?;
    }
    Ok(())
}

/// Replays every check whose verdict stopped counting when its checker changed, on
/// the evidence that check read, and records the new verdicts. Run when the server
/// starts, after [`record_checkers`]; without it every such claim shows as unchecked
/// until it is proposed again. `stop` ends it early: what is left is replayed at the
/// next start.
pub fn recheck(store: &Store, stop: &AtomicBool) -> String {
    let stale: Vec<(ClaimId, ClaimKind, Vec<EvidenceId>)> = {
        let ledger = &store.snapshot().ledger;
        let checks = ledger.stale_checks().filter_map(|(id, read)| {
            let kind = ledger.claim(id)?.kind.clone();
            Some((id.clone(), kind, read.iter().cloned().collect()))
        });
        checks.collect()
    };
    let (mut replayed, mut failed) = (BTreeSet::new(), 0_usize);
    let mut checks = 0_usize;
    for (id, kind, evidence) in &stale {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match check(store, id, kind, evidence) {
            Ok(_) => {
                checks += 1;
                replayed.insert(id);
            }
            // One check that today's checker refuses must not keep the rest unchecked.
            Err(r) => {
                failed += 1;
                tracing::warn!(claim = %id, code = r.code, "a check by an older checker could not be replayed");
            }
        }
    }
    let ledger = &store.snapshot().ledger;
    let refuted = (replayed.iter())
        .filter(|id| ledger.status(id) == Some(Status::Refuted))
        .count();
    format!(
        "replayed {checks} checks made by older checkers; {refuted} of their claims are now refuted; {failed} could not be replayed"
    )
}

/// Where `add_evidence` gets the bytes it stores.
pub enum Source {
    /// Stored already: the reply to give.
    Stored(String),
    /// What an outside tool prints when it reads these inputs.
    Tool(&'static Adapter, BTreeSet<EvidenceId>),
}

/// What `add_evidence` stores: the file at `path`, or what `tool` prints for `inputs`.
/// A program given as `binary_facts` is stored as `artifact` evidence, for Rizin to read.
///
/// # Errors
/// Not exactly one of `path` and `tool` is given, the tool or an input is unknown, the
/// tool's output is of another kind, or [`add_evidence`] refuses the file.
pub fn source(
    store: &Store,
    kind: EvidenceKind,
    path: Option<&str>,
    tool: Option<&str>,
    inputs: &[String],
) -> Result<Source, Rejection> {
    match (path, tool) {
        (Some(path), None) if kind == EvidenceKind::BinaryFacts && is_program(path)? => {
            let program = store.add_evidence_file(EvidenceKind::Artifact, path)?;
            Ok(Source::Tool(&RIZIN, [program].into()))
        }
        (Some(path), None) => add_evidence(store, kind, path).map(Source::Stored),
        (None, Some(tool)) => {
            let adapter = runner::adapter(tool)?;
            if adapter.output != kind {
                let message = format!("Its output is stored as {}.", kind_name(adapter.output));
                let next = "Call add_evidence again with that kind.";
                return Err(reject("tool_output_kind", tool, message, next));
            }
            let ledger = &store.snapshot().ledger;
            let inputs = (inputs.iter())
                .map(|text| only(ledger.evidence_starting(text), text, unknown_evidence).cloned());
            Ok(Source::Tool(adapter, inputs.collect::<Result<_, _>>()?))
        }
        _ => Err(reject(
            "argument_missing",
            "path",
            "add_evidence needs `path`, or `tool` with `inputs`, and not both.",
            "Call add_evidence again with one of them.",
        )),
    }
}

/// Whether a file given as `binary_facts` is a program for Rizin to read. Facts that
/// were exported before are JSON and start with a brace; no program does.
fn is_program(path: &str) -> Result<bool, Rejection> {
    let mut first = [0u8; 1];
    let file = std::fs::File::open(path).and_then(|mut file| file.read(&mut first));
    let read = file.map_err(StoreError::Io)?;
    Ok(read == 0 || first[0] != b'{')
}

/// Which outside tool made `id`, at which version, from which evidence.
fn derivation(ledger: &Ledger, id: &EvidenceId) -> Option<String> {
    let (tool, inputs) = ledger.derivation_of(id)?;
    let from: Vec<&str> = (inputs.iter().take(SHOWN))
        .map(|e| short(e.as_str()))
        .collect();
    let more = match inputs.len().saturating_sub(SHOWN) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    let (id, version) = (&tool.id, &tool.version);
    Some(format!(
        "made by {id} {version} from evidence {}{more}",
        from.join(", ")
    ))
}

/// What the evidence `id` is, for a refusal that names it: its kind, and the run that
/// made it if an outside tool did.
fn what_is(ledger: &Ledger, id: &EvidenceId) -> String {
    let kind = ledger.evidence_kind(id).map_or_default(kind_name);
    match derivation(ledger, id) {
        Some(made) => format!("`{kind}` evidence, {made}"),
        None => format!("`{kind}` evidence"),
    }
}

/// The reply to `add_evidence` for what a tool printed: its id, the run that made it
/// and what it found: for binary facts how much was recovered, for technology facts
/// what the rules read on each host.
///
/// # Errors
/// The evidence cannot be read back.
pub fn made(store: &Store, output: &EvidenceId) -> Result<String, Rejection> {
    let (mut body, kind) = {
        let ledger = &store.snapshot().ledger;
        let mut body = format!("evidence {}", short(output.as_str()));
        if let Some(line) = derivation(ledger, output) {
            let _ = write!(body, "\n{line}");
        }
        (body, ledger.evidence_kind(output))
    };
    let stored = || -> Result<_, Rejection> {
        let stored = store.evidence(output)?;
        stored.ok_or_else(|| unknown_evidence(output.as_str()))
    };
    let unreadable = |e: rmcp::serde_json::Error| StoreError::Core(e.into());
    match kind {
        Some(EvidenceKind::BinaryFacts) => {
            let facts: BinaryFacts =
                rmcp::serde_json::from_slice(&stored()?).map_err(unreadable)?;
            let calls: usize = facts.functions.iter().map(|f| f.calls.len()).sum();
            let _ = write!(
                body,
                "\nrecovered from the program with sha256 {}: functions {}, direct calls {calls}, called imports {}",
                short(&facts.sha256),
                facts.functions.len(),
                facts.imports.len(),
            );
        }
        Some(EvidenceKind::TechnologyFacts) => {
            let facts: TechnologyFacts =
                rmcp::serde_json::from_slice(&stored()?).map_err(unreadable)?;
            body.push_str(&read_on_hosts(&facts));
        }
        Some(EvidenceKind::SourceTree) => {
            let tree = source_tree(store, output)?;
            body.push_str(&laid_out(store, output, &tree)?);
        }
        Some(EvidenceKind::CodeFacts) => {
            let facts = CodeFacts::read(&stored()?).map_err(|why| {
                let next = "Tell the human: the stored record no longer reads.";
                reject("evidence_malformed", output, format!("{why}."), next)
            })?;
            body.push_str(&searched(store, &facts)?);
        }
        Some(EvidenceKind::ModuleFacts) => {
            let facts = ModuleFacts::read(&stored()?).map_err(|why| {
                let next = "Tell the human: the stored record no longer reads.";
                reject("evidence_malformed", output, format!("{why}."), next)
            })?;
            body.push_str(&interface_of(&facts));
        }
        _ => {}
    }
    Ok(stamp(&store.snapshot(), &body))
}

/// How many imports, exports and memories the module has and the names of its custom
/// sections, then each import and export with its signature, up to a page of each.
fn interface_of(facts: &ModuleFacts) -> String {
    let custom: Vec<&str> = facts.custom.iter().map(String::as_str).collect();
    let custom = match custom.as_slice() {
        [] => "none".to_owned(),
        custom => custom.join(", "),
    };
    let mut out = format!(
        "\nimports {}, exports {}, memories {}: {}; custom sections: {custom}",
        facts.imports.len(),
        facts.exports.len(),
        facts.memories.len(),
        facts.memories.join(", "),
    );
    // A name is untrusted and can be long: shown quoted, with its escapes, and cut.
    let name = |name: &str| format!("{:?}", cut(name, SHOWN_ENDPOINT));
    for import in facts.imports.iter().take(PAGE) {
        let (from, item) = (name(&import.module), import.item.keyword());
        let _ = write!(
            out,
            "\nimport {from} {}  {item} {}",
            name(&import.name),
            import.signature
        );
    }
    for export in facts.exports.iter().take(PAGE) {
        let item = export.item.keyword();
        let _ = write!(
            out,
            "\nexport {}  {item} {}",
            name(&export.name),
            export.signature
        );
    }
    let more = [
        ("imports", facts.imports.len()),
        ("exports", facts.exports.len()),
    ];
    for (what, all) in more.into_iter().filter(|(_, all)| *all > PAGE) {
        let _ = write!(
            out,
            "\nand {} more {what}: the module's text lists them all (add_evidence kind=source_tree tool=wasm-decompile)",
            all - PAGE
        );
    }
    out
}

/// Lays the modules of the tree `id` out as files under `<ledger>.sources/<id>`, once,
/// and says where, how many there are and which are largest.
fn laid_out(store: &Store, id: &EvidenceId, tree: &SourceTree) -> Result<String, Rejection> {
    let unwritable = |e: std::io::Error| {
        let message = format!("Its modules could not be laid out as files: {e}.");
        let next = "The tree is stored. Retry once, then tell the human.";
        reject("files_unwritable", id, message, next)
    };
    let mut texts = Vec::with_capacity(tree.modules().len());
    for (path, module) in tree.modules() {
        let text = store.evidence(&module.source)?;
        texts.push((
            path,
            text.ok_or_else(|| unknown_evidence(module.source.as_str()))?,
        ));
    }
    let sources = store.sources_dir();
    ledger_os::create_private_dir(&sources).map_err(unwritable)?;
    let dir = sources.join(id.as_str());
    let files = (texts.iter()).map(|(path, text)| (std::path::Path::new(path.as_str()), &text[..]));
    ledger_os::write_tree_once(&dir, files).map_err(unwritable)?;
    let dir = ledger_os::absolute(&dir).map_err(unwritable)?;
    let mut sizes: Vec<(usize, &str)> = (texts.iter())
        .map(|(path, text)| (text.len(), path.as_str()))
        .collect();
    sizes.sort_by(|(a, a_path), (b, b_path)| b.cmp(a).then(a_path.cmp(b_path)));
    let largest: Vec<String> = (sizes.iter().take(SHOWN))
        .map(|(size, path)| format!("{path} {size} bytes"))
        .collect();
    let split = match tree.split() {
        Split::Structural => "structurally",
        Split::Heuristic => "by a heuristic, so where one ends is a guess",
    };
    Ok(format!(
        "\n{} modules, read as {} and split {split}\nfiles in {}\nlargest: {}",
        tree.modules().len(),
        tree.format(),
        dir.display(),
        largest.join(", ")
    ))
}

/// How many calls the facts hold and to how many addresses, then the addresses that
/// no request shows of the sessions that loaded the script, most specific first.
fn searched(store: &Store, facts: &CodeFacts) -> Result<String, Rejection> {
    let sessions: Vec<EvidenceId> = (store.snapshot().ledger)
        .evidence_of(EvidenceKind::Session)
        .cloned()
        .collect();
    let (mut script, mut requests) = (None, Vec::new());
    for id in &sessions {
        // A session that does not read shows nothing.
        let Ok(record) = session(store, id) else {
            continue;
        };
        let Some(loaded) = (record.scripts().iter()).find(|s| s.source == *facts.script()) else {
            continue;
        };
        script.get_or_insert_with(|| loaded.address.as_str().to_owned());
        for sent in record.exchanges() {
            let exchange = store.evidence(&sent.exchange)?;
            let exchange = exchange
                .and_then(|bytes| rmcp::serde_json::from_slice::<HttpExchange>(&bytes).ok());
            requests.extend(exchange.map(|e| e.request));
        }
    }
    let address = script.as_deref().unwrap_or_default();
    let (calls, found) = (facts.calls(), facts.found());
    let read = calls.iter().filter(|c| c.template.is_some()).count();
    let distinct = named_in(facts, address).len();
    let mut out = format!(
        "\ncalls {}, read as a template {read}, distinct addresses {distinct}",
        calls.len()
    );
    if found > calls.len() as u64 {
        let _ = write!(
            out,
            "\nthe search found {found} calls; the first {} by module and line are kept",
            calls.len()
        );
    }
    match &script {
        Some(at) => {
            let _ = write!(
                out,
                "\ncompared with requests {}, of the sessions that loaded it from {}",
                requests.len(),
                shown(at)
            );
        }
        None => out
            .push_str("\nno session in this ledger loaded this script, so no capture is compared"),
    }
    let requests: Vec<&HttpRequest> = requests.iter().collect();
    let left = uncaptured(facts, address, &requests);
    if left.is_empty() {
        out.push_str("\nevery address read as a template is in a capture");
        return Ok(out);
    }
    let _ = write!(out, "\nno capture shows {} of {distinct}:", left.len());
    for named in left.iter().take(UNCAPTURED) {
        let first = named.calls.first().map_or_else(String::new, |c| c.at());
        let more = match named.calls.len().saturating_sub(1) {
            0 => String::new(),
            more => format!(" and {more} more calls"),
        };
        let _ = write!(out, "\n{}  {first}{more}", named.shown());
    }
    if let Some(more) = left.len().checked_sub(UNCAPTURED).filter(|n| *n > 0) {
        let _ = write!(out, "\nand {more} more");
    }
    Ok(out)
}

/// Evidence of `kind` a tool made from each input, by any tool at any version: the tree
/// recovered from a script or a module, the facts read in a module.
pub fn made_from(ledger: &Ledger, kind: EvidenceKind) -> BTreeMap<&EvidenceId, &EvidenceId> {
    let made = ledger.evidence_of(kind);
    let from = |made| Some((ledger.derivation_of(made)?.1.first()?, made));
    made.filter_map(from).collect()
}

/// The tree Wakaru recovered from each script, at any version: the trees of JavaScript,
/// which a request's call can be placed in and two versions of a script compared by. A
/// WebAssembly module's text from wasm-decompile is a tree too, and none of these.
pub fn recovered(ledger: &Ledger) -> BTreeMap<&EvidenceId, &EvidenceId> {
    let mut trees = made_from(ledger, EvidenceKind::SourceTree);
    let by_wakaru = |tree: &&EvidenceId| {
        (ledger.derivation_of(tree)).is_some_and(|(tool, _)| tool.id == runner::WAKARU.id)
    };
    trees.retain(|_, tree| by_wakaru(tree));
    trees
}

/// The record of the session `id`.
pub fn session(store: &Store, id: &EvidenceId) -> Result<Session, Rejection> {
    let record = store
        .evidence(id)?
        .ok_or_else(|| unknown_evidence(id.as_str()))?;
    Session::read(&record).map_err(|why| {
        let next = "Import the capture file again with add_evidence kind=session.";
        reject("evidence_malformed", id, format!("{why}."), next)
    })
}

/// An address as it is shown: the query string and the fragment can hold keys.
fn shown(address: &str) -> &str {
    let address = address.split(['?', '#']).next().unwrap_or_default();
    address
        .char_indices()
        .nth(SENTENCE)
        .map_or(address, |(at, _)| &address[..at])
}

/// What a session holds under one piece of evidence: the scripts parsed from a source,
/// the WebAssembly modules compiled from those bytes, or a socket.
enum Held<'s> {
    Scripts(Vec<&'s Script>),
    Modules(Vec<&'s Module>),
    Socket,
}

/// The first address, and how many more there are.
fn addresses<'a>(all: impl ExactSizeIterator<Item = &'a str>) -> String {
    let more = all.len().saturating_sub(1);
    let first = all.map(shown).next().unwrap_or_default();
    match more {
        0 => first.to_owned(),
        more => format!("{first} and {more} more addresses"),
    }
}

/// One page of the sessions this ledger holds, in the order they were imported: for each,
/// the tool that captured it, what it holds and the hosts the person approved.
fn sessions(store: &Store, snapshot: &Snapshot, after: Option<&str>) -> Result<String, Rejection> {
    let held = snapshot.ledger.evidence_added(EvidenceKind::Session);
    if held.is_empty() {
        let none = "no session in this ledger: a person captures one with `ledger-capture web` or `ledger-capture proxy`, then add_evidence kind=session path=<capture file> imports it";
        return Ok(stamp(snapshot, none));
    }
    let mut rows = Vec::with_capacity(held.len());
    for id in &held {
        let record = session(store, id)?;
        let header = record.header();
        let approved: Vec<&str> = header.approved.iter().map(String::as_str).collect();
        let text = format!(
            "session {}  {} {}  exchanges {}, scripts {}, sockets {}, WebAssembly modules {}  approved {}",
            short(id.as_str()),
            header.tool.id,
            header.tool.version,
            record.exchanges().len(),
            record.scripts().len(),
            record.sockets().len(),
            record.modules().len(),
            cut(&approved.join(", "), SENTENCE),
        );
        rows.push((short(id.as_str()).to_owned(), text));
    }
    let mut out = format!("sessions {}, in the order they were imported\n", held.len());
    out.push_str(&page_of(&rows, after)?);
    out.push_str("next: ask about=evidence subject=<session id> for a session's scripts, modules and sockets, or subject=<endpoint>, such as `GET api.example.com/users/{id}`, for an endpoint's captures");
    Ok(stamp(snapshot, &out))
}

/// One page of what the session `id` holds, one row per piece of evidence in id order:
/// for a script, its size, the address it was parsed from, its source map, and the tree
/// recovered from it; for a module, its size and address; for a socket, its address and
/// how many messages it kept.
fn scripts_of(
    store: &Store,
    snapshot: &Snapshot,
    id: &str,
    after: Option<&str>,
) -> Result<String, Rejection> {
    let ledger = &snapshot.ledger;
    let session_id = only(ledger.evidence_starting(id), id, unknown_evidence)?;
    match ledger.evidence_kind(session_id) {
        Some(EvidenceKind::Session) => {}
        Some(EvidenceKind::Socket) => return socket_summary(store, snapshot, session_id),
        _ => {
            return Err(reject(
                "evidence_not_a_session",
                id,
                format!(
                    "about=evidence with an id lists a session's scripts, modules and sockets, or sums up a socket, and this is neither: it is {}.",
                    what_is(ledger, session_id)
                ),
                "Give a session's or a socket's id, or an endpoint such as `GET api.example.com/users/{id}`.",
            ));
        }
    }
    let record = session(store, session_id)?;
    let mut held: BTreeMap<&EvidenceId, Held<'_>> = BTreeMap::new();
    for script in record.scripts() {
        let row = (held.entry(&script.source)).or_insert_with(|| Held::Scripts(Vec::new()));
        if let Held::Scripts(scripts) = row {
            scripts.push(script);
        }
    }
    for module in record.modules() {
        let row = (held.entry(&module.bytes)).or_insert_with(|| Held::Modules(Vec::new()));
        if let Held::Modules(modules) = row {
            modules.push(module);
        }
    }
    held.extend(record.sockets().iter().map(|socket| (socket, Held::Socket)));
    let cursor = (after.map(|text| only(ledger.evidence_starting(text), text, unknown_evidence)))
        .transpose()?;
    let trees = recovered(ledger);
    let (texts, facts) = (
        made_from(ledger, EvidenceKind::SourceTree),
        made_from(ledger, EvidenceKind::ModuleFacts),
    );
    let modules = (held.values())
        .filter(|h| matches!(h, Held::Modules(_)))
        .count();
    let mut out = format!(
        "session {}: scripts {}, sockets {}, WebAssembly modules {modules}\n",
        short(session_id.as_str()),
        held.len() - record.sockets().len() - modules,
        record.sockets().len()
    );
    let mut rows = (held.iter()).filter(|(source, _)| cursor.is_none_or(|c| *source > &c));
    let mut last = None;
    for (source, held) in rows.by_ref().take(PAGE) {
        last = Some(source);
        let id = short(source.as_str());
        let size = || -> Result<String, Rejection> {
            let stored = store.evidence(source)?;
            Ok(stored.map_or_else(|| "missing".into(), |s| format!("{} bytes", s.len())))
        };
        let made = |made: &BTreeMap<&EvidenceId, &EvidenceId>, what: &str| {
            made.get(source).map_or_else(
                || format!("no {what} yet"),
                |m| format!("{what} {}", short(m.as_str())),
            )
        };
        match held {
            Held::Socket => {
                let socket = stored_socket(store, source)?;
                let (address, count) = (shown(socket.address.as_str()), socket.messages.len());
                let _ = writeln!(out, "socket {id}  {address}  {count} messages");
            }
            Held::Modules(modules) => {
                let address = addresses(modules.iter().map(|m| m.address.as_str()));
                let (facts, text) = (made(&facts, "facts"), made(&texts, "text"));
                let _ = writeln!(out, "module {id}  {}  {address}  {facts}; {text}", size()?);
            }
            Held::Scripts(scripts) => {
                let address = addresses(scripts.iter().map(|s| s.address.as_str()));
                let tree = made(&trees, "tree");
                let map = match scripts.iter().find_map(|s| s.source_map.as_ref()) {
                    None => String::new(),
                    Some(SourceMap::Inline) => {
                        "; source map inline, which nothing reads yet".into()
                    }
                    Some(SourceMap::At(at)) => format!(
                        "; source map at {}, which only the person can get, by capturing that address",
                        shown(at)
                    ),
                };
                let _ = writeln!(out, "script {id}  {}  {address}  {tree}{map}", size()?);
            }
        }
    }
    match (last, rows.next()) {
        (Some(last), Some(_)) => {
            let _ = write!(out, "more: ask again with after={}", short(last.as_str()));
        }
        (None, _) => out.push_str("nothing"),
        _ => out.push_str("end"),
    }
    Ok(stamp(snapshot, &out))
}

/// The stored socket `id`.
fn stored_socket(store: &Store, id: &EvidenceId) -> Result<Socket, Rejection> {
    let bytes = store
        .evidence(id)?
        .ok_or_else(|| unknown_evidence(id.as_str()))?;
    Socket::read(&bytes).map_err(|why| {
        let next = "Import the capture file again with add_evidence kind=session.";
        reject("evidence_malformed", id, format!("{why}."), next)
    })
}

/// A socket summed up: where it was, how many messages went each way and of which
/// kind, and the values of the top-level string fields that take few.
fn socket_summary(
    store: &Store,
    snapshot: &Snapshot,
    id: &EvidenceId,
) -> Result<String, Rejection> {
    let socket = stored_socket(store, id)?;
    let (host, path) = url_host_and_path(socket.address.as_str());
    let mut out = format!(
        "socket {}  {}  page {}\nas an endpoint: `WS {host}{}`\nopened {} ms into the session; {} messages, {} more dropped past a limit\n",
        short(id.as_str()),
        shown(socket.address.as_str()),
        shown(socket.page.as_str()),
        cut(path, SENTENCE),
        socket.at,
        socket.messages.len(),
        socket.dropped,
    );
    for (direction, word) in [(Direction::Sent, "sent"), (Direction::Received, "received")] {
        let tally = socket.tally(direction);
        let _ = write!(out, "{word}: {} text, {} binary", tally.text, tally.binary);
        if tally.other > 0 {
            let _ = write!(out, ", {} of the text not a JSON object", tally.other);
        }
        out.push('\n');
        for (field, values) in &tally.fields {
            let values = values.as_ref().map_or_else(
                || String::from("many values, or ones that may be ids or tokens; not listed"),
                |values| {
                    let listed: Vec<String> = values
                        .iter()
                        .map(|(value, n)| format!("{value} {n}"))
                        .collect();
                    listed.join(", ")
                },
            );
            let _ = writeln!(out, "  {}: {values}", cut(field, SHOWN_FIELD));
        }
    }
    out.push_str(
        "next: propose a message_schema claim on the endpoint, with `body.<field>=<value>` after it for one kind of message, and all_captures=true. Binary messages are not read.",
    );
    Ok(stamp(snapshot, &out))
}

/// The rules' names for security services that are no bot wall: a header every HTTPS
/// site sends, and the ways HTTP asks for a login.
const NOT_WALLS: [&str; 6] = ["HSTS", "Basic", "Digest", "Kerberos", "NTLM", "SPNEGO"];

/// One line per host with what the rules read there and, when any of it is a security
/// service that can stand between a site and a program, one line that stops the agent.
fn read_on_hosts(facts: &TechnologyFacts) -> String {
    let mut out = String::new();
    let mut guards = Vec::new();
    for (host, found) in &facts.hosts {
        let mut named = Vec::with_capacity(found.len());
        for (name, technology) in found {
            if technology.categories.contains("Security") && !NOT_WALLS.contains(&name.as_str()) {
                guards.push(format!("{name} on {host}"));
            }
            named.push(technology.named(name));
        }
        let named = if named.is_empty() {
            String::from("nothing the rules know")
        } else {
            named.join(", ")
        };
        let _ = write!(out, "\n{host}: {named}");
    }
    if facts.hosts.is_empty() {
        out.push_str("\nno host answered in this session");
    }
    if !guards.is_empty() {
        let _ = write!(
            out,
            "\nbot wall or other security service: {}. Stop and tell the person; do not try to get around it.",
            guards.join(", ")
        );
    }
    out
}

/// The bytes of a file that is parsed whole: a regular file of at most `max` bytes.
fn read_whole(path: &str, max: u64) -> Result<Vec<u8>, Rejection> {
    let meta = std::fs::metadata(path).map_err(StoreError::Io)?;
    if !meta.is_file() {
        return Err(reject(
            "evidence_unreadable",
            "path",
            "It is not a regular file.",
            "Check that the path is a local file this server can read.",
        ));
    }
    if meta.len() > max {
        return Err(reject(
            "evidence_too_large",
            "path",
            format!("{} bytes, limit {max}.", meta.len()),
            "Nothing was recorded. Give a smaller file, such as a HAR file of fewer requests, or tell the human.",
        ));
    }
    // The file can grow after it was measured; no more than the limit is read either way.
    let mut bytes = Vec::new();
    let file = std::fs::File::open(path).map_err(StoreError::Io)?;
    (file.take(max).read_to_end(&mut bytes)).map_err(StoreError::Io)?;
    Ok(bytes)
}

/// Stores a capture file from `ledger-capture web` or `proxy`: each exchange as
/// `http_exchange` evidence, each script's source as `artifact`, each socket as
/// `socket`, then the session record that names them by id. A file that is not a
/// capture records nothing.
fn add_session(store: &Store, path: &str) -> Result<String, Rejection> {
    let bytes = read_whole(path, Session::MAX_CAPTURE as u64)?;
    let captured = Session::from_capture(&bytes).map_err(|why| {
        reject(
            "evidence_malformed",
            "path",
            format!("It is not a capture file: {why}."),
            "Nothing was recorded. A session is the file a person writes with `ledger-capture web` or `ledger-capture proxy`; give that file.",
        )
    })?;
    drop(bytes);
    let session = &captured.session;
    // Checked before the first write, so that a refusal leaves nothing behind.
    {
        let ledger = &store.snapshot().ledger;
        for (id, kind) in session.named() {
            match ledger.evidence_kind(id) {
                Some(stored) if stored != kind => {
                    return Err(StoreError::OtherKind(id.clone(), stored).into());
                }
                _ => {}
            }
        }
    }
    let before = store.snapshot().seq;
    for exchange in &captured.exchanges {
        store.add_evidence(EvidenceKind::HttpExchange, exchange)?;
    }
    for bytes in captured.sources.iter().chain(&captured.modules) {
        store.add_evidence(EvidenceKind::Artifact, bytes)?;
    }
    for socket in &captured.sockets {
        store.add_evidence(EvidenceKind::Socket, socket)?;
    }
    let id = store.add_evidence(EvidenceKind::Session, &captured.record)?;
    let after = store.snapshot();
    let header = session.header();
    let list = |hosts: &BTreeSet<String>| hosts.iter().cloned().collect::<Vec<_>>().join(", ");
    let blocked = match header.blocked.len() {
        0 => "none".to_owned(),
        _ => format!(
            "{}; nothing was sent to them. Only the person can approve one, by capturing again",
            list(&header.blocked)
        ),
    };
    let body = format!(
        "imported a session by {} {}: exchanges {}, scripts {}, sockets {}, WebAssembly modules {}, new pieces of evidence {}\n\
         approved hosts: {}\nblocked hosts: {blocked}\nevidence {}",
        header.tool.id,
        header.tool.version,
        session.exchanges().len(),
        session.scripts().len(),
        session.sockets().len(),
        session.modules().len(),
        after.seq - before,
        list(&header.approved),
        short(id.as_str()),
    );
    Ok(stamp(&after, &body))
}

/// Stores a local capture file as evidence and returns its id. A HAR file given
/// as `http_exchange` is split into one piece of evidence per entry, and a session
/// from `ledger-capture web` into its exchanges, its scripts and the record of both.
/// A file given as `binary_facts` must hold facts already; a program goes through [`source`].
///
/// # Errors
/// The file cannot be read or stored, or is not in the format its kind requires.
pub fn add_evidence(store: &Store, kind: EvidenceKind, path: &str) -> Result<String, Rejection> {
    if kind == EvidenceKind::Session {
        return add_session(store, path);
    }
    let made_by_tool = match kind {
        EvidenceKind::TechnologyFacts => Some((
            "Technology facts are made only by the fingerprint tool, from a session in this ledger.",
            "Nothing was recorded. Call add_evidence kind=technology_facts tool=fingerprint inputs=[<session id>].",
        )),
        EvidenceKind::SourceTree => Some((
            "A source tree is made only by the wakaru tool, from a script in this ledger.",
            "Nothing was recorded. Call add_evidence kind=source_tree tool=wakaru inputs=[<script id>].",
        )),
        EvidenceKind::CodeFacts => Some((
            "Code facts are made only by the ast-grep tool, from a source tree in this ledger.",
            "Nothing was recorded. Call add_evidence kind=code_facts tool=ast-grep inputs=[<tree id>].",
        )),
        EvidenceKind::Socket => Some((
            "A socket comes only from the session a person captured it in.",
            "Nothing was recorded. Give the capture file with add_evidence kind=session.",
        )),
        EvidenceKind::ModuleFacts => Some((
            "Module facts are made only by the wasm-tools tool, from a WebAssembly module in this ledger.",
            "Nothing was recorded. Call add_evidence kind=module_facts tool=wasm-tools inputs=[<module id>].",
        )),
        _ => None,
    };
    if let Some((message, next)) = made_by_tool {
        return Err(reject("evidence_made_by_tool", "path", message, next));
    }
    if kind == EvidenceKind::BinaryFacts {
        let bytes = read_whole(path, MAX_PARSED_EVIDENCE as u64)?;
        if rmcp::serde_json::from_slice::<BinaryFacts>(&bytes).is_err() {
            return Err(reject(
                "evidence_malformed",
                "path",
                "The file is not in the format its kind requires.",
                "Nothing was recorded. Give the program file itself, or facts in the format this server stores.",
            ));
        }
    }
    if kind == EvidenceKind::LiveSnapshot {
        let bytes = read_whole(path, MAX_CAPTURE)?;
        let (capture, memory) = Capture::split(&bytes).map_err(|why| {
            reject(
                "evidence_malformed",
                "path",
                why,
                "Nothing was recorded. Only a human makes a live capture, with `ledger-capture` in a terminal; give the file it wrote.",
            )
        })?;
        let id = store.add_evidence(kind, &bytes)?;
        let seen: Vec<String> = (capture.observed.iter())
            .map(|(name, seen)| format!("{name} {seen}"))
            .collect();
        // The agent is told what the human saw, under the names a layout must use.
        let body = format!(
            "{} bytes of `{}` at {:#x}; seen then: {}\nevidence {}",
            memory.len(),
            capture.process,
            capture.address,
            seen.join(", "),
            short(id.as_str())
        );
        return Ok(stamp(&store.snapshot(), &body));
    }
    let har = (kind == EvidenceKind::HttpExchange)
        .then(|| read_whole(path, MAX_HAR))
        .transpose()?
        .and_then(|bytes| har_exchanges(&bytes));
    let Some(exchanges) = har else {
        let id = store.add_evidence_file(kind, path)?;
        let body = format!("evidence {}", short(id.as_str()));
        return Ok(stamp(&store.snapshot(), &body));
    };
    // Only the number: a snapshot held across the writes would make each one copy the ledger.
    let before = store.snapshot().seq;
    let total = exchanges.len();
    for exchange in exchanges {
        let exchange =
            rmcp::serde_json::to_vec(&exchange).map_err(|e| StoreError::Core(e.into()))?;
        store.add_evidence(kind, &exchange)?;
    }
    // Each new piece of evidence is one event; repeats inside the file and re-imports add none.
    let after = store.snapshot();
    let new = after.seq - before;
    let body = format!(
        "imported {total} exchanges from the HAR file, {new} of them new\n\
         list the ones for an endpoint with ask about=evidence subject=`METHOD host/path`"
    );
    Ok(stamp(&after, &body))
}

/// Withdraws a claim. Its history stays; its dependents go on hold.
///
/// # Errors
/// The id names no claim or more than one.
pub fn retract(store: &Store, claim: &str, reason: String) -> Result<String, Rejection> {
    // Dependents not on hold yet. The snapshot is let go before the write, which would
    // otherwise have to copy the ledger it still shares.
    let (id, free) = {
        let ledger = &store.snapshot().ledger;
        let id = find_claim(ledger, claim)?;
        let free: Vec<ClaimId> = (ledger.dependents(&id).into_iter())
            .filter(|d| ledger.status(d) != Some(Status::Blocked))
            .cloned()
            .collect();
        (id, free)
    };
    store.append(Event::Retracted {
        claim: id.clone(),
        reason,
    })?;
    let after = store.snapshot();
    let on_hold = (free.iter())
        .filter(|d| after.ledger.status(d) == Some(Status::Blocked))
        .count();
    let body = format!(
        "{}\ndependents now on hold: {on_hold}",
        row_of(&after.ledger, &id)
    );
    Ok(stamp(&after, &body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::FINGERPRINT;
    use ledger_checkers::rizin_facts;
    use ledger_core::session::Socket;
    use ledger_core::{ClaimKind, MemoryLayout, RequestSignature, SigAlgorithm, SigEncoding};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn layout(
        name: &str,
        size: u64,
        premises: &[&str],
    ) -> Result<Claim, Box<dyn std::error::Error>> {
        let premises: Result<_, _> = premises.iter().map(|p| premise(p)).collect();
        Ok(Claim {
            kind: ClaimKind::MemoryLayout(MemoryLayout {
                type_name: name.into(),
                size,
                fields: vec![],
            }),
            premises: premises?,
        })
    }

    /// A premise as an agent writes it: any string, usually a short id.
    fn premise(text: &str) -> Result<ClaimId, rmcp::serde_json::Error> {
        rmcp::serde_json::from_value(rmcp::serde_json::Value::String(text.into()))
    }

    /// The short id on a response's first row.
    fn id_in(response: &str) -> &str {
        let row = response.lines().nth(1).unwrap_or_default();
        row.split_whitespace().nth(1).unwrap_or_default()
    }

    fn rejected(result: Result<String, Rejection>) -> String {
        result.map_or_else(|r| r.to_string(), |ok| format!("NOT REJECTED: {ok}"))
    }

    #[test]
    fn a_session_reads_as_expected() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let snapshot = dir.path().join("player.bin");
        std::fs::write(&snapshot, [0u8; 32])?;
        let path = snapshot.to_str().ok_or("path")?;
        let added =
            add_evidence(&store, EvidenceKind::MemorySnapshot, path).map_err(|r| r.to_string())?;
        let ev = added.rsplit(' ').next().unwrap_or_default().to_owned();

        let mut log = format!("add_evidence\n{added}\n");
        let mut say = |verb: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "\n{verb}\n{text}\n");
            text
        };
        let player = say(
            "propose Player (32 bytes) with the snapshot",
            propose(
                &store,
                layout("Player", 32, &[])?,
                std::slice::from_ref(&ev),
            ),
        );
        let player = id_in(&player).to_owned();
        say(
            "propose it again: a no-op",
            propose(&store, layout("Player", 32, &[])?, &[]),
        );
        let boss = say(
            "propose Boss (64 bytes) with the snapshot: refuted",
            propose(&store, layout("Boss", 64, &[])?, std::slice::from_ref(&ev)),
        );
        let boss = id_in(&boss).to_owned();
        say(
            "propose Boss again with the same snapshot: the verdict stands, nothing is replayed",
            propose(&store, layout("Boss", 64, &[])?, &[ev]),
        );
        let pet = say(
            "propose Pet resting on Player",
            propose(&store, layout("Pet", 8, &[&player])?, &[]),
        );
        let pet = id_in(&pet).to_owned();
        say(
            "propose Minion resting on Boss: refused",
            propose(&store, layout("Minion", 8, &[&boss])?, &[]),
        );
        say(
            "ask about=affected claim=Player",
            ask(&store, About::Affected, Some(&player), None, None),
        );
        say(
            "retract Player",
            retract(&store, &player, "wrong build".into()),
        );
        say(
            "ask about=on_hold",
            ask(&store, About::OnHold, None, None, None),
        );
        say(
            "ask about=subject subject=Boss",
            ask(&store, About::Subject, None, Some("Boss"), None),
        );
        say(
            "ask about=claim claim=Pet",
            ask(&store, About::Claim, Some(&pet), None, None),
        );
        say("explain Boss", explain(&store, &boss));
        say("explain Pet", explain(&store, &pet));
        say("ask about=all", ask(&store, About::All, None, None, None));
        insta::assert_snapshot!("session", log);
        Ok(())
    }

    #[test]
    fn every_rejection_reads_as_expected() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let request = dir.path().join("request.json");
        let exchange =
            br#"{"request": {"method": "POST", "url": "https://game.example/score?key=s3cret"}}"#;
        std::fs::write(&request, exchange)?;
        let garbage = dir.path().join("garbage.json");
        std::fs::write(&garbage, b"not json")?;
        let add = |path: &std::path::Path| -> Result<String, Box<dyn std::error::Error>> {
            let path = path.to_str().ok_or("path")?;
            let added = add_evidence(&store, EvidenceKind::HttpExchange, path)
                .map_err(|r| r.to_string())?;
            Ok(added.rsplit(' ').next().unwrap_or_default().to_owned())
        };
        let (request, garbage) = (add(&request)?, add(&garbage)?);
        let key_file = dir.path().join("key.bin");
        std::fs::write(&key_file, [0x00, 0xff])?;
        let key_path = key_file.to_str().ok_or("path")?;
        let key =
            add_evidence(&store, EvidenceKind::Secret, key_path).map_err(|r| r.to_string())?;
        let key = key.rsplit(' ').next().unwrap_or_default().to_owned();
        let cite = |text: &str| -> Result<EvidenceId, rmcp::serde_json::Error> {
            rmcp::serde_json::from_value(rmcp::serde_json::Value::String(text.into()))
        };
        let (key, unknown_key, not_a_key) = (cite(&key)?, cite("0123abcd")?, cite(&request)?);
        // Every id starts with the empty string; with one claim and one piece of evidence
        // it must still name neither.
        let lone = Store::open(dir.path().join("lone.db"))?;
        add_evidence(&lone, EvidenceKind::Secret, key_path).map_err(|r| r.to_string())?;
        propose(&lone, layout("T", 8, &[])?, &[]).map_err(|r| r.to_string())?;
        // Files one byte over the limits for files read whole, made without writing them.
        let sparse = |name: &str, len: u64| -> Result<String, Box<dyn std::error::Error>> {
            let file = dir.path().join(name);
            std::fs::File::create(&file)?.set_len(len)?;
            Ok(file.to_str().ok_or("path")?.to_owned())
        };
        let big_har = sparse("big.har", MAX_HAR + 1)?;
        let big_facts = sparse("big.facts.json", MAX_PARSED_EVIDENCE as u64 + 1)?;
        let dir_path = dir.path().to_str().ok_or("path")?;
        let signature = |endpoint: &str, key: &EvidenceId| Claim {
            kind: ClaimKind::RequestSignature(RequestSignature {
                endpoint: endpoint.into(),
                header: "X-Sig".into(),
                algorithm: SigAlgorithm::HmacSha256,
                encoding: SigEncoding::Hex,
                key: key.clone(),
                signed: vec![],
            }),
            premises: BTreeSet::new(),
        };
        let all = [
            rejected(propose(&store, layout("", 0, &[])?, &[])),
            rejected(propose(&store, layout("T", 8, &["0123abcd"])?, &[])),
            rejected(propose(&store, layout("T", 8, &[])?, &["0123abcd".into()])),
            rejected(propose(
                &store,
                layout("T", 8, &[])?,
                std::slice::from_ref(&request),
            )),
            rejected(propose(&store, signature("POST /score", &key), &[garbage])),
            rejected(propose(
                &store,
                signature("POST /purchase", &key),
                &[request],
            )),
            rejected(propose(&store, signature("POST /score", &unknown_key), &[])),
            rejected(propose(&store, signature("POST /score", &not_a_key), &[])),
            rejected(propose(&store, signature("/score", &key), &[])),
            rejected(propose(
                &store,
                signature("POST /score type=json", &key),
                &[],
            )),
            rejected(ask(&store, About::Claim, None, None, None)),
            rejected(ask(&store, About::Subject, None, None, None)),
            rejected(ask(&store, About::All, None, None, Some("0123abcd"))),
            rejected(explain(&store, "0123abcd")),
            rejected(explain(&store, "")),
            rejected(retract(&store, "0123abcd", String::new())),
            rejected(add_evidence(
                &store,
                EvidenceKind::MemorySnapshot,
                "/no/such/capture.bin",
            )),
            rejected(add_evidence(&lone, EvidenceKind::MemorySnapshot, key_path)),
            rejected(explain(&lone, "")),
            rejected(retract(&lone, "", String::new())),
            rejected(propose(&lone, layout("U", 8, &[])?, &[String::new()])),
            rejected(add_evidence(&store, EvidenceKind::HttpExchange, dir_path)),
            rejected(add_evidence(&store, EvidenceKind::HttpExchange, &big_har)),
            rejected(add_evidence(&store, EvidenceKind::BinaryFacts, &big_facts)),
        ];
        insta::assert_snapshot!("rejections", all.join("\n"));
        Ok(())
    }

    #[test]
    fn every_refused_source_of_evidence_reads_as_expected() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let sourced = |kind, path, tool, inputs: &[&str]| {
            let inputs: Vec<String> = inputs.iter().map(|&i| i.to_owned()).collect();
            let found = source(&store, kind, path, tool, &inputs);
            rejected(found.map(|_| String::from("a source")))
        };
        let facts = EvidenceKind::BinaryFacts;
        let all = [
            // A target Rizin would open as a debugger, and a program that is not there.
            sourced(facts, Some("dbg:///usr/bin/true"), None, &[]),
            sourced(facts, Some("/no/such/program"), None, &[]),
            sourced(facts, None, Some("objdump"), &[]),
            sourced(EvidenceKind::MemorySnapshot, None, Some("rizin"), &[]),
            sourced(facts, None, Some("rizin"), &["0123abcd"]),
            sourced(facts, None, None, &[]),
            sourced(facts, Some("Cargo.toml"), Some("rizin"), &[]),
        ];
        assert_eq!(store.snapshot().seq, 0, "a refused source was recorded");
        insta::assert_snapshot!("source_rejections", all.join("\n"));
        Ok(())
    }

    #[test]
    fn a_har_file_is_imported_and_listed_by_endpoint() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let entry = |method: &str, url: &str, status: u16| {
            rmcp::serde_json::json!({
                "startedDateTime": "2026-11-26T10:00:00Z",
                "request": {"method": method, "url": url, "headers": [{"name": "accept", "value": "*/*"}]},
                "response": {"status": status, "headers": [], "content": {"mimeType": "application/json", "text": "{\"id\": 1}"}},
            })
        };
        let har = rmcp::serde_json::json!({"log": {"version": "1.2", "entries": [
            entry("GET", "https://crates.io/api/v1/crates/serde?include=x&token=s3cret", 200),
            entry("GET", "https://crates.io/api/v1/crates/tokio", 200),
            entry("GET", "https://crates.io/api/v1/crates/nope", 404),
            entry("GET", "https://crates.io/assets/app.js", 200),
            entry("POST", "https://crates.io/api/v1/crates/serde", 0),
        ]}});
        let file = dir.path().join("session.har");
        std::fs::write(&file, har.to_string())?;
        let path = file.to_str().ok_or("path")?;
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
        };
        say(
            "add_evidence session.har",
            add_evidence(&store, EvidenceKind::HttpExchange, path),
        );
        say(
            "add it again",
            add_evidence(&store, EvidenceKind::HttpExchange, path),
        );
        let crates = "GET crates.io/api/v1/crates/{name}";
        say(
            "ask about=evidence, the crate endpoint",
            ask(&store, About::Evidence, None, Some(crates), None),
        );
        say(
            "ask about=evidence, only requests with include",
            ask(
                &store,
                About::Evidence,
                None,
                Some("GET crates.io/api/v1/crates/{name}?include"),
                None,
            ),
        );
        // A claim about 200 responses, replayed on all its captures: the 404 and the script stay out.
        let found = Claim {
            kind: ClaimKind::ResponseSchema(ledger_core::ResponseSchema {
                endpoint: crates.into(),
                status: 200,
                schema: rmcp::serde_json::json!({"required": ["id"]}),
            }),
            premises: BTreeSet::new(),
        };
        say(
            "propose on all captures: 200 responses of the crate endpoint",
            propose_on_all(&store, found.clone(), &[]),
        );
        let mut elsewhere = found;
        if let ClaimKind::ResponseSchema(schema) = &mut elsewhere.kind {
            schema.endpoint = "GET docs.rs/crate/{name}".into();
        }
        say(
            "propose on all captures: an endpoint nothing was captured for",
            propose_on_all(&store, elsewhere, &[]),
        );
        say(
            "ask about=evidence, an endpoint nothing was captured for",
            ask(
                &store,
                About::Evidence,
                None,
                Some("GET docs.rs/crate/{name}"),
                None,
            ),
        );
        say(
            "ask about=evidence, not an endpoint",
            ask(&store, About::Evidence, None, Some("crates"), None),
        );
        say(
            "ask about=evidence, no subject",
            ask(&store, About::Evidence, None, None, None),
        );
        insta::assert_snapshot!("har_import", log);
        assert!(!log.contains("s3cret"), "a query string was echoed");
        Ok(())
    }

    /// A HAR file of a site's pages and files, and of two GraphQL operations at one address.
    fn pages_files_and_operations(
        dir: &std::path::Path,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let entry = |method: &str, url: &str, media: &str, body: Option<&str>| {
            let mut request =
                rmcp::serde_json::json!({"method": method, "url": url, "headers": []});
            if let Some(text) = body {
                request["postData"] =
                    rmcp::serde_json::json!({"mimeType": "application/json", "text": text});
            }
            rmcp::serde_json::json!({
                "request": request,
                "response": {"status": 200, "headers": [{"name": "content-type", "value": media}], "content": {"text": "{\"data\": {}}"}},
            })
        };
        let operation = |name: &str, id: u8| {
            format!(r#"{{"operationName": "{name}", "variables": {{"id": {id}}}}}"#)
        };
        let graphql = "https://api.shop.example/graphql";
        let har = rmcp::serde_json::json!({"log": {"entries": [
            entry("GET", "https://shop.example/about", "text/html; charset=utf-8", None),
            entry("GET", "https://shop.example/pricing", "text/html", None),
            entry("GET", "https://shop.example/logo.png", "image/png", None),
            entry("GET", "https://shop.example/favicon.ico", "image/x-icon", None),
            entry("POST", graphql, "application/json", Some(&operation("GetCart", 1))),
            entry("POST", graphql, "application/json", Some(&operation("GetCart", 2))),
            entry("POST", graphql, "application/json", Some(&operation("AddItem", 1))),
        ]}});
        let file = dir.join("site.har");
        std::fs::write(&file, har.to_string())?;
        Ok(file.to_str().ok_or("path")?.to_owned())
    }

    /// The runs of the one held verdict a claim has, by the claim's short id.
    fn held_on(store: &Store, reply: &str) -> Option<u64> {
        let ledger = &store.snapshot().ledger;
        let id = ledger.claims_starting(id_in(reply)).next()?;
        ledger.verdicts(id).iter().find_map(|v| match v {
            Verdict::Held { runs, .. } => Some(runs.get()),
            _ => None,
        })
    }

    #[test]
    fn an_operation_claim_on_all_captures_says_which_carry_no_document() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let post = |body: rmcp::serde_json::Value| {
            rmcp::serde_json::json!({
                "request": {"method": "POST", "url": "https://api.shop.example/graphql", "headers": [], "postData": {"text": body.to_string()}},
                "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
            })
        };
        let persisted =
            rmcp::serde_json::json!({"persistedQuery": {"version": 1, "sha256Hash": "ab12"}});
        let har = rmcp::serde_json::json!({"log": {"entries": [
            post(rmcp::serde_json::json!({"operationName": "GetCart", "query": "query GetCart { cart { sku } }"})),
            post(rmcp::serde_json::json!({"operationName": "GetCart", "extensions": persisted})),
            post(rmcp::serde_json::json!({"operationName": "AddItem", "query": "mutation AddItem { add }"})),
        ]}});
        let file = dir.path().join("graphql.har");
        std::fs::write(&file, har.to_string())?;
        let path = file.to_str().ok_or("path")?;
        add_evidence(&store, EvidenceKind::HttpExchange, path).map_err(|r| r.to_string())?;
        let claim = |operation_type| Claim {
            kind: ClaimKind::GraphqlOperation(ledger_core::GraphqlOperation {
                endpoint: "POST api.shop.example/graphql".into(),
                operation: "GetCart".into(),
                operation_type,
                fields: ["cart".to_owned()].into(),
            }),
            premises: BTreeSet::new(),
        };
        let true_one = propose_on_all(&store, claim(ledger_core::OperationType::Query), &[])
            .map_err(|r| r.to_string())?;
        assert_eq!(held_on(&store, &true_one), Some(1), "{true_one}");
        assert!(
            true_one.contains("1 capture that names `GetCart` carries no document, as a persisted query does, so it is not about this claim"),
            "{true_one}"
        );
        let wrong = propose_on_all(&store, claim(ledger_core::OperationType::Mutation), &[])
            .map_err(|r| r.to_string())?;
        assert!(
            wrong.contains("refuted by") && wrong.contains("`GetCart` is a query"),
            "{wrong}"
        );
        Ok(())
    }

    #[test]
    fn all_captures_keeps_to_the_endpoint_scope() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let har = pages_files_and_operations(dir.path())?;
        add_evidence(&store, EvidenceKind::HttpExchange, &har).map_err(|r| r.to_string())?;
        let propose = |kind| {
            let claim = Claim {
                kind,
                premises: BTreeSet::new(),
            };
            propose_on_all(&store, claim, &[]).map_err(|r| r.to_string())
        };
        let statuses = |endpoint: &str| {
            ClaimKind::StatusSet(ledger_core::StatusSet {
                endpoint: endpoint.into(),
                statuses: [200].into(),
            })
        };
        let pages = propose(statuses("GET shop.example/{page} type=text/html"))?;
        assert_eq!(held_on(&store, &pages), Some(2), "{pages}");
        let files = propose(statuses("GET shop.example/{file}"))?;
        assert_eq!(held_on(&store, &files), Some(4), "{files}");
        let cart = ClaimKind::RequestBodySchema(ledger_core::RequestBodySchema {
            endpoint: "POST api.shop.example/graphql body.operationName=GetCart".into(),
            schema: rmcp::serde_json::json!({"properties": {"operationName": {"const": "GetCart"}}}),
        });
        let cart = propose(cart)?;
        assert_eq!(held_on(&store, &cart), Some(2), "{cart}");
        let listed = |endpoint| {
            ask(&store, About::Evidence, None, Some(endpoint), None).map_err(|r| r.to_string())
        };
        let html = listed("GET shop.example/{page} type=text/html")?;
        assert_eq!(html.matches("evidence ").count(), 2, "{html}");
        let add = listed("POST api.shop.example/graphql body.operationName=AddItem")?;
        assert_eq!(add.matches("evidence ").count(), 1, "{add}");
        Ok(())
    }

    /// A request before the login, the login, and a request that sends its token.
    const LOGIN: &str = r#"{"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["api.shop.example"]}}
{"exchange": {"at": 0, "page": "https://shop.example/", "exchange": {"request": {"method": "GET", "url": "https://api.shop.example/v1/me"}, "response": {"status": 401}}}}
{"exchange": {"at": 10, "page": "https://shop.example/", "exchange": {"request": {"method": "POST", "url": "https://api.shop.example/v1/login", "body": {"text": "{\"password\": \"hunter2hunter2\"}"}}, "response": {"status": 200, "body": {"text": "{\"token\": \"tok-s3cret-0001\", \"user\": \"ann-0000000001\"}"}}}}}
{"exchange": {"at": 20, "page": "https://shop.example/", "exchange": {"request": {"method": "GET", "url": "https://api.shop.example/v1/me", "headers": [{"name": "authorization", "value": "Bearer tok-s3cret-0001"}]}, "response": {"status": 200}}}}
"#;

    #[test]
    fn all_captures_gives_a_flow_claim_its_sessions_and_never_shows_a_value() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let file = dir.path().join("login.session");
        std::fs::write(&file, LOGIN)?;
        let path = file.to_str().ok_or("path")?;
        let imported =
            add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
        let session = named(&store, &imported)?;
        let flow = |endpoint: &str, source: &str, source_place: &str| Claim {
            kind: ClaimKind::FlowsFrom(ledger_core::FlowsFrom {
                endpoint: endpoint.into(),
                place: "header:Authorization".into(),
                source: source.into(),
                source_place: source_place.into(),
            }),
            premises: BTreeSet::new(),
        };
        let flows =
            |endpoint: &str, place: &str| flow(endpoint, "POST api.shop.example/v1/login", place);
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
            text
        };
        let me = "GET api.shop.example/v1/me";
        let held = say(
            "the token flows",
            propose_on_all(&store, flows(me, "body:/token"), &[]),
        );
        assert_eq!(held_on(&store, &held), Some(1), "{held}");
        let id = find_claim(&store.snapshot().ledger, id_in(&held)).map_err(|r| r.to_string())?;
        let read: BTreeSet<EvidenceId> = store
            .snapshot()
            .ledger
            .evidence_read(&id)
            .cloned()
            .collect();
        assert!(read.contains(&session) && read.len() == 4, "{read:?}");
        say("explain it", explain(&store, id_in(&held)));
        let wrong = say(
            "another value of the login",
            propose_on_all(&store, flows(me, "body:/user"), &[]),
        );
        assert!(wrong.contains("refuted by"), "{wrong}");
        say(
            "a value the login never gave",
            propose_on_all(&store, flows(me, "body:/name"), &[]),
        );
        say(
            "no request is about the endpoint",
            propose_on_all(
                &store,
                flows("GET api.shop.example/v1/cart", "body:/token"),
                &[],
            ),
        );
        let nowhere = flow("GET /v1/cart", "POST /v1/logout", "body:/token");
        say(
            "no capture is about either endpoint",
            propose_on_all(&store, nowhere, &[]),
        );
        insta::assert_snapshot!("flows_from", log);
        for value in ["s3cret", "hunter2", "ann-0"] {
            assert!(!log.contains(value), "a value was shown: {value}");
        }
        Ok(())
    }

    #[test]
    fn a_request_value_is_traced_to_the_response_that_gave_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let file = dir.path().join("login.session");
        std::fs::write(&file, LOGIN)?;
        let path = file.to_str().ok_or("path")?;
        let imported =
            add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
        let record = session(&store, &named(&store, &imported)?).map_err(|r| r.to_string())?;
        let exchange = |at: usize| record.exchanges()[at].exchange.to_string();
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
            text
        };
        let flows = |subject: &str, after| ask(&store, About::Flows, None, Some(subject), after);
        let me = say(
            "the request that sends the token",
            flows(&exchange(2), None),
        );
        assert!(me.contains("from the response of evidence"), "{me}");
        say(
            "the login: its password was never seen before",
            flows(&exchange(1), None),
        );
        say(
            "a session is not a request",
            flows(&named(&store, &imported)?.to_string(), None),
        );
        say("no subject", ask(&store, About::Flows, None, None, None));
        let har = pages_files_and_operations(dir.path())?;
        add_evidence(&store, EvidenceKind::HttpExchange, &har).map_err(|r| r.to_string())?;
        let alone = store
            .http_evidence(None, 1)?
            .into_iter()
            .next()
            .ok_or("no capture")?
            .0;
        let in_none = flows(&alone, None).err().map(|r| r.code);
        assert_eq!(in_none, Some("exchange_in_no_session"));
        insta::assert_snapshot!("flows_of", log);
        for value in ["s3cret", "hunter2", "ann-0"] {
            assert!(!log.contains(value), "a value was shown: {value}");
        }
        Ok(())
    }

    #[test]
    fn values_a_response_gave_come_first_and_unread_exchanges_are_counted() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let agent = rmcp::serde_json::json!({"name": "user-agent", "value": "Mozilla/5.0 (X11)"});
        let sid = rmcp::serde_json::json!({"name": "cookie", "value": "sid=sid-0123456789"});
        let given =
            rmcp::serde_json::json!({"name": "set-cookie", "value": "sid=sid-0123456789; Path=/"});
        let sent = |at: u64, url: &str, headers, response| rmcp::serde_json::json!({"exchange": {"at": at, "page": "https://shop.example/", "exchange": {"request": {"method": "GET", "url": url, "headers": headers}, "response": response}}});
        let capture = [
            rmcp::serde_json::json!({"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["shop.example"]}}),
            sent(
                0,
                "https://shop.example/",
                [&agent].to_vec(),
                rmcp::serde_json::json!({"status": 200, "headers": [given]}),
            ),
            sent(
                10,
                "https://shop.example/v1/me",
                [&agent, &sid].to_vec(),
                rmcp::serde_json::json!({"status": 200}),
            ),
        ];
        let file = dir.path().join("cookie.session");
        std::fs::write(&file, capture.map(|l| l.to_string()).join("\n"))?;
        let path = file.to_str().ok_or("path")?;
        let imported =
            add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
        let record = session(&store, &named(&store, &imported)?).map_err(|r| r.to_string())?;
        let id = record.exchanges()[1].exchange.to_string();
        let asked = || ask(&store, About::Flows, None, Some(&id), None).map_err(|r| r.to_string());
        let rows = asked()?;
        let cookie = rows.find("cookie:sid  14 bytes  from the response of evidence");
        let agent = rows.find("header:user-agent  17 bytes  first sent by the request of evidence");
        assert!(
            cookie.is_some() && agent.is_some() && cookie < agent,
            "{rows}"
        );
        // An earlier exchange whose file is gone is counted, not searched.
        let first = record.exchanges()[0].exchange.as_str();
        std::fs::remove_file(dir.path().join("l.db.evidence").join(first))?;
        let rows = asked()?;
        assert!(
            rows.contains("\n1 earlier exchanges could not be read and were not searched\n"),
            "{rows}"
        );
        assert_eq!(
            rows.matches("not seen earlier in this session").count(),
            2,
            "{rows}"
        );
        Ok(())
    }

    #[test]
    fn the_login_playbook_applies_once_a_session_sends_a_cookie_or_a_token() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let applies = || -> Result<bool, Box<dyn std::error::Error>> {
            let listed =
                ask(&store, About::Playbooks, None, None, None).map_err(|r| r.to_string())?;
            Ok(listed.contains("sessions-and-login"))
        };
        let import = |name: &str, text: &str| -> TestResult {
            let file = dir.path().join(name);
            std::fs::write(&file, text)?;
            let path = file.to_str().ok_or("path")?;
            add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
            Ok(())
        };
        assert!(!applies()?, "nothing is captured yet");
        import("api.session", include_str!("../tests/fixtures/api.session"))?;
        assert!(!applies()?, "no request of this session signs in");
        // A login, a token used, the token rotated, and the old one sent once more.
        import(
            "login.session",
            include_str!("../tests/fixtures/login.session"),
        )?;
        assert!(applies()?);
        let text = ask(
            &store,
            About::Playbooks,
            None,
            Some("sessions-and-login"),
            None,
        )
        .map_err(|r| r.to_string())?;
        assert!(text.contains("ask about=flows") && text.contains("\"kind\": \"flows_from\""));
        // The playbook's steps on its own session end as its text says.
        let flows = |endpoint: &str, source: &str, source_place: &str| Claim {
            kind: ClaimKind::FlowsFrom(ledger_core::FlowsFrom {
                endpoint: endpoint.into(),
                place: "header:authorization".into(),
                source: source.into(),
                source_place: source_place.into(),
            }),
            premises: BTreeSet::new(),
        };
        let filed = |claim| propose_on_all(&store, claim, &[]).map_err(|r| r.to_string());
        let (me, any) = (
            "GET api.shop.example/v1/me",
            "POST api.shop.example/v1/{action}",
        );
        let held = filed(flows(me, any, "body:/token"))?;
        assert!(
            held.contains("held on 2 runs; 1 more of the captures"),
            "{held}"
        );
        let stale = filed(flows("GET api.shop.example/v1/orders", any, "body:/token"))?;
        assert!(stale.contains("so the value was replaced"), "{stale}");
        let narrow = filed(flows(me, "POST api.shop.example/v1/login", "body:/token"))?;
        assert!(narrow.contains("refuted by"), "{narrow}");
        Ok(())
    }

    #[test]
    fn the_values_of_a_request_are_paged_by_place() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let query: Vec<String> = (0..PAGE + 3)
            .map(|n| format!("p{n:02}=value-{n:04}"))
            .collect();
        // A name from a capture can hold a line break; a row never does.
        let url = format!(
            "https://api.shop.example/v1/search?{}&p%0Ax=value-9999",
            query.join("&")
        );
        let capture = [
            rmcp::serde_json::json!({"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["api.shop.example"]}}),
            rmcp::serde_json::json!({"exchange": {"at": 0, "page": "https://shop.example/", "exchange": {"request": {"method": "GET", "url": url}}}}),
        ];
        let file = dir.path().join("search.session");
        std::fs::write(&file, capture.map(|l| l.to_string()).join("\n"))?;
        let path = file.to_str().ok_or("path")?;
        let imported =
            add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
        let record = session(&store, &named(&store, &imported)?).map_err(|r| r.to_string())?;
        let id = record.exchanges()[0].exchange.to_string();
        let page =
            |after| ask(&store, About::Flows, None, Some(&id), after).map_err(|r| r.to_string());
        let first = page(None)?;
        let rows = |text: &str| text.lines().filter(|l| l.starts_with("query:")).count();
        assert_eq!(rows(&first), PAGE, "{first}");
        let after = (first.lines())
            .find_map(|l| l.strip_prefix("more: ask again with after="))
            .ok_or("no next page")?
            .to_owned();
        assert_eq!(after, format!("query:p{:02}", PAGE - 1));
        let second = page(Some(&after))?;
        assert_eq!(rows(&second), 4, "{second}");
        assert!(
            second.lines().any(|l| l.starts_with("query:p?x  10 bytes")),
            "{second}"
        );
        assert!(second.lines().any(|l| l == "end"), "{second}");
        let unknown = ask(&store, About::Flows, None, Some(&id), Some("query:nowhere"));
        assert_eq!(unknown.err().map(|r| r.code), Some("place_unknown"));
        Ok(())
    }

    #[test]
    fn uncovered_endpoints_come_first_and_a_refuted_claim_covers_nothing() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let har = pages_files_and_operations(dir.path())?;
        add_evidence(&store, EvidenceKind::HttpExchange, &har).map_err(|r| r.to_string())?;
        let user = |id: &str, status: u16| {
            rmcp::serde_json::json!({
                "request": {"method": "GET", "url": format!("https://api.shop.example/v1/users/{id}?token=s3cret"), "headers": []},
                "response": {"status": status, "headers": [{"name": "Content-Type", "value": "application/json"}], "content": {"text": "{}"}},
            })
        };
        let users = rmcp::serde_json::json!({"log": {"entries": [
            user("42", 200), user("7", 200), user("3f2b8c1e-9d4a-4b6e-8f00-1a2b3c4d5e6f", 404), user("me", 200),
        ]}});
        let file = dir.path().join("users.har");
        std::fs::write(&file, users.to_string())?;
        let path = file.to_str().ok_or("path")?;
        add_evidence(&store, EvidenceKind::HttpExchange, path).map_err(|r| r.to_string())?;
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
            text
        };
        let ask_uncovered = |after| ask(&store, About::Uncovered, None, None, after);
        say("ask about=uncovered", ask_uncovered(None));
        let claim = |kind| Claim {
            kind,
            premises: BTreeSet::new(),
        };
        let statuses = |endpoint: &str, statuses: &[u16]| {
            claim(ClaimKind::StatusSet(ledger_core::StatusSet {
                endpoint: endpoint.into(),
                statuses: statuses.iter().copied().collect(),
            }))
        };
        say(
            "propose on all captures: the pages answer 200",
            propose_on_all(
                &store,
                statuses("GET shop.example/{page} type=text/html", &[200]),
                &[],
            ),
        );
        say(
            "propose on all captures: the users answer only 200, which a 404 refutes",
            propose_on_all(
                &store,
                statuses("GET api.shop.example/v1/users/{id}", &[200]),
                &[],
            ),
        );
        say(
            "propose without evidence: GetCart requests carry content-type",
            propose(
                &store,
                claim(ClaimKind::RequestHeader(ledger_core::RequestHeader {
                    endpoint: "POST api.shop.example/graphql body.operationName=GetCart".into(),
                    header: "content-type".into(),
                    value: rmcp::serde_json::Value::Bool(true),
                })),
                &[],
            ),
        );
        let me = say(
            "propose without evidence, then retract: /users/me answers 200",
            propose(
                &store,
                statuses("GET api.shop.example/v1/users/me", &[200]),
                &[],
            ),
        );
        say(
            "retract it",
            retract(&store, id_in(&me), "a second look".into()),
        );
        say("ask about=uncovered", ask_uncovered(None));
        say(
            "ask about=uncovered after an endpoint no row shows",
            ask_uncovered(Some("GET nowhere.example/")),
        );
        insta::assert_snapshot!("uncovered", log);
        assert!(!log.contains("s3cret"), "a query string was echoed");
        Ok(())
    }

    #[test]
    fn the_map_playbook_applies_until_every_captured_endpoint_is_covered() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let applies = || -> Result<bool, Box<dyn std::error::Error>> {
            let listed =
                ask(&store, About::Playbooks, None, None, None).map_err(|r| r.to_string())?;
            Ok(listed.contains("map-the-api"))
        };
        assert!(!applies()?, "nothing is captured yet");
        // Pages, files, users and two GraphQL operations, as `ledger-capture web` writes them.
        let file = dir.path().join("api.session");
        std::fs::write(&file, include_str!("../tests/fixtures/api.session"))?;
        let path = file.to_str().ok_or("path")?;
        add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
        assert!(applies()?);
        let claim = |endpoint: &str, statuses: &[u16]| Claim {
            kind: ClaimKind::StatusSet(ledger_core::StatusSet {
                endpoint: endpoint.into(),
                statuses: statuses.iter().copied().collect(),
            }),
            premises: BTreeSet::new(),
        };
        let filed = |claim| propose_on_all(&store, claim, &[]).map_err(|r| r.to_string());
        let wrong = filed(claim("GET shop.example/{page}", &[200]))?;
        assert!(wrong.contains("refuted"), "{wrong}");
        filed(claim("GET shop.example/{file} type=image/png", &[200]))?;
        filed(claim("GET api.shop.example/v1/users/{id}", &[200, 404]))?;
        filed(claim(
            "POST api.shop.example/graphql body.operationName=GetCart",
            &[200],
        ))?;
        assert!(applies()?, "a refuted claim covers nothing");
        filed(claim("GET shop.example/{page} type=text/html", &[200, 404]))?;
        assert!(applies()?, "a claim on one operation covers no other");
        filed(claim(
            "POST api.shop.example/graphql body.operationName=AddItem",
            &[200],
        ))?;
        assert!(!applies()?);
        let text = ask(&store, About::Playbooks, None, Some("map-the-api"), None)
            .map_err(|r| r.to_string())?;
        assert!(text.contains("ask about=uncovered") && text.contains("--openapi"));
        Ok(())
    }

    #[test]
    fn the_trace_playbook_applies_once_a_session_holds_a_request_code_sent() -> TestResult {
        let dir = tempfile::tempdir()?;
        let applies = |store: &Store| -> Result<bool, Box<dyn std::error::Error>> {
            let listed =
                ask(store, About::Playbooks, None, None, None).map_err(|r| r.to_string())?;
            Ok(listed.contains("\ntrace-a-request  6. "))
        };
        let import = |name: &str, text: &str| -> Result<Store, Box<dyn std::error::Error>> {
            let store = Store::open(dir.path().join(format!("{name}.db")))?;
            let file = dir.path().join(name);
            std::fs::write(&file, text)?;
            let path = file.to_str().ok_or("path")?;
            add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
            Ok(store)
        };
        // Pages and API calls that no script sent, then a request a script's call sent.
        let pages = import("api.session", include_str!("../tests/fixtures/api.session"))?;
        assert!(!applies(&pages)?);
        let sent = import(
            "stack.session",
            include_str!("../tests/fixtures/stack.session"),
        )?;
        assert!(applies(&sent)?);
        let text = ask(&sent, About::Playbooks, None, Some("trace-a-request"), None)
            .map_err(|r| r.to_string())?;
        assert!(
            [
                "ask about=trace",
                "\"kind\": \"sent_from\"",
                "kind=secret",
                "request_signature"
            ]
            .iter()
            .all(|part| text.contains(part))
        );
        Ok(())
    }

    #[test]
    fn the_graphql_playbook_applies_until_every_operation_is_covered() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let applies = || -> Result<bool, Box<dyn std::error::Error>> {
            let listed =
                ask(&store, About::Playbooks, None, None, None).map_err(|r| r.to_string())?;
            Ok(listed.contains("graphql  8a. GraphQL operations"))
        };
        // A mutation, a query sent by GET and persisted queries, as `ledger-capture web` writes them.
        let file = dir.path().join("graphql.session");
        std::fs::write(&file, include_str!("../tests/fixtures/graphql.session"))?;
        let path = file.to_str().ok_or("path")?;
        add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
        assert!(applies()?);
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
        };
        let ask_uncovered = || ask(&store, About::Uncovered, None, None, None);
        say("ask about=uncovered", ask_uncovered());
        let graphql = "api.shop.example/graphql";
        let operation = |method: &str, name: &str, kind, fields: &[&str]| Claim {
            kind: ClaimKind::GraphqlOperation(ledger_core::GraphqlOperation {
                endpoint: format!("{method} {graphql}"),
                operation: name.into(),
                operation_type: kind,
                fields: fields.iter().map(|f| (*f).to_owned()).collect(),
            }),
            premises: BTreeSet::new(),
        };
        let (query, mutation) = (
            ledger_core::OperationType::Query,
            ledger_core::OperationType::Mutation,
        );
        for (what, claim) in [
            (
                "GetCart is a query of cart and me",
                operation("POST", "GetCart", query, &["cart", "me"]),
            ),
            (
                "AddToCart is a query: wrong",
                operation("POST", "AddToCart", query, &["addToCart"]),
            ),
            (
                "AddToCart is a mutation",
                operation("POST", "AddToCart", mutation, &["addToCart"]),
            ),
            (
                "Search, sent by GET",
                operation("GET", "Search", query, &["search"]),
            ),
        ] {
            say(
                &format!("propose on all captures: {what}"),
                propose_on_all(&store, claim, &[]),
            );
        }
        say("ask about=uncovered", ask_uncovered());
        assert!(
            applies()?,
            "the persisted query that names no operation is left"
        );
        let featured = Claim {
            kind: ClaimKind::ResponseSchema(ledger_core::ResponseSchema {
                endpoint: format!(
                    "POST {graphql} body.extensions.persistedQuery.sha256Hash=9b4a2f0e8d7c6b5a49382716051f2e3d4c5b6a7980f1e2d3c4b5a69788796a5b"
                ),
                status: 200,
                schema: rmcp::serde_json::json!({"required": ["data"]}),
            }),
            premises: BTreeSet::new(),
        };
        say(
            "propose on all captures: the persisted query's response",
            propose_on_all(&store, featured, &[]),
        );
        assert!(!applies()?);
        insta::assert_snapshot!("graphql", log);
        let text = ask(&store, About::Playbooks, None, Some("graphql"), None)
            .map_err(|r| r.to_string())?;
        assert!(text.contains("graphql_operation") && text.contains("Introspection"));
        Ok(())
    }

    #[test]
    fn uncovered_endpoints_are_paged_by_endpoint() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let pages = PAGE + 7;
        let entries: Vec<_> = (0..pages)
            .map(|n| {
                rmcp::serde_json::json!({
                    "request": {"method": "GET", "url": format!("https://shop.example/page-{n}"), "headers": []},
                    "response": {"status": 200, "headers": [], "content": {"text": ""}},
                })
            })
            .collect();
        let file = dir.path().join("pages.har");
        std::fs::write(
            &file,
            rmcp::serde_json::json!({"log": {"entries": entries}}).to_string(),
        )?;
        let path = file.to_str().ok_or("path")?;
        add_evidence(&store, EvidenceKind::HttpExchange, path).map_err(|r| r.to_string())?;
        let mut seen = BTreeSet::new();
        let mut after: Option<String> = None;
        for _ in 0..3 {
            let page = ask(&store, About::Uncovered, None, None, after.as_deref())
                .map_err(|r| r.to_string())?;
            let rows: Vec<&str> = page
                .lines()
                .filter(|l| l.starts_with("uncovered  "))
                .collect();
            assert!(rows.len() <= PAGE);
            for row in rows {
                assert!(
                    seen.insert(row.split("  ").nth(1).unwrap_or_default().to_owned()),
                    "{row}"
                );
            }
            after = page
                .lines()
                .find_map(|l| l.strip_prefix("more: ask again with after="))
                .map(str::to_owned);
            if after.is_none() {
                assert!(page.lines().any(|l| l == "end"), "{page}");
                break;
            }
        }
        assert_eq!(seen.len(), pages);
        Ok(())
    }

    /// A session as `ledger-capture web` writes it, by hand.
    const SESSION: &str = r#"{"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["shop.example"], "blocked": ["tracker.example"]}}
{"exchange": {"at": 0, "page": "https://shop.example/", "exchange": {"request": {"method": "GET", "url": "https://shop.example/"}, "response": {"status": 200, "body": {"text": "<script src=/app.js></script>"}}}}}
{"exchange": {"at": 31, "page": "https://shop.example/", "exchange": {"request": {"method": "GET", "url": "https://shop.example/app.js"}, "response": {"status": 200, "body": {"text": "fetch('/api/cart?token=s3cret')"}}}}}
{"script": {"address": "https://shop.example/app.js", "source": "fetch('/api/cart?token=s3cret')", "source_map": "inline"}}
{"exchange": {"at": 40, "page": "https://shop.example/", "stack": [{"script": "https://shop.example/app.js", "line": 1, "column": 1}], "exchange": {"request": {"method": "GET", "url": "https://shop.example/api/cart?token=s3cret"}, "response": {"status": 200, "body": {"text": "{\"items\": []}"}}}}}
{"socket": {"address": "wss://shop.example/live", "page": "https://shop.example/", "at": 45, "messages": [{"at": 1, "direction": "sent", "payload": {"text": "{\"type\": \"hello\"}"}}]}}
"#;

    /// A script whose two functions are a module each, with the call of the second
    /// on a line of its own that is in no module.
    const APP: &str =
        "function get(e){return fetch(\"/api/cart/\"+e)}function show(){get(1)}\nshow();";

    /// A ledger holding a session file made of `lines`, as `add_evidence` imports one.
    fn with_session(
        dir: &std::path::Path,
        lines: &[rmcp::serde_json::Value],
    ) -> Result<Store, Box<dyn std::error::Error>> {
        let header = rmcp::serde_json::json!({"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["shop.example"]}});
        let file = dir.join("shop.session");
        let text: Vec<String> = std::iter::once(&header)
            .chain(lines)
            .map(ToString::to_string)
            .collect();
        std::fs::write(&file, text.join("\n"))?;
        let store = Store::open(dir.join("l.db"))?;
        add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?)
            .map_err(|r| r.to_string())?;
        Ok(store)
    }

    /// One request of a session: a GET of `url` sent by `stack`, written as
    /// `(script, line, column, function)` innermost first.
    fn sent(at: u64, url: &str, stack: &[(&str, u32, u32, &str)]) -> rmcp::serde_json::Value {
        let stack: Vec<_> = (stack.iter())
            .map(|(script, line, column, function)| rmcp::serde_json::json!({"script": script, "line": line, "column": column, "function": function}))
            .collect();
        rmcp::serde_json::json!({"exchange": {"at": at, "page": "https://shop.example/", "stack": stack, "exchange": {"request": {"method": "GET", "url": url}, "response": {"status": 200}}}})
    }

    /// A tree recovered from `script` by hand, as Wakaru would record one: each module
    /// with its text and the bytes it came from. Its files are laid out.
    fn recovered_by_hand(
        store: &Store,
        script: &EvidenceId,
        modules: &[(&str, &str, std::ops::Range<u64>)],
    ) -> Result<EvidenceId, Box<dyn std::error::Error>> {
        use ledger_core::source_tree::{Module, ModulePath};
        let mut tree = BTreeMap::new();
        for (path, text, range) in modules {
            let source = store.add_evidence(EvidenceKind::Artifact, text.as_bytes())?;
            let ranges = vec![range.clone()];
            tree.insert(ModulePath::new(*path)?, Module { source, ranges });
        }
        let tool = ledger_core::ToolRef {
            id: "wakaru".into(),
            version: "1.17.0".into(),
        };
        let tree = SourceTree::new(
            tool.clone(),
            script.clone(),
            "webpack5".into(),
            Split::Structural,
            tree,
        )?;
        let output =
            store.add_evidence(EvidenceKind::SourceTree, &rmcp::serde_json::to_vec(&tree)?)?;
        let inputs = BTreeSet::from([script.clone()]);
        store.append(Event::Derived {
            tool,
            inputs,
            output: output.clone(),
        })?;
        laid_out(store, &output, &tree).map_err(|r| r.to_string())?;
        Ok(output)
    }

    #[test]
    fn a_request_is_traced_to_the_module_that_sent_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (app, vendor) = (
            "https://shop.example/app.js?v=s3cret",
            "https://shop.example/vendor.js",
        );
        let name = format!("send\n{}", "x".repeat(10_000));
        let calls = [(app, 1, 24, "get"), (app, 1, 62, "show"), (app, 2, 1, "")];
        let elsewhere = [
            (vendor, 1, 3, name.as_str()),
            ("https://shop.example/", 4, 9, "onclick"),
            (app, 9, 1, "get"),
            (app, 1, u32::MAX, "get"),
        ];
        let store = with_session(
            dir.path(),
            &[
                sent(0, "https://shop.example/", &[]),
                sent(10, "https://shop.example/api/cart/1?token=s3cret", &calls),
                sent(20, "https://shop.example/api/cart/2", &calls),
                sent(30, "https://shop.example/api/cart/3", &elsewhere),
                rmcp::serde_json::json!({"script": {"address": app, "source": APP}}),
                rmcp::serde_json::json!({"script": {"address": vendor, "source": "a.post(\"/api/cart/\"+n)"}}),
            ],
        )?;
        let script = EvidenceId::of(APP.as_bytes());
        let tree = recovered_by_hand(
            &store,
            &script,
            &[
                (
                    "src/cart.js",
                    "export function get(id) {\n  return fetch(`/api/cart/${id}`);\n}\n",
                    0..45,
                ),
                (
                    "src/show.js",
                    "export function show() {\n  get(1);\n}\n",
                    45..68,
                ),
            ],
        )?;
        // A capture added on its own: no session recorded what sent it.
        let lone = br#"{"request": {"method": "GET", "url": "https://shop.example/api/cart/4"}, "response": {"status": 200}}"#;
        store.add_evidence(EvidenceKind::HttpExchange, lone)?;
        let trace = |subject: &str| ask(&store, About::Trace, None, Some(subject), None);
        let files = ledger_os::absolute(&store.sources_dir())?;
        let mut log = String::new();
        for subject in ["GET shop.example/api/cart/{id}", "GET shop.example/"] {
            let reply = trace(subject).map_err(|r| r.to_string())?;
            let _ = write!(log, "ask about=trace subject={subject}\n{reply}\n\n");
        }
        let session = store
            .snapshot()
            .ledger
            .evidence_of(EvidenceKind::Session)
            .next()
            .cloned();
        let page =
            super::session(&store, &session.ok_or("no session")?).map_err(|r| r.to_string())?;
        let by_id = trace(&page.exchanges()[0].exchange.as_str()[..SHORT]);
        let _ = write!(
            log,
            "ask about=trace subject=<the page's capture>\n{}\n\n",
            by_id.unwrap_or_else(|r| format!("REJECTED {r}"))
        );
        for subject in [tree.as_str(), "/api/cart/{id}"] {
            let _ = write!(
                log,
                "ask about=trace subject={}\n{}\n\n",
                short(subject),
                rejected(trace(subject))
            );
        }
        let _ = write!(
            log,
            "ask about=trace\n{}\n",
            rejected(ask(&store, About::Trace, None, None, None))
        );
        let log = log.replace(&*files.to_string_lossy(), "<ledger>.sources");
        insta::assert_snapshot!("trace", log);
        assert!(!log.contains("s3cret"), "a query string was shown");
        assert!(
            !log.contains("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
            "a long name was shown whole"
        );
        // The file a call is placed in is the module's text, to read.
        let module = files.join(tree.as_str()).join("src/cart.js");
        assert!(std::fs::read_to_string(module)?.contains("fetch(`/api/cart/${id}`)"));
        Ok(())
    }

    #[test]
    fn a_sent_from_claim_on_all_captures_reads_the_sessions_scripts_and_trees() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (app, vendor) = (
            "https://shop.example/app.js?v=1",
            "https://shop.example/vendor.js",
        );
        let calls = [(app, 1, 24, "get"), (app, 1, 62, "show"), (app, 2, 1, "")];
        let store = with_session(
            dir.path(),
            &[
                sent(10, "https://shop.example/api/cart/1", &calls),
                sent(20, "https://shop.example/api/cart/2", &calls),
                sent(
                    30,
                    "https://shop.example/api/order",
                    &[(vendor, 1, 3, "post")],
                ),
                rmcp::serde_json::json!({"script": {"address": app, "source": APP}}),
                rmcp::serde_json::json!({"script": {"address": vendor, "source": "a.post(\"/api/order\")"}}),
            ],
        )?;
        let script = EvidenceId::of(APP.as_bytes());
        let tree = recovered_by_hand(
            &store,
            &script,
            &[
                ("src/cart.js", "get", 0..45),
                ("src/show.js", "show", 45..68),
            ],
        )?;
        let lone = br#"{"request": {"method": "GET", "url": "https://shop.example/api/lone"}, "response": {"status": 200}}"#;
        store.add_evidence(EvidenceKind::HttpExchange, lone)?;
        let claim = |endpoint: &str, script: &str, module: Option<&str>| Claim {
            kind: ClaimKind::SentFrom(ledger_core::SentFrom {
                endpoint: endpoint.into(),
                script: script.into(),
                module: module.map(Into::into),
                function: None,
            }),
            premises: BTreeSet::new(),
        };
        let on_all = |endpoint: &str, script: &str, module: Option<&str>| {
            propose_on_all(&store, claim(endpoint, script, module), &[])
        };
        let (cart, app) = (
            "GET shop.example/api/cart/{id}",
            "https://shop.example/app.js",
        );
        let held = on_all(cart, app, Some("src/cart.js")).map_err(|r| r.to_string())?;
        assert_eq!(held_on(&store, &held), Some(2), "{held}");
        // The check read the session, both captures, the script and its tree.
        let ledger = &store.snapshot().ledger;
        let id = ledger
            .claims_starting(id_in(&held))
            .next()
            .ok_or("no claim")?;
        let read: BTreeSet<EvidenceKind> = (ledger.evidence_read(id))
            .filter_map(|e| ledger.evidence_kind(e))
            .collect();
        assert_eq!(
            read,
            BTreeSet::from([
                EvidenceKind::HttpExchange,
                EvidenceKind::Artifact,
                EvidenceKind::Session,
                EvidenceKind::SourceTree
            ])
        );
        assert!(ledger.evidence_read(id).any(|e| *e == tree));
        let refuted = on_all(cart, app, Some("src/money.js")).map_err(|r| r.to_string())?;
        assert!(
            refuted.contains("\nrefuted by ") && refuted.contains(": no call on its stack is where the claim says; innermost: `get` at https://shop.example/app.js:1:24 in src/cart.js"),
            "{refuted}"
        );
        let order = "GET shop.example/api/order";
        let no_tree = rejected(on_all(
            order,
            "https://shop.example/vendor.js",
            Some("a.js"),
        ));
        assert!(no_tree.starts_with("tree_missing ["), "{no_tree}");
        let by_page =
            on_all(order, "https://shop.example/vendor.js", None).map_err(|r| r.to_string())?;
        assert_eq!(held_on(&store, &by_page), Some(1), "{by_page}");
        let lone = on_all("GET shop.example/api/lone", app, None).map_err(|r| r.to_string())?;
        assert!(
            lone.ends_with("\nno session in this ledger recorded what sent the captures this claim is about: add the session they were captured in with add_evidence kind=session"),
            "{lone}"
        );
        // A claim that holds on an endpoint's requests covers it.
        let uncovered =
            ask(&store, About::Uncovered, None, None, None).map_err(|r| r.to_string())?;
        assert!(
            uncovered.contains("\ncovered    GET shop.example/api/cart/{id}  2 captures"),
            "{uncovered}"
        );
        Ok(())
    }

    #[test]
    fn a_trace_says_when_a_session_records_no_call_stacks() -> TestResult {
        let dir = tempfile::tempdir()?;
        // The browser's request for the page itself, then the same page through a proxy.
        let store = with_session(dir.path(), &[sent(0, "https://shop.example/", &[])])?;
        let proxied = [
            rmcp::serde_json::json!({"session": {"tool": {"id": "mitmproxy", "version": "12.3.1"}, "approved": ["shop.example"], "no_stacks": true}}),
            sent(5, "https://shop.example/?from=app", &[]),
        ];
        let file = dir.path().join("proxy.session");
        let text: Vec<String> = proxied.iter().map(ToString::to_string).collect();
        std::fs::write(&file, text.join("\n"))?;
        add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?)
            .map_err(|r| r.to_string())?;
        let reply = ask(&store, About::Trace, None, Some("GET shop.example/"), None)
            .map_err(|r| r.to_string())?;
        for line in [
            "2 requests with 2 stacks",
            "no call recorded: the session's tool, mitmproxy, records no call stacks; only a browser capture (`ledger-capture web`) shows what sent it",
            "no call: the browser sent it for the page itself",
        ] {
            assert!(reply.contains(line), "{reply}");
        }
        Ok(())
    }

    #[test]
    fn traced_stacks_are_paged_by_their_first_request() -> TestResult {
        let dir = tempfile::tempdir()?;
        let vendor = "https://shop.example/vendor.js";
        // Stack n sends n requests, at column n; the most requests come first.
        let mut lines = vec![
            rmcp::serde_json::json!({"script": {"address": vendor, "source": "a.post(\"/api/cart/\"+n)"}}),
        ];
        let mut at = 0;
        for n in 1..=u32::try_from(STACKS)? + 2 {
            for _ in 0..n {
                at += 1;
                lines.push(sent(
                    at,
                    &format!("https://shop.example/api/cart/{at}"),
                    &[(vendor, 1, n, "post")],
                ));
            }
        }
        let store = with_session(dir.path(), &lines)?;
        let trace = |after: Option<&str>| {
            ask(
                &store,
                About::Trace,
                None,
                Some("GET shop.example/api/cart/{id}"),
                after,
            )
        };
        let first = trace(None).map_err(|r| r.to_string())?;
        let more = first
            .lines()
            .find_map(|l| l.strip_prefix("more: ask again with after="))
            .ok_or("no more line")?;
        let second = trace(Some(more)).map_err(|r| r.to_string())?;
        let ranks = |page: &str| -> Vec<String> {
            page.lines()
                .filter(|l| l.starts_with("stack "))
                .map(|l| l.split(',').next().unwrap_or_default().to_owned())
                .collect()
        };
        let expected: Vec<String> = (1..=STACKS + 2)
            .map(|rank| format!("stack {rank}: {}", counted(STACKS + 3 - rank, "request")))
            .collect();
        assert_eq!([ranks(&first), ranks(&second)].concat(), expected);
        assert!(second.contains("\nend\n"), "{second}");
        // The first page's last stack is the one at column 3: its first request is the 4th.
        assert!(more.ends_with(":4"), "{more}");
        assert!(rejected(trace(Some("0123abcd:1"))).starts_with("stack_unknown"));
        Ok(())
    }

    #[test]
    fn a_stack_an_endpoint_s_trace_cuts_is_whole_in_its_capture_s_and_paged_past_that() -> TestResult
    {
        let dir = tempfile::tempdir()?;
        let vendor = "https://shop.example/vendor.js";
        let calls = |n: u32| -> Vec<(&str, u32, u32, &str)> {
            (1..=n).map(|column| (vendor, 1, column, "f")).collect()
        };
        // One stack as long as a browser capture keeps, one longer, as only a session
        // written another way holds.
        let whole = u32::try_from(MAX_STACK)?;
        let store = with_session(
            dir.path(),
            &[
                rmcp::serde_json::json!({"script": {"address": vendor, "source": "a.post(\"/api/cart/\"+n)"}}),
                sent(1, "https://shop.example/api/cart/1", &calls(whole)),
                sent(2, "https://shop.example/api/cart/2", &calls(whole + 3)),
            ],
        )?;
        let trace = |subject: &str, after: Option<&str>| {
            let reply = ask(&store, About::Trace, None, Some(subject), after);
            reply.map_err(|r| r.to_string())
        };
        let shown = |page: &str| page.lines().filter(|l| l.contains("/vendor.js:1:")).count();
        let after = |line: &str, before: &str, ends: &str| {
            let at = line.find(before).map(|at| at + before.len());
            at.and_then(|at| line[at..].split(ends).next().map(str::to_owned))
        };
        let endpoint = trace("GET shop.example/api/cart/{id}", None)?;
        assert_eq!(shown(&endpoint), 2 * CALLS, "{endpoint}");
        let cut: Vec<String> = (endpoint.lines())
            .filter_map(|l| {
                after(
                    l,
                    "further out: ask about=trace subject=",
                    " for the whole stack",
                )
            })
            .collect();
        assert_eq!(
            cut.len(),
            2,
            "each cut stack names a capture to trace: {endpoint}"
        );
        let (whole, longer) = (trace(&cut[0], None)?, trace(&cut[1], None)?);
        assert_eq!(shown(&whole), MAX_STACK, "{whole}");
        assert!(!whole.contains("further out"), "{whole}");
        assert_eq!(shown(&longer), MAX_STACK, "{longer}");
        let rest = longer
            .lines()
            .find_map(|l| after(l, "ask again with after=", " "));
        let rest = rest.ok_or("no way to the rest")?;
        assert!(rest.ends_with(&format!(":{MAX_STACK}")), "{rest}");
        let past = trace(&cut[1], Some(&rest))?;
        assert_eq!(shown(&past), 3, "{past}");
        assert!(
            past.contains(&format!("\n  after {MAX_STACK} calls nearer in\n")),
            "{past}"
        );
        assert!(past.contains("\nend\n"), "{past}");
        let beyond = format!("{}:99", rest.rsplit_once(':').ok_or("no call count")?.0);
        let refused = ask(&store, About::Trace, None, Some(&cut[1]), Some(&beyond));
        assert!(rejected(refused).starts_with("stack_unknown"));
        Ok(())
    }

    /// The full id of the evidence a reply names on its last line.
    fn named(store: &Store, reply: &str) -> Result<EvidenceId, Box<dyn std::error::Error>> {
        let short = reply.rsplit(' ').next().unwrap_or_default();
        let ledger = &store.snapshot().ledger;
        let id = only(ledger.evidence_starting(short), short, unknown_evidence);
        Ok(id.map_err(|r| r.to_string())?.clone())
    }

    /// The session a reply names lists each exchange and the script by the evidence
    /// stored for it.
    fn record_names_what_was_stored(store: &Store, reply: &str) -> TestResult {
        let record = store.evidence(&named(store, reply)?)?.ok_or("no record")?;
        let session = Session::read(&record)?;
        let ledger = &store.snapshot().ledger;
        let mut urls = Vec::new();
        for sent in session.exchanges() {
            assert_eq!(
                ledger.evidence_kind(&sent.exchange),
                Some(EvidenceKind::HttpExchange)
            );
            let stored = store.evidence(&sent.exchange)?.ok_or("no exchange")?;
            let exchange: HttpExchange = rmcp::serde_json::from_slice(&stored)?;
            urls.push(exchange.request.url);
        }
        let shop = "https://shop.example";
        assert_eq!(
            urls,
            [
                format!("{shop}/"),
                format!("{shop}/app.js"),
                format!("{shop}/api/cart?token=s3cret")
            ]
        );
        let frame = &session.exchanges()[2].stack[0];
        assert_eq!(
            (frame.script.as_str(), frame.line.get()),
            ("https://shop.example/app.js", 1)
        );
        let script = session.scripts().first().ok_or("no script")?;
        assert_eq!(
            ledger.evidence_kind(&script.source),
            Some(EvidenceKind::Artifact)
        );
        let source = store.evidence(&script.source)?.ok_or("no source")?;
        assert_eq!(&source[..], b"fetch('/api/cart?token=s3cret')");
        let socket = session.sockets().first().ok_or("no socket")?;
        assert_eq!(ledger.evidence_kind(socket), Some(EvidenceKind::Socket));
        let socket = Socket::read(&store.evidence(socket)?.ok_or("no socket")?)?;
        assert_eq!(socket.address.as_str(), "wss://shop.example/live");
        Ok(())
    }

    #[test]
    fn a_session_is_imported_once_as_its_exchanges_scripts_and_record() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let write = |name: &str, text: &str| -> Result<String, Box<dyn std::error::Error>> {
            let file = dir.path().join(name);
            std::fs::write(&file, text)?;
            Ok(file.to_str().ok_or("path")?.to_owned())
        };
        let path = write("shop.session", SESSION)?;
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
            text
        };
        let added = say(
            "add_evidence kind=session",
            add_evidence(&store, EvidenceKind::Session, &path),
        );
        let seq = store.snapshot().seq;
        say(
            "add it again",
            add_evidence(&store, EvidenceKind::Session, &path),
        );
        assert_eq!(
            store.snapshot().seq,
            seq,
            "a second import recorded something"
        );
        say(
            "ask about=evidence, the endpoint the script called",
            ask(
                &store,
                About::Evidence,
                None,
                Some("GET shop.example/api/cart"),
                None,
            ),
        );

        record_names_what_was_stored(&store, &added)?;

        // A file that is not a capture, or one whose script is stored as another kind
        // already, records nothing.
        let har = write("session.har", r#"{"log": {"entries": []}}"#)?;
        let elsewhere = write(
            "elsewhere.session",
            &SESSION.replace("shop.example/api", "elsewhere.example/api"),
        )?;
        let other = Store::open(dir.path().join("other.db"))?;
        let source = write("app.js", "fetch('/api/cart?token=s3cret')")?;
        add_evidence(&other, EvidenceKind::Secret, &source).map_err(|r| r.to_string())?;
        let (seq, other_seq) = (store.snapshot().seq, other.snapshot().seq);
        say(
            "a HAR file given as a session",
            add_evidence(&store, EvidenceKind::Session, &har),
        );
        say(
            "a request to a host nobody approved",
            add_evidence(&store, EvidenceKind::Session, &elsewhere),
        );
        say(
            "its script stored as a secret already",
            add_evidence(&other, EvidenceKind::Session, &path),
        );
        say(
            "a socket given alone",
            add_evidence(&store, EvidenceKind::Socket, &path),
        );
        assert_eq!(
            (store.snapshot().seq, other.snapshot().seq),
            (seq, other_seq),
            "a refused import recorded something"
        );
        insta::assert_snapshot!("session_import", log);
        assert!(!log.contains("s3cret"), "a query string was echoed");
        Ok(())
    }

    /// A session written by hand whose page compiles `pricing.wasm`.
    const PRICED: &str = include_str!("../tests/fixtures/priced.session");
    /// The module, built from `pricing.wat` beside it.
    const PRICING: &[u8] = include_bytes!("../tests/fixtures/pricing.wasm");

    #[test]
    fn a_session_s_modules_are_stored_and_listed_next_to_its_scripts() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let file = dir.path().join("priced.session");
        std::fs::write(&file, PRICED)?;
        let path = file.to_str().ok_or("path")?;
        let added = add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
        assert!(
            added.contains(", scripts 1, sockets 0, WebAssembly modules 1, "),
            "{added}"
        );
        let module = EvidenceId::of(PRICING);
        let ledger = &store.snapshot().ledger;
        assert_eq!(ledger.evidence_kind(&module), Some(EvidenceKind::Artifact));
        let stored = store.evidence(&module)?.ok_or("no module")?;
        assert_eq!(&stored[..], PRICING);
        let session = named(&store, &added)?;
        let listed = ask(&store, About::Evidence, None, Some(session.as_str()), None);
        let listed = listed.map_err(|r| r.to_string())?;
        let script = Session::read(&store.evidence(&session)?.ok_or("no record")?)?;
        let script = &script.scripts().first().ok_or("no script")?.source;
        let rows = [
            format!(
                "module {}  283 bytes  https://shop.example/pricing.wasm  no facts yet; no text yet",
                short(module.as_str())
            ),
            format!(
                "script {}  146 bytes  https://shop.example/  no tree yet",
                short(script.as_str())
            ),
        ];
        let header = format!(
            "session {}: scripts 1, sockets 0, WebAssembly modules 1",
            short(session.as_str())
        );
        // One row per piece of evidence, in id order.
        let mut lines: Vec<&str> = listed.lines().skip(1).collect();
        assert_eq!(lines.remove(0), header, "{listed}");
        assert_eq!(lines.pop(), Some("end"), "{listed}");
        let mut sorted = rows.clone();
        sorted.sort_unstable_by_key(|row| row.split(' ').nth(1).map(str::to_owned));
        assert_eq!(lines, sorted, "{listed}");
        Ok(())
    }

    #[test]
    fn without_a_subject_the_sessions_are_listed_in_the_order_they_were_imported() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
            text
        };
        let sessions = |after| ask(&store, About::Evidence, None, None, after);
        say("an empty ledger", sessions(None));
        let mut imported = Vec::new();
        let chat = include_str!("../tests/fixtures/chat.session");
        for (name, text) in [("priced.session", PRICED), ("chat.session", chat)] {
            let file = dir.path().join(name);
            std::fs::write(&file, text)?;
            let added = add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?);
            imported.push(named(&store, &added.map_err(|r| r.to_string())?)?);
        }
        // The ids sort the other way, so the order imported is told from id order.
        assert!(imported[0] > imported[1]);
        let listed = say("two sessions", sessions(None));
        let rows = (listed.lines()).filter_map(|l| l.strip_prefix("session "));
        let ids: Vec<&str> = rows.filter_map(|row| row.split(' ').next()).collect();
        let wanted: Vec<&str> = imported.iter().map(|id| short(id.as_str())).collect();
        assert_eq!(ids, wanted, "{listed}");
        say("after the last row", sessions(Some(wanted[1])));
        say(
            "a subject that is neither an id nor an endpoint",
            ask(&store, About::Evidence, None, Some("session"), None),
        );
        let empty = ask(&store, About::Evidence, None, Some(""), None);
        assert_eq!(
            empty.map_err(|r| r.to_string())?,
            listed,
            "an empty subject"
        );
        // An id that is no session's says what it is, and which run made it.
        let record = super::session(&store, &imported[0]).map_err(|r| r.to_string())?;
        let script = &record.scripts().first().ok_or("no script")?.source;
        let tree = recovered_by_hand(&store, script, &[("a.js", "a", 0..1)])?;
        let capture = &record.exchanges()[0].exchange;
        for (what, id) in [("a source tree", &tree), ("a capture", capture)] {
            let id = short(id.as_str());
            say(
                &format!("ask about=evidence subject=<{what}>"),
                ask(&store, About::Evidence, None, Some(id), None),
            );
        }
        insta::assert_snapshot!("sessions", log);
        Ok(())
    }

    #[test]
    fn a_socket_is_summed_up_and_message_claims_check_on_every_socket_they_are_about() -> TestResult
    {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let file = dir.path().join("chat.session");
        std::fs::write(&file, include_str!("../tests/fixtures/chat.session"))?;
        let added = add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?)
            .map_err(|r| r.to_string())?;
        let session = named(&store, &added)?;
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
            text
        };
        let listed = say(
            "ask about=evidence subject=<session>",
            ask(&store, About::Evidence, None, Some(session.as_str()), None),
        );
        let live = (listed.lines())
            .find(|line| line.contains("/live"))
            .and_then(|line| line.split(' ').nth(1))
            .ok_or("no socket row")?
            .to_owned();
        say(
            "ask about=evidence subject=<socket>",
            ask(&store, About::Evidence, None, Some(&live), None),
        );
        let claim = |endpoint: &str,
                     direction: &str,
                     schema|
         -> Result<Claim, rmcp::serde_json::Error> {
            rmcp::serde_json::from_value(rmcp::serde_json::json!({
                "kind": "message_schema", "endpoint": endpoint, "direction": direction, "schema": schema,
            }))
        };
        let live_at = "WS chat.example/live";
        let proposals = [
            (
                "sent subscriptions name a channel",
                claim(
                    &format!("{live_at} body.type=subscribe"),
                    "sent",
                    rmcp::serde_json::json!({"required": ["channel"], "properties": {"channel": {"type": "string"}}}),
                )?,
            ),
            (
                "received prices are numbers",
                claim(
                    &format!("{live_at} body.type=price"),
                    "received",
                    rmcp::serde_json::json!({"required": ["price"], "properties": {"price": {"type": "number"}}}),
                )?,
            ),
            (
                "a received trade",
                claim(
                    &format!("{live_at} body.type=trade"),
                    "received",
                    rmcp::serde_json::json!({"required": ["symbol", "size", "price"]}),
                )?,
            ),
            (
                "every received message has a type",
                claim(
                    "WS chat.example/{socket}",
                    "received",
                    rmcp::serde_json::json!({"required": ["type"]}),
                )?,
            ),
            (
                "a socket nobody opened",
                claim(
                    "WS chat.example/nowhere",
                    "sent",
                    rmcp::serde_json::json!({"required": ["type"]}),
                )?,
            ),
        ];
        let mut first = None;
        for (what, claim) in proposals {
            let reply = say(
                &format!("propose all_captures=true: {what}"),
                propose_on_all(&store, claim, &[]),
            );
            first.get_or_insert(reply);
        }
        let held = first
            .as_deref()
            .and_then(|r| r.lines().nth(1)?.split_whitespace().nth(1));
        say(
            "explain the first",
            explain(&store, held.ok_or("no claim")?),
        );
        insta::assert_snapshot!("socket_claims", log);
        assert!(!log.contains("s3cret"), "a token was echoed");
        Ok(())
    }

    #[test]
    fn the_websocket_playbook_applies_once_the_ledger_holds_a_socket() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let listed = |store: &Store| -> Result<bool, Box<dyn std::error::Error>> {
            let text = ask(store, About::Playbooks, None, None, None).map_err(|r| r.to_string())?;
            Ok(text.lines().any(|line| line.starts_with("websocket ")))
        };
        let import = |name: &str, text: &str| -> TestResult {
            let file = dir.path().join(name);
            std::fs::write(&file, text)?;
            add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?)
                .map_err(|r| r.to_string())?;
            Ok(())
        };
        import("api.session", include_str!("../tests/fixtures/api.session"))?;
        assert!(!listed(&store)?, "it applies to a session with no socket");
        import(
            "chat.session",
            include_str!("../tests/fixtures/chat.session"),
        )?;
        assert!(
            listed(&store)?,
            "it does not apply to a session with sockets"
        );
        let text = ask(&store, About::Playbooks, None, Some("websocket"), None)
            .map_err(|r| r.to_string())?;
        assert!(text.contains("message_schema") && text.contains("## Binary messages"));
        Ok(())
    }

    #[test]
    fn the_capture_playbook_applies_until_the_ledger_holds_a_session() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let playbooks = |subject: Option<&str>| {
            ask(&store, About::Playbooks, None, subject, None).map_err(|r| r.to_string())
        };
        let listed = playbooks(None)?;
        assert!(
            listed.contains("\ncapture-a-session  1. Capture a session: "),
            "{listed}"
        );
        let text = playbooks(Some("capture-a-session"))?;
        assert!(text.ends_with(PLAYBOOK), "{text}");
        assert!(text.contains("You cannot run the capture"));
        let unknown = rejected(ask(&store, About::Playbooks, None, Some("nope"), None));
        assert!(unknown.starts_with("playbook_unknown [nope]"), "{unknown}");

        let file = dir.path().join("shop.session");
        std::fs::write(&file, SESSION)?;
        let path = file.to_str().ok_or("path")?;
        add_evidence(&store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
        let listed = playbooks(None)?;
        assert!(!listed.contains("capture-a-session"), "{listed}");
        // Its text is still there for an agent that asks for it by name.
        assert!(playbooks(Some("capture-a-session"))?.ends_with(PLAYBOOK));
        Ok(())
    }

    const PLAYBOOK: &str = include_str!("../../../playbooks/web/1-capture-a-session.md");

    /// The fixture session imported as an agent imports it, and the session's id.
    fn stack(
        store: &Store,
        dir: &std::path::Path,
    ) -> Result<EvidenceId, Box<dyn std::error::Error>> {
        let file = dir.join("stack.session");
        std::fs::write(&file, include_str!("../tests/fixtures/stack.session"))?;
        let path = file.to_str().ok_or("path")?;
        let added = add_evidence(store, EvidenceKind::Session, path).map_err(|r| r.to_string())?;
        named(store, &added)
    }

    /// What the fingerprint tool prints for the fixture session, written out here so
    /// the replies below do not move with the rule set.
    fn fingerprinted(
        store: &Store,
        session: &EvidenceId,
    ) -> Result<EvidenceId, Box<dyn std::error::Error>> {
        let record = Session::read(&store.evidence(session)?.ok_or("no session")?)?;
        let sent: Vec<&str> = (record.exchanges().iter())
            .map(|s| s.exchange.as_str())
            .collect();
        let (page, script, cart) = (sent[0], sent[1], sent[2]);
        let printed = rmcp::serde_json::json!({"hosts": {
            "shop.example": {
                "Cloudflare": {"categories": ["CDN"], "exchanges": [page]},
                "Cloudflare Bot Management": {"categories": ["Security"], "exchanges": [page]},
                "Next.js": {"versions": ["14.2.3"], "categories": ["JavaScript frameworks", "Web frameworks"], "exchanges": [page]},
                "Nginx": {"versions": ["1.25.3"], "categories": ["Reverse proxies", "Web servers"], "exchanges": [page, script]},
                "jQuery": {"versions": ["3.6.0"], "categories": ["JavaScript libraries"], "exchanges": [page]},
            },
            "api.shop.example": {
                "Express": {"categories": ["Web frameworks", "Web servers"], "exchanges": [cart]},
                "Varnish": {"versions": ["7.4"], "categories": ["Caching"], "exchanges": [cart]},
            },
        }});
        let tool = ledger_core::ToolRef {
            id: "fingerprint".into(),
            version: "1, wappalyzergo v0.3.11".into(),
        };
        let printed = printed.to_string();
        let facts = runner::record(
            store,
            &FINGERPRINT,
            tool,
            [session.clone()].into(),
            printed.as_bytes(),
            runner::Wrote::new(),
        );
        Ok(facts.map_err(|r| r.to_string())?)
    }

    #[test]
    fn the_fingerprint_playbook_applies_until_a_fingerprint_run_reads_the_session() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let listed = || {
            let listed = ask(&store, About::Playbooks, None, None, None);
            listed.map_err(|r| r.to_string())
        };
        assert!(!listed()?.contains("fingerprint-the-stack"));
        let session = stack(&store, dir.path())?;
        let after_import = listed()?;
        assert!(
            after_import.contains("\nfingerprint-the-stack  2. Fingerprint the stack: "),
            "{after_import}"
        );
        fingerprinted(&store, &session)?;
        let after_facts = listed()?;
        assert!(
            !after_facts.contains("fingerprint-the-stack"),
            "{after_facts}"
        );
        let text = ask(
            &store,
            About::Playbooks,
            None,
            Some("fingerprint-the-stack"),
            None,
        );
        let text = text.map_err(|r| r.to_string())?;
        assert!(text.ends_with(include_str!(
            "../../../playbooks/web/2-fingerprint-the-stack.md"
        )));
        Ok(())
    }

    #[test]
    fn technology_facts_read_as_a_line_per_host_and_check_technology_claims() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let session = stack(&store, dir.path())?;
        let facts = fingerprinted(&store, &session)?;
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
            text
        };
        say("add_evidence tool=fingerprint", made(&store, &facts));
        let uses = |technology: &str, version: Option<&str>| Claim {
            kind: ClaimKind::UsesTechnology(ledger_core::UsesTechnology {
                host: "shop.example".into(),
                technology: technology.into(),
                version: version.map(Into::into),
            }),
            premises: BTreeSet::new(),
        };
        let cite = [short(facts.as_str()).to_owned()];
        let held = say(
            "propose: shop.example runs Nginx 1.25.3",
            propose(&store, uses("Nginx", Some("1.25.3")), &cite),
        );
        say(
            "propose: shop.example runs Nginx 1.24.0",
            propose(&store, uses("Nginx", Some("1.24.0")), &cite),
        );
        say(
            "propose: shop.example runs Express",
            propose(&store, uses("Express", None), &cite),
        );
        say("explain: Nginx 1.25.3", explain(&store, id_in(&held)));
        // No capture is about a claim read from facts: `all_captures` uses what is named.
        let named =
            propose_on_all(&store, uses("Nginx", None), &cite).map_err(|r| r.to_string())?;
        assert!(
            named.contains("\nheld ") && !named.contains("no capture"),
            "{named}"
        );
        // A web claim that no capture is about is not checked on what is named instead.
        let nowhere = Claim {
            kind: ClaimKind::StatusSet(ledger_core::StatusSet {
                endpoint: "GET shop.example/nowhere".into(),
                statuses: [200].into(),
            }),
            premises: BTreeSet::new(),
        };
        let unchecked = propose_on_all(&store, nowhere, &[session.to_string()]);
        let unchecked = unchecked.map_err(|r| r.to_string())?;
        assert!(
            unchecked.contains("\nunchecked ")
                && unchecked.ends_with("\nno capture in this ledger is about this claim"),
            "{unchecked}"
        );
        let written = dir.path().join("facts.json");
        std::fs::write(
            &written,
            store.evidence(&facts)?.ok_or("no facts")?.as_ref(),
        )?;
        say(
            "add_evidence kind=technology_facts path=<a facts file>",
            add_evidence(
                &store,
                EvidenceKind::TechnologyFacts,
                written.to_str().ok_or("path")?,
            ),
        );
        insta::assert_snapshot!("fingerprint", log);
        Ok(())
    }

    /// The inputs Rizin reads for a file given as `binary_facts`.
    fn for_rizin(
        store: &Store,
        path: &str,
    ) -> Result<BTreeSet<EvidenceId>, Box<dyn std::error::Error>> {
        match source(store, EvidenceKind::BinaryFacts, Some(path), None, &[]) {
            Ok(Source::Tool(adapter, inputs)) if adapter.id == RIZIN.id => Ok(inputs),
            Ok(_) => Err("not for Rizin".into()),
            Err(r) => Err(r.to_string().into()),
        }
    }

    #[test]
    fn a_program_given_as_binary_facts_is_stored_for_rizin_to_read() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        // Tests run in the crate's directory, so this path is relative.
        let inputs = for_rizin(&store, "Cargo.toml")?;
        let program = EvidenceId::of(&std::fs::read("Cargo.toml")?);
        assert_eq!(inputs, [program.clone()].into());
        let kind = store.snapshot().ledger.evidence_kind(&program);
        assert_eq!(kind, Some(EvidenceKind::Artifact));
        // Naming the tool and the stored program comes to the same run.
        let named = [short(program.as_str()).to_owned()];
        let tool = source(
            &store,
            EvidenceKind::BinaryFacts,
            None,
            Some("rizin"),
            &named,
        );
        assert!(matches!(tool, Ok(Source::Tool(_, read)) if read == inputs));
        // Facts exported before are JSON, and are stored as they are.
        let facts = dir.path().join("true.facts.json");
        std::fs::write(
            &facts,
            br#"{"tool": "rizin", "sha256": "00", "functions": []}"#,
        )?;
        let facts = facts.to_str().ok_or("path")?;
        let stored = source(&store, EvidenceKind::BinaryFacts, Some(facts), None, &[]);
        assert!(matches!(stored, Ok(Source::Stored(_))));
        Ok(())
    }

    #[test]
    fn a_rizin_export_is_imported_and_call_edges_replay_on_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        // What Rizin prints, one value per command; fields the import ignores are left in.
        let output = rmcp::serde_json::json!([
            {"bintype": "elf", "arch": "x86", "bits": 64},
            {"md5": "b6e0", "sha256": "3141dd3506805dc7a68851abaf0bd3fd8466ca0ff1746f61c8243e2a869f55e0"},
            [{"ordinal": 1, "name": "setlocale"}],
            [{"name": "setlocale", "type": "R_X86_64_GLOB_DAT", "vaddr": 40864}],
            [
                {"offset": 9344, "name": "main", "size": 262, "callrefs": [
                    {"from": 9350, "to": 40864, "type": "CALL"},
                    {"from": 9360, "to": 9616, "type": "CALL"}]},
                {"offset": 9616, "name": "fcn.00002590", "size": 40},
            ],
        ]);
        let lines: Vec<String> = (output.as_array().into_iter().flatten())
            .map(ToString::to_string)
            .collect();
        let output = lines.join("\n");
        let program = dir.path().join("true");
        std::fs::write(&program, b"\x7fELF the program")?;
        let inputs = for_rizin(&store, program.to_str().ok_or("path")?)?;
        // What the runner stores of what Rizin printed for it.
        let rizin = ledger_core::ToolRef {
            id: "rizin".into(),
            version: "0.9.1 @ linux-x86-64".into(),
        };
        let facts = runner::record(
            &store,
            &RIZIN,
            rizin,
            inputs,
            output.as_bytes(),
            runner::Wrote::new(),
        );
        let added = made(&store, &facts.map_err(|r| r.to_string())?).map_err(|r| r.to_string())?;
        let facts = id_in(&added).to_owned();
        // Facts exported before can be added as a file; anything else under that kind cannot.
        let tool = "rizin 0.9.1 @ linux-x86-64";
        let stored = rmcp::serde_json::to_vec(&rizin_facts(tool, output.as_bytes())?)?;
        let file = dir.path().join("true.facts.json");
        std::fs::write(&file, &stored)?;
        let again = add_evidence(
            &store,
            EvidenceKind::BinaryFacts,
            file.to_str().ok_or("path")?,
        );
        assert_eq!(id_in(&again.map_err(|r| r.to_string())?), facts);
        std::fs::write(&file, "{\"functions\": 3}")?;
        let wrong = add_evidence(
            &store,
            EvidenceKind::BinaryFacts,
            file.to_str().ok_or("path")?,
        );
        assert_eq!(wrong.err().map(|r| r.code), Some("evidence_malformed"));
        let calls = |caller: &str, callee: &str| Claim {
            kind: ClaimKind::CallEdge(ledger_core::CallEdge {
                binary: "true".into(),
                caller: ledger_core::FunctionRef::Name(caller.into()),
                callee: ledger_core::FunctionRef::Name(callee.into()),
            }),
            premises: BTreeSet::new(),
        };
        let mut log = format!("add_evidence, a program Rizin has analysed\n{added}\n\n");
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
            text
        };
        let held = say(
            "propose: main calls setlocale",
            propose(
                &store,
                calls("main", "setlocale"),
                std::slice::from_ref(&facts),
            ),
        );
        let held = id_in(&held).to_owned();
        say(
            "propose: fcn.00002590 calls main",
            propose(
                &store,
                calls("fcn.00002590", "main"),
                std::slice::from_ref(&facts),
            ),
        );
        say(
            "ask about=subject true",
            ask(&store, About::Subject, None, Some("true"), None),
        );
        say("explain: main calls setlocale", explain(&store, &held));
        insta::assert_snapshot!("rizin_import", log);
        Ok(())
    }

    #[test]
    fn facts_over_the_evidence_limit_are_refused_when_added() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let before = store.snapshot().seq;
        // One function whose name alone is as long as the limit.
        let name = "f".repeat(MAX_PARSED_EVIDENCE);
        let output = format!(
            r#"{{"bintype":"elf"}} {{"sha256":"00"}} [] [] [{{"offset":1,"name":"{name}"}}]"#
        );
        let rizin = ledger_core::ToolRef {
            id: "rizin".into(),
            version: "0.9.1".into(),
        };
        let refused = runner::record(
            &store,
            &RIZIN,
            rizin,
            BTreeSet::new(),
            output.as_bytes(),
            runner::Wrote::new(),
        );
        let refused = refused.err().ok_or("stored")?;
        assert_eq!(refused.code, "evidence_too_large");
        assert!(refused.next.starts_with("No output was recorded."));
        assert_eq!(store.snapshot().seq, before);
        Ok(())
    }

    #[test]
    fn a_claim_that_says_less_than_a_refuted_one_is_marked() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let capture = |name: &str, body: &str| -> Result<String, Box<dyn std::error::Error>> {
            let exchange = rmcp::serde_json::json!({
                "request": {"method": "GET", "url": format!("https://code.example/repos/{name}")},
                "response": {"status": 200, "body": {"text": body}},
            });
            let file = dir.path().join(format!("{name}.json"));
            std::fs::write(&file, exchange.to_string())?;
            let added = add_evidence(
                &store,
                EvidenceKind::HttpExchange,
                file.to_str().ok_or("path")?,
            )
            .map_err(|r| r.to_string())?;
            Ok(added.rsplit(' ').next().unwrap_or_default().to_owned())
        };
        let evidence = [
            capture(
                "org",
                r#"{"id": 1, "organization": {"login": "rust-lang"}, "homepage": "https://x"}"#,
            )?,
            capture("user", r#"{"id": 2, "homepage": null}"#)?,
        ];
        let record = |schema| Claim {
            kind: ClaimKind::ResponseSchema(ledger_core::ResponseSchema {
                endpoint: "GET code.example/repos/{name}".into(),
                status: 200,
                schema,
            }),
            premises: BTreeSet::new(),
        };
        let mut log = String::new();
        let mut say = |what: &str, result: Result<String, Rejection>| {
            let text = result.unwrap_or_else(|r| format!("REJECTED {r}"));
            let _ = write!(log, "{what}\n{text}\n\n");
            text
        };
        let first = rmcp::serde_json::json!({"required": ["id", "organization"], "properties": {"homepage": {"type": "string"}}});
        say(
            "first guess, from the organisation's record",
            propose(&store, record(first), &evidence),
        );
        let looser = rmcp::serde_json::json!({"required": ["id"], "properties": {"homepage": {"type": ["string", "null"]}}});
        let second = say(
            "the same claim with what failed taken out",
            propose(&store, record(looser), &evidence),
        );
        say("explain it", explain(&store, id_in(&second)));
        let other = rmcp::serde_json::json!({"required": ["id"], "properties": {"id": {"type": "integer"}}});
        say(
            "a claim that drops things and adds one",
            propose(&store, record(other), &evidence),
        );
        insta::assert_snapshot!("revision", log);
        Ok(())
    }

    #[test]
    fn a_verdict_from_another_checker_version_is_shown_as_not_counting() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        // The server lists its checkers when it starts, once.
        record_checkers(&store)?;
        let listed = store.snapshot().seq;
        record_checkers(&store)?;
        assert_eq!(store.snapshot().seq, listed);
        let file = dir.path().join("player.bin");
        std::fs::write(&file, [0u8; 32])?;
        let added = add_evidence(
            &store,
            EvidenceKind::MemorySnapshot,
            file.to_str().ok_or("path")?,
        );
        let evidence = id_in(&added.map_err(|r| r.to_string())?).to_owned();
        let held = propose(&store, layout("Player", 32, &[])?, &[evidence]);
        let held = held.map_err(|r| r.to_string())?;
        assert!(held.contains("held  "), "{held}");
        // A later build with a fixed layout checker opens the same ledger.
        let mut newer = store.snapshot().ledger.checkers().clone();
        *newer.entry("memory_layout".into()).or_default() += 1;
        store.append(Event::CheckersSet { current: newer })?;
        let explained = explain(&store, id_in(&held)).map_err(|r| r.to_string())?;
        assert!(explained.contains("unchecked  "), "{explained}");
        assert!(
            explained.contains("held on 1 runs (replayed, not proved) (by an older checker version: does not count)\nno check by a current checker"),
            "{explained}"
        );
        // This build starting again lists its own versions, and its verdict counts again.
        record_checkers(&store)?;
        let explained = explain(&store, id_in(&held)).map_err(|r| r.to_string())?;
        assert!(
            explained.contains("held  ") && !explained.contains("does not count"),
            "{explained}"
        );
        Ok(())
    }

    #[test]
    fn checks_made_by_an_older_checker_are_replayed_in_bulk() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let file = dir.path().join("player.bin");
        std::fs::write(&file, [0u8; 32])?;
        let added = add_evidence(
            &store,
            EvidenceKind::MemorySnapshot,
            file.to_str().ok_or("path")?,
        );
        let short_id = id_in(&added.map_err(|r| r.to_string())?).to_owned();
        let evidence = (store.snapshot().ledger.evidence_starting(&short_id))
            .next()
            .cloned()
            .ok_or("evidence")?;
        // A ledger an earlier build wrote: its layout checker held all three claims on
        // the 32-byte snapshot, one of them wrongly. One was withdrawn since.
        let older = CheckerRef {
            id: "memory_layout".into(),
            version: checker_of(&layout("T", 1, &[])?.kind).version - 1,
        };
        let mut ids = Vec::new();
        for (name, size) in [("Player", 32), ("Boss", 64), ("Pet", 32)] {
            let filed =
                propose(&store, layout(name, size, &[])?, &[]).map_err(|r| r.to_string())?;
            let id =
                find_claim(&store.snapshot().ledger, id_in(&filed)).map_err(|r| r.to_string())?;
            store.append(Event::Checked {
                claim: id.clone(),
                evidence: BTreeSet::from([evidence.clone()]),
                verdict: Verdict::Held {
                    runs: std::num::NonZeroU64::MIN,
                    skipped: None,
                },
                checker: Some(older.clone()),
            })?;
            ids.push(id);
        }
        retract(&store, ids[2].as_str(), "not a type".into()).map_err(|r| r.to_string())?;
        // This build starts on it: the old verdicts stop counting.
        record_checkers(&store)?;
        let statuses = || -> Vec<Option<Status>> {
            let ledger = &store.snapshot().ledger;
            ids.iter().map(|id| ledger.status(id)).collect()
        };
        assert_eq!(
            statuses(),
            [Status::Unchecked, Status::Unchecked, Status::Retracted].map(Some)
        );
        let stop = std::sync::atomic::AtomicBool::new(false);
        let summary = recheck(&store, &stop);
        assert_eq!(
            summary,
            "replayed 2 checks made by older checkers; 1 of their claims are now refuted; 0 could not be replayed"
        );
        assert_eq!(
            statuses(),
            [Status::Held, Status::Refuted, Status::Retracted].map(Some)
        );
        // Nothing is left to replay, and nothing more is written.
        let seq = store.snapshot().seq;
        assert!(recheck(&store, &stop).starts_with("replayed 0 checks"));
        assert_eq!(store.snapshot().seq, seq);
        Ok(())
    }

    #[test]
    fn a_refuted_claim_always_shows_its_counterexample() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let snapshot = |len: usize| -> Result<String, Box<dyn std::error::Error>> {
            let file = dir.path().join(format!("{len}.bin"));
            std::fs::write(&file, vec![0u8; len])?;
            let path = file.to_str().ok_or("path")?;
            let added = add_evidence(&store, EvidenceKind::MemorySnapshot, path)
                .map_err(|r| r.to_string())?;
            Ok(added.rsplit(' ').next().unwrap_or_default().to_owned())
        };
        let boss = || layout("Boss", 64, &[]);
        propose(&store, boss()?, &[snapshot(32)?]).map_err(|r| r.to_string())?;
        // Later checks on snapshots that are large enough hold; the claim stays refuted.
        let mut last = String::new();
        for len in 64..64 + LISTED {
            last = propose(&store, boss()?, &[snapshot(len)?]).map_err(|r| r.to_string())?;
        }
        let explained = explain(&store, id_in(&last)).map_err(|r| r.to_string())?;
        let why = "refuted by 1a541fc8f6f7: snapshot is 32 bytes, `Boss` needs 64";
        assert!(
            last.contains(why) && explained.contains(why),
            "{last}\n\n{explained}"
        );
        let held = explained.lines().filter(|l| l.starts_with("held on"));
        assert_eq!(held.count(), LISTED);
        assert!(!explained.contains("not shown"), "{explained}");
        Ok(())
    }

    #[test]
    fn a_live_capture_is_evidence_with_what_was_seen() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let seen = ledger_core::Observed {
            min: 73.0,
            max: 73.0,
        };
        let capture = Capture {
            process: "game".into(),
            pid: 4242,
            address: 0x7f00_1000,
            observed: BTreeMap::from([("hp".to_owned(), seen)]),
        };
        let memory = [[0u8; 4], 73u32.to_le_bytes()].concat();
        let file = dir.path().join("player.capture");
        std::fs::write(&file, capture.encode(&memory)?)?;
        let path = file.to_str().ok_or("path")?;
        let added =
            add_evidence(&store, EvidenceKind::LiveSnapshot, path).map_err(|r| r.to_string())?;
        assert!(
            added.contains("8 bytes of `game` at 0x7f001000; seen then: hp 73\nevidence "),
            "{added}"
        );
        let evidence = [added.rsplit(' ').next().unwrap_or_default().to_owned()];
        let player = |hp_at| Claim {
            kind: ClaimKind::MemoryLayout(MemoryLayout {
                type_name: "Player".into(),
                size: 8,
                fields: vec![ledger_core::FieldLayout {
                    name: "hp".into(),
                    offset: hp_at,
                    len: 4,
                    is: None,
                }],
            }),
            premises: BTreeSet::new(),
        };
        let wrong = propose(&store, player(0), &evidence).map_err(|r| r.to_string())?;
        let why = "field `hp` at +0x0 reads 0, but 73 was seen when the capture was taken";
        assert!(wrong.contains(why), "{wrong}");
        let right = propose(&store, player(4), &evidence).map_err(|r| r.to_string())?;
        assert!(
            right.lines().nth(1).is_some_and(|l| l.starts_with("held")),
            "{right}"
        );

        // The memory alone, or anything else an agent writes, is not a capture.
        std::fs::write(&file, &memory)?;
        let refused = add_evidence(&store, EvidenceKind::LiveSnapshot, path);
        assert!(refused.is_err_and(|r| r.code == "evidence_malformed"));
        Ok(())
    }

    #[test]
    fn retracting_counts_only_the_claims_it_puts_on_hold() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let file = dir.path().join("player.bin");
        std::fs::write(&file, [0u8; 32])?;
        let path = file.to_str().ok_or("path")?;
        let added =
            add_evidence(&store, EvidenceKind::MemorySnapshot, path).map_err(|r| r.to_string())?;
        let snapshot = [added.rsplit(' ').next().unwrap_or_default().to_owned()];
        let filed = |claim, evidence: &[String]| -> Result<String, Box<dyn std::error::Error>> {
            let out = propose(&store, claim, evidence).map_err(|r| r.to_string())?;
            Ok(id_in(&out).to_owned())
        };
        let player = filed(layout("Player", 32, &[])?, &snapshot)?;
        let map = filed(layout("Map", 8, &[])?, &[])?;
        // Four claims rest on Player. Only Pet goes on hold: Boss is refuted, Minion
        // waits on Map already and Ghost is retracted.
        filed(layout("Pet", 8, &[&player])?, &[])?;
        filed(layout("Boss", 64, &[&player])?, &snapshot)?;
        filed(layout("Minion", 8, &[&player, &map])?, &[])?;
        let ghost = filed(layout("Ghost", 8, &[&player])?, &[])?;
        retract(&store, &ghost, "gone".into()).map_err(|r| r.to_string())?;
        let out = retract(&store, &player, "wrong build".into()).map_err(|r| r.to_string())?;
        assert!(out.ends_with("dependents now on hold: 1"), "{out}");
        Ok(())
    }

    #[test]
    fn a_check_holds_no_snapshot_the_writer_would_copy() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let file = dir.path().join("player.bin");
        std::fs::write(&file, [0u8; 32])?;
        let path = file.to_str().ok_or("path")?;
        let added =
            add_evidence(&store, EvidenceKind::MemorySnapshot, path).map_err(|r| r.to_string())?;
        let evidence = [added.rsplit(' ').next().unwrap_or_default().to_owned()];
        let claim = layout("Player", 32, &[])?;
        let id = claim.id()?;
        let read: BTreeSet<EvidenceId> = (store.snapshot().ledger)
            .evidence_starting(&evidence[0])
            .cloned()
            .collect();
        // Taking this check's place in line stops propose just before it checks.
        let turn = Turn::at(&id, &read, &checker_of(&claim.kind));
        let gate = turn.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let start = Arc::downgrade(&store.snapshot());
        let (held, proposed) = std::thread::scope(|s| {
            let proposing = s.spawn(|| propose(&store, claim, &evidence));
            // The table, this turn and propose's turn.
            while Arc::strong_count(&turn.gate) < 3 && !proposing.is_finished() {
                std::thread::yield_now();
            }
            let held = start.strong_count();
            drop(gate);
            (held, proposing.join().map_err(|_| "propose panicked"))
        });
        assert!(proposed?.map_err(|r| r.to_string())?.contains("held"));
        // The store keeps the snapshot propose started from as its spare; nothing else may.
        assert!(
            held <= 1,
            "{held} holders of the snapshot propose started from"
        );
        Ok(())
    }

    #[test]
    fn identical_checks_arriving_together_run_once() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        // Large enough that reading and hashing it takes a moment, so the requests overlap.
        let snapshot = dir.path().join("big.bin");
        std::fs::write(&snapshot, vec![0u8; 8 << 20])?;
        let added = add_evidence(
            &store,
            EvidenceKind::MemorySnapshot,
            snapshot.to_str().ok_or("path")?,
        )
        .map_err(|r| r.to_string())?;
        let evidence = [added.rsplit(' ').next().unwrap_or_default().to_owned()];
        let claim = layout("Big", 64, &[])?;
        let id = claim.id()?;
        let start = std::sync::Barrier::new(8);
        let responses: Vec<String> = std::thread::scope(|s| {
            let asked: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        start.wait();
                        propose(&store, claim.clone(), &evidence).unwrap_or_else(|r| r.to_string())
                    })
                })
                .collect();
            asked
                .into_iter()
                .map(|t| t.join().unwrap_or_default())
                .collect()
        });
        assert!(
            responses.iter().all(|r| r.contains("held")),
            "{responses:#?}"
        );
        assert_eq!(
            store.snapshot().ledger.verdicts(&id).len(),
            1,
            "the check ran more than once"
        );
        let waited = responses
            .iter()
            .filter(|r| r.contains("not replayed"))
            .count();
        assert_eq!(waited, 7, "seven requests took the first one's verdict");
        assert!(
            RUNNING
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .keys()
                .all(|k| !k.starts_with(id.as_str()))
        );
        Ok(())
    }

    #[test]
    fn lists_are_paged_by_key_and_stay_bounded() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let events: Result<Vec<Event>, Box<dyn std::error::Error>> = (1..=120)
            .map(|n| {
                Ok(Event::Proposed {
                    claim: admit(layout("T", n, &[])?)?,
                })
            })
            .collect();
        store.append_batch(events?)?;
        let (mut seen, mut after, mut pages) = (0, None::<String>, 0);
        loop {
            let page =
                ask(&store, About::All, None, None, after.as_deref()).map_err(|r| r.to_string())?;
            assert!(
                page.lines().count() <= PAGE + 2,
                "a page is bounded whatever the ledger size"
            );
            seen += page.lines().filter(|l| l.starts_with("unchecked")).count();
            pages += 1;
            match page
                .lines()
                .last()
                .and_then(|l| l.strip_prefix("more: ask again with after="))
            {
                Some(cursor) => after = Some(cursor.to_owned()),
                None => break,
            }
        }
        assert_eq!((seen, pages), (120, 3));
        Ok(())
    }

    /// Imports a capture file of these exchange lines, each `(url, status)`, and gives
    /// the session's id.
    fn session_of(
        store: &Store,
        dir: &std::path::Path,
        name: &str,
        exchanges: &[(String, u16)],
    ) -> Result<EvidenceId, Box<dyn std::error::Error>> {
        let header = r#"{"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["shop.example"]}}"#;
        let lines = (exchanges.iter().enumerate()).map(|(at, (url, status))| {
            rmcp::serde_json::json!({"exchange": {"at": at, "page": "https://shop.example/", "exchange": {"request": {"method": "GET", "url": url}, "response": {"status": status}}}}).to_string()
        });
        let text: Vec<String> = std::iter::once(header.to_owned()).chain(lines).collect();
        let file = dir.join(name);
        std::fs::write(&file, text.join("\n"))?;
        add_evidence(store, EvidenceKind::Session, file.to_str().ok_or("path")?)
            .map_err(|r| r.to_string())?;
        Ok(EvidenceId::of(
            &Session::from_capture(text.join("\n").as_bytes())?.record,
        ))
    }

    #[test]
    fn sockets_only_one_session_opened_are_listed_without_their_query() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let chat = include_str!("../tests/fixtures/chat.session");
        let mut ids = Vec::new();
        // The next build has no presence socket and opens one for typing instead.
        for (name, text) in [
            ("chat.session", chat.to_owned()),
            (
                "chat.v2.session",
                chat.replace("wss://chat.example/presence", "wss://chat.example/typing"),
            ),
        ] {
            let file = dir.path().join(name);
            std::fs::write(&file, &text)?;
            add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?)
                .map_err(|r| r.to_string())?;
            ids.push(EvidenceId::of(
                &Session::from_capture(text.as_bytes())?.record,
            ));
        }
        // A claim about a socket's messages holds, and is left out of the rerun.
        let presence: Claim = rmcp::serde_json::from_value(rmcp::serde_json::json!({
            "kind": "message_schema", "endpoint": "WS chat.example/presence", "direction": "sent",
            "schema": {"required": ["type"]},
        }))?;
        let filed = propose_on_all(&store, presence, &[]).map_err(|r| r.to_string())?;
        assert!(filed.contains("\nheld "), "{filed}");
        let subject = format!("{} {}", ids[0], ids[1]);
        let reply =
            ask(&store, About::Changes, None, Some(&subject), None).map_err(|r| r.to_string())?;
        for line in [
            "\nclaims: no held claim about HTTP exchanges to replay; not rerun: 1 held claims about other evidence (snapshots, code, technologies, socket messages, call stacks, values that flow through a session)\n",
            "\nsockets: 1 only in the older, 1 only in the newer, 1 in both\n",
            "\nsocket     only in the older  wss://chat.example/presence\n",
            "\nsocket     only in the newer  wss://chat.example/typing\n",
        ] {
            assert!(reply.contains(line), "{line:?} not in {reply}");
        }
        assert!(
            !reply.contains("s3cret"),
            "a query string was echoed: {reply}"
        );
        Ok(())
    }

    #[test]
    fn changes_are_paged_by_row_and_a_subject_that_names_no_two_sessions_is_refused() -> TestResult
    {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let pages = |from: usize| -> Vec<(String, u16)> {
            (from..from + PAGE + 7)
                .map(|n| (format!("https://shop.example/page-{n}"), 200))
                .collect()
        };
        let older = session_of(&store, dir.path(), "older.session", &pages(0))?;
        let newer = session_of(&store, dir.path(), "newer.session", &pages(PAGE + 7))?;
        let subject = format!("{} {}", &older.as_str()[..12], &newer.as_str()[..12]);
        let ask_changes = |subject: Option<&str>, after: Option<&str>| {
            ask(&store, About::Changes, None, subject, after)
        };
        let (mut seen, mut after) = (BTreeSet::new(), None::<String>);
        for _ in 0..4 {
            let page = ask_changes(Some(&subject), after.as_deref()).map_err(|r| r.to_string())?;
            let rows: Vec<&str> = (page.lines()).filter(|l| l.starts_with("only ")).collect();
            assert!(rows.len() <= PAGE, "{page}");
            assert!(page.contains("\nendpoints: 57 only in the older, 57 only in the newer, 0 seen differently, 0 alike\n"), "every page counts what it lists: {page}");
            for row in rows {
                assert!(seen.insert(row.to_owned()), "listed twice: {row}");
            }
            after = (page.lines())
                .find_map(|l| l.strip_prefix("more: ask again with after="))
                .map(str::to_owned);
            if after.is_none() {
                assert!(page.lines().any(|l| l == "end"), "{page}");
                break;
            }
        }
        assert_eq!(seen.len(), 2 * (PAGE + 7));
        let exchange = (store
            .snapshot()
            .ledger
            .evidence_of(EvidenceKind::HttpExchange))
        .next()
        .cloned()
        .ok_or("no exchange")?;
        let refused = [
            ask_changes(None, None),
            ask_changes(Some(&older.as_str()[..12]), None),
            ask_changes(Some(&format!("{older} {exchange}")), None),
            ask_changes(Some(&format!("{older} ffff")), None),
            ask_changes(Some(&subject), Some("only older GET nowhere.example/")),
        ]
        .map(rejected);
        insta::assert_snapshot!("changes_refused", refused.join("\n"));
        Ok(())
    }

    #[test]
    fn held_claims_are_replayed_on_the_newer_session_alone_and_nothing_is_recorded() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let import = |name: &str, text: &str| -> Result<EvidenceId, Box<dyn std::error::Error>> {
            let file = dir.path().join(name);
            std::fs::write(&file, text)?;
            add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?)
                .map_err(|r| r.to_string())?;
            Ok(EvidenceId::of(
                &Session::from_capture(text.as_bytes())?.record,
            ))
        };
        // The claims are filed while the ledger holds the first build only.
        let older = import(
            "cart.session",
            include_str!("../tests/fixtures/cart.session"),
        )?;
        let claim = |kind| Claim {
            kind,
            premises: BTreeSet::new(),
        };
        let statuses = |endpoint: &str, statuses: &[u16]| {
            claim(ClaimKind::StatusSet(ledger_core::StatusSet {
                endpoint: endpoint.into(),
                statuses: statuses.iter().copied().collect(),
            }))
        };
        let filed = [
            statuses("GET shop.example/", &[200]),
            claim(ClaimKind::ResponseHeader(ledger_core::ResponseHeader {
                endpoint: "GET shop.example/logo.png".into(),
                status: 200,
                header: "content-type".into(),
                value: rmcp::serde_json::json!({"const": "image/png"}),
            })),
            claim(ClaimKind::ResponseSchema(ledger_core::ResponseSchema {
                endpoint: "GET api.shop.example/v1/cart/me".into(),
                status: 200,
                schema: rmcp::serde_json::json!({"required": ["items", "total"]}),
            })),
            statuses("POST api.shop.example/v1/events", &[204]),
        ];
        for claim in filed {
            let reply = propose_on_all(&store, claim, &[]).map_err(|r| r.to_string())?;
            assert!(reply.contains("\nheld "), "{reply}");
        }
        // A claim about something other than captures is held too, and is not rerun.
        let snapshot = dir.path().join("player.bin");
        std::fs::write(&snapshot, [0u8; 32])?;
        let ev = add_evidence(
            &store,
            EvidenceKind::MemorySnapshot,
            snapshot.to_str().ok_or("path")?,
        )
        .map_err(|r| r.to_string())?;
        let ev = ev.rsplit(' ').next().unwrap_or_default().to_owned();
        propose(&store, layout("Player", 32, &[])?, &[ev]).map_err(|r| r.to_string())?;
        let newer = import(
            "cart.v2.session",
            include_str!("../tests/fixtures/cart.v2.session"),
        )?;
        let held = |store: &Store| -> Vec<Status> {
            let ledger = &store.snapshot().ledger;
            ledger.statuses().map(|(_, status)| status).collect()
        };
        let (seq, before) = (store.snapshot().seq, held(&store));
        assert_eq!(before, [Status::Held; 5]);
        let subject = format!("{older} {newer}");
        let reply =
            ask(&store, About::Changes, None, Some(&subject), None).map_err(|r| r.to_string())?;
        // A rerun reports; the log and every status are as they were.
        assert_eq!((store.snapshot().seq, held(&store)), (seq, before));
        // The capture that refutes the logo's header is the newer build's logo.
        let captured = Session::from_capture(include_bytes!("../tests/fixtures/cart.v2.session"))?;
        let logo = (captured.exchanges.iter())
            .find(|bytes| bytes.windows(8).any(|w| w == b"logo.png"))
            .map(|bytes| EvidenceId::of(bytes))
            .ok_or("no logo")?;
        assert!(
            reply.contains(&format!("  by {}: ", &logo.as_str()[..12])),
            "{reply}"
        );
        insta::assert_snapshot!("rerun", reply);
        Ok(())
    }

    #[test]
    fn a_held_flow_claim_is_not_rerun_on_the_newer_session() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let import = |name: &str, text: &str| -> Result<EvidenceId, Box<dyn std::error::Error>> {
            let file = dir.path().join(name);
            std::fs::write(&file, text)?;
            add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?)
                .map_err(|r| r.to_string())?;
            Ok(EvidenceId::of(
                &Session::from_capture(text.as_bytes())?.record,
            ))
        };
        let older = import("login.session", LOGIN)?;
        let claim = Claim {
            kind: ClaimKind::FlowsFrom(ledger_core::FlowsFrom {
                endpoint: "GET api.shop.example/v1/me".into(),
                place: "header:authorization".into(),
                source: "POST api.shop.example/v1/login".into(),
                source_place: "body:/token".into(),
            }),
            premises: BTreeSet::new(),
        };
        let held = propose_on_all(&store, claim, &[]).map_err(|r| r.to_string())?;
        assert!(held.contains("\nheld "), "{held}");
        let newer = import(
            "cart.v2.session",
            include_str!("../tests/fixtures/cart.v2.session"),
        )?;
        let subject = format!("{older} {newer}");
        let reply =
            ask(&store, About::Changes, None, Some(&subject), None).map_err(|r| r.to_string())?;
        // A build of exchanges holds no session order: the claim is counted, not replayed.
        assert!(
            reply.contains("claims: no held claim about HTTP exchanges to replay; not rerun: 1 held claims about other evidence (snapshots, code, technologies, socket messages, call stacks, values that flow through a session)\n"),
            "{reply}"
        );
        assert!(
            !reply.contains(&format!("claim {}", id_in(&held))),
            "{reply}"
        );
        Ok(())
    }

    #[test]
    fn a_held_sent_from_claim_is_not_rerun_on_the_newer_session() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let import = |name: &str, text: &str| -> Result<EvidenceId, Box<dyn std::error::Error>> {
            let file = dir.path().join(name);
            std::fs::write(&file, text)?;
            add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?)
                .map_err(|r| r.to_string())?;
            Ok(EvidenceId::of(
                &Session::from_capture(text.as_bytes())?.record,
            ))
        };
        let older = import(
            "cart.session",
            include_str!("../tests/fixtures/cart.session"),
        )?;
        let claim = Claim {
            kind: ClaimKind::SentFrom(ledger_core::SentFrom {
                endpoint: "GET api.shop.example/v1/cart/me".into(),
                script: "https://shop.example/static/js/main.js".into(),
                module: None,
                function: Some("o".into()),
            }),
            premises: BTreeSet::new(),
        };
        let held = propose_on_all(&store, claim, &[]).map_err(|r| r.to_string())?;
        assert!(held.contains("\nheld "), "{held}");
        let newer = import(
            "cart.v2.session",
            include_str!("../tests/fixtures/cart.v2.session"),
        )?;
        let subject = format!("{older} {newer}");
        let reply =
            ask(&store, About::Changes, None, Some(&subject), None).map_err(|r| r.to_string())?;
        // A build of exchanges holds no stacks: the claim is neither refuted nor without a capture.
        assert!(
            reply.contains("claims: no held claim about HTTP exchanges to replay; not rerun: 1 held claims about other evidence (snapshots, code, technologies, socket messages, call stacks, values that flow through a session)\n"),
            "{reply}"
        );
        assert!(
            !reply.contains(&format!("claim {}", id_in(&held))),
            "{reply}"
        );
        Ok(())
    }

    #[test]
    fn the_compare_playbook_applies_once_two_sessions_of_one_site_are_held() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("l.db"))?;
        let applies = || -> Result<bool, Box<dyn std::error::Error>> {
            let listed =
                ask(&store, About::Playbooks, None, None, None).map_err(|r| r.to_string())?;
            Ok(listed.contains("\ncompare-two-versions  9. Compare two versions: "))
        };
        let import = |name: &str, text: &str| -> TestResult {
            let file = dir.path().join(name);
            std::fs::write(&file, text)?;
            add_evidence(&store, EvidenceKind::Session, file.to_str().ok_or("path")?)
                .map_err(|r| r.to_string())?;
            Ok(())
        };
        assert!(!applies()?, "nothing is captured yet");
        import(
            "cart.session",
            include_str!("../tests/fixtures/cart.session"),
        )?;
        assert!(!applies()?, "one session is no comparison");
        // Another site's session shares no host the person approved.
        import(
            "other.session",
            &SESSION.replace("shop.example", "news.example"),
        )?;
        assert!(!applies()?, "two sites are no two versions");
        // The person typed the hosts in capitals this time; a host is named in any case.
        let next = include_str!("../tests/fixtures/cart.v2.session").replacen(
            r#""approved": ["api.shop.example", "shop.example"]"#,
            r#""approved": ["API.SHOP.EXAMPLE", "SHOP.EXAMPLE"]"#,
            1,
        );
        assert_ne!(next, include_str!("../tests/fixtures/cart.v2.session"));
        import("cart.v2.session", &next)?;
        assert!(applies()?, "two builds of one site");
        let text = ask(
            &store,
            About::Playbooks,
            None,
            Some("compare-two-versions"),
            None,
        )
        .map_err(|r| r.to_string())?;
        assert!(text.contains("ask about=changes") && text.contains("## When to stop"));
        Ok(())
    }
}
