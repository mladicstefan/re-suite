//! Offline checkers. Each replays one claim kind over saved evidence; none touches a live target.

pub mod format;
pub mod rerun;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use graphql_parser::query;
use hmac::{Hmac, KeyInit, Mac};
use ledger_core::code_facts::{Named, fits, named_in, same_shape};
use ledger_core::flow::{self, MIN_VALUE};
use ledger_core::module_facts::{self, Way, canonical};
use ledger_core::session::{Direction, Frame, Message, Place, Sent, Socket};
use ledger_core::traffic::{self, Group, Indexed};
use ledger_core::{
    BinaryFacts, Body, CheckerRef, ClaimId, ClaimKind, CodeFacts, Counterexample, Endpoint,
    EvidenceId, EvidenceKind, FieldKind, FlowsFrom, Function, FunctionRef, HttpExchange,
    HttpRequest, MemoryLayout, MessageSchema, Mismatch, ModuleFacts, ModuleInterface,
    NamesEndpoint, OperationType, RequestSignature, ResponseSchema, SentFrom, Session,
    SigAlgorithm, SigEncoding, SignedPart, SourceTree, TechnologyFacts, Verdict, media_type,
};
use md5::Digest as _;
use rayon::prelude::*;

#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    #[error("{0:?} evidence cannot check this claim kind")]
    WrongEvidence(EvidenceKind),
    #[error("malformed evidence {0}: {1}")]
    Malformed(EvidenceId, String),
    #[error("the claim's key {0} was not given as secret evidence")]
    MissingKey(EvidenceId),
    #[error("evidence {0} is {1}, which the claim says nothing about")]
    NotApplicable(EvidenceId, String),
    #[error("evidence {0} is {1} bytes, over the {2} byte limit for its format")]
    TooLarge(EvidenceId, usize, usize),
    #[error("a call the claim is about is in script {0}, whose source was not given")]
    ScriptMissing(EvidenceId),
    #[error("a call the claim is about is in script {0}, and no tree recovered from it was given")]
    TreeMissing(EvidenceId),
    #[error("invalid claim: {0}")]
    InvalidClaim(String),
}

/// A saved piece of evidence, decoded to the checker's type.
pub struct Item<E> {
    pub id: EvidenceId,
    /// Size of the stored evidence in bytes: the smallest capture that disagrees is the one shown.
    pub size: usize,
    pub data: E,
}

/// Parsed evidence formats (JSON) are refused above this size. Snapshots are only sliced, never parsed.
pub const MAX_PARSED_EVIDENCE: usize = 16 << 20;

/// Longest counterexample detail, in characters. Details are stored in the event log
/// and shown to agents, so they must not grow with the evidence.
pub const MAX_DETAIL: usize = 300;

/// A check is a pure function of the claim, the evidence and the checker's
/// version; only whether it finishes before `deadline` depends on the clock.
pub trait Checker<'e> {
    /// Stable name, used in trace spans and as part of a check's cache key.
    const ID: &'static str;
    /// Bumped whenever the checker could answer differently; old verdicts are then re-run.
    const VERSION: u32;
    type Claim;
    type Evidence: Sync;

    /// # Errors
    /// The claim cannot be checked at all (as opposed to being refuted).
    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<Self::Evidence>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError>;
}

/// Runs `one` over every item in parallel; the first failure (in evidence order) is the
/// counterexample. Items reached after `deadline` are skipped, and the verdict is then
/// inconclusive at best, never held.
fn replay<E: Sync>(
    evidence: &[Item<E>],
    deadline: Instant,
    one: impl Fn(&E) -> Result<(), String> + Sync,
) -> Verdict {
    let Some(runs) = NonZeroU64::new(evidence.len() as u64) else {
        return Verdict::Inconclusive {
            reason: "no evidence".into(),
        };
    };
    let late = AtomicBool::new(false);
    // Every capture is replayed, not just up to the first failure: the reader gets the
    // smallest one that disagrees, and is told how many do.
    let failures: Vec<(usize, usize, String)> = (evidence.par_iter().enumerate())
        .filter_map(|(at, it)| {
            if Instant::now() >= deadline {
                late.store(true, Ordering::Relaxed);
                return None;
            }
            one(&it.data).err().map(|detail| (it.size, at, detail))
        })
        .collect();
    let disagree = failures.len();
    match failures.into_iter().min() {
        Some((_, at, detail)) => {
            let mut detail = bounded(detail);
            if disagree > 1 {
                detail = format!(
                    "{detail} ({disagree} of {runs} captures disagree; this is the smallest)"
                );
            }
            Verdict::Refuted {
                counterexample: Counterexample {
                    evidence: evidence[at].id.clone(),
                    detail,
                },
            }
        }
        None if late.load(Ordering::Relaxed) => Verdict::Inconclusive {
            reason: "time limit reached before all evidence was replayed".into(),
        },
        None => Verdict::Held {
            runs,
            skipped: None,
        },
    }
}

/// A counterexample's detail cut to [`MAX_DETAIL`] characters: a validator can quote a
/// whole response, and a counterexample stays a sentence.
fn bounded(mut detail: String) -> String {
    if let Some((cut, _)) = detail.char_indices().nth(MAX_DETAIL) {
        detail.truncate(cut);
        detail.push('…');
    }
    detail
}

/// A snapshot and, when it was captured from a running process, what a human saw then.
pub struct Snapshot<'e> {
    pub bytes: &'e [u8],
    pub observed: BTreeMap<String, ledger_core::Observed>,
}

pub struct MemoryLayoutChecker;

impl<'e> Checker<'e> for MemoryLayoutChecker {
    const ID: &'static str = "memory_layout";
    const VERSION: u32 = 4;
    type Claim = MemoryLayout;
    type Evidence = Snapshot<'e>;

    fn check(
        &self,
        claim: &MemoryLayout,
        evidence: &[Item<Snapshot<'e>>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        Ok(replay(evidence, deadline, |snapshot| {
            let bytes = snapshot.bytes;
            if (bytes.len() as u64) < claim.size {
                return Err(format!(
                    "snapshot is {} bytes, `{}` needs {}",
                    bytes.len(),
                    claim.type_name,
                    claim.size
                ));
            }
            fields_hold(&claim.fields, bytes)?;
            seen_holds(&claim.fields, snapshot)
        }))
    }
}

/// `len` bytes at `offset`, if they are all there.
fn slice(bytes: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let at = usize::try_from(offset).ok()?;
    bytes.get(at..at.checked_add(usize::try_from(len).ok()?)?)
}

/// Whether every typed field holds in `bytes`, which start where the fields' offsets do.
fn fields_hold(fields: &[ledger_core::FieldLayout], bytes: &[u8]) -> Result<(), String> {
    for field in fields {
        let Some(kind) = &field.is else { continue };
        // The claim may not have been through admission, so nothing is assumed to fit.
        let found = slice(bytes, field.offset, field.len)
            .ok_or_else(|| format!("field `{}` lies outside the snapshot", field.name))?;
        field_holds(kind, found)
            .map_err(|why| format!("field `{}` at +{:#x} {why}", field.name, field.offset))?;
    }
    Ok(())
}

pub struct RecordArrayChecker;

impl<'e> Checker<'e> for RecordArrayChecker {
    const ID: &'static str = "record_array";
    const VERSION: u32 = 1;
    type Claim = ledger_core::RecordArray;
    type Evidence = &'e [u8];

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<&'e [u8]>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        Ok(replay(evidence, deadline, |bytes| {
            let count = slice(bytes, claim.count_offset, claim.count_len)
                .map(uint)
                .ok_or("the count lies outside the snapshot")?;
            let len = bytes.len() as u64;
            // The records must fit before any of them is read, so a wild count costs nothing.
            let end = (count.checked_mul(claim.stride))
                .and_then(|records| records.checked_add(claim.first))
                .filter(|end| *end <= len)
                .ok_or_else(|| {
                    format!(
                        "the count is {count}, which needs more than the snapshot's {len} bytes"
                    )
                })?;
            if claim.exact && end != len {
                return Err(format!(
                    "the count is {count}, so the records end at +{end:#x}, but {} more bytes follow",
                    len - end
                ));
            }
            for index in 0..count {
                let record = slice(bytes, claim.first + index * claim.stride, claim.stride)
                    .ok_or("a record lies outside the snapshot")?;
                fields_hold(&claim.fields, record)
                    .map_err(|why| format!("record {index}: {why}"))?;
            }
            Ok(())
        }))
    }
}

/// Little-endian unsigned value of up to 8 bytes.
/// Whether each field named like something the human saw reads as what they saw.
/// A layout that gives no field that name says nothing about the value.
#[expect(
    clippy::cast_precision_loss,
    reason = "what a human reads off a screen is far below 2^53"
)]
fn seen_holds(fields: &[ledger_core::FieldLayout], snapshot: &Snapshot<'_>) -> Result<(), String> {
    for (name, seen) in &snapshot.observed {
        let Some(field) = fields.iter().find(|f| f.name == *name) else {
            continue;
        };
        let found = slice(snapshot.bytes, field.offset, field.len)
            .ok_or_else(|| format!("field `{name}` lies outside the snapshot"))?;
        let value = match (&field.is, found.len()) {
            (Some(FieldKind::Float { .. }), 4) => {
                f64::from(f32::from_bits(u32::try_from(uint(found)).unwrap_or(0)))
            }
            (Some(FieldKind::Float { .. }), 8) => f64::from_bits(uint(found)),
            (Some(FieldKind::Int { .. }), 1 | 2 | 4 | 8) => int(found) as f64,
            (_, 1 | 2 | 4 | 8) => uint(found) as f64,
            (_, len) => {
                return Err(format!(
                    "field `{name}` is {len} bytes, which reads as no number; {seen} was seen when the capture was taken"
                ));
            }
        };
        if !(seen.min..=seen.max).contains(&value) {
            return Err(format!(
                "field `{name}` at +{:#x} reads {value}, but {seen} was seen when the capture was taken",
                field.offset
            ));
        }
    }
    Ok(())
}

/// A little-endian signed integer of 1, 2, 4 or 8 bytes.
fn int(bytes: &[u8]) -> i64 {
    // Shift the field's top bit up to bit 63 and back down to extend its sign.
    let shift = 64 - 8 * u32::try_from(bytes.len()).unwrap_or(8);
    i64::from_le_bytes((uint(bytes) << shift).to_le_bytes()) >> shift
}

fn uint(bytes: &[u8]) -> u64 {
    (bytes.iter().rev()).fold(0, |value, byte| value << 8 | u64::from(*byte))
}

/// Whether a field's bytes satisfy what the claim says they are. The error
/// finishes the sentence "field `x` at +0x4 ...".
fn field_holds(kind: &FieldKind, bytes: &[u8]) -> Result<(), String> {
    let sized = |ok: bool| {
        let sizes = "is not 1, 2, 4 or 8 bytes long";
        ok.then_some(()).ok_or_else(|| sizes.to_owned())
    };
    let hex = hex::encode(bytes);
    match kind {
        FieldKind::Bytes(want) if hex.eq_ignore_ascii_case(want) => Ok(()),
        FieldKind::Bytes(want) => Err(format!("is {hex}, not {want}")),
        FieldKind::Uint { min, max } => {
            sized(matches!(bytes.len(), 1 | 2 | 4 | 8))?;
            let value = uint(bytes);
            if (*min..=*max).contains(&value) {
                Ok(())
            } else {
                Err(format!("is {value}, outside {min} to {max}"))
            }
        }
        FieldKind::Int { min, max } => {
            sized(matches!(bytes.len(), 1 | 2 | 4 | 8))?;
            let value = int(bytes);
            if (*min..=*max).contains(&value) {
                Ok(())
            } else {
                Err(format!("is {value}, outside {min} to {max}"))
            }
        }
        FieldKind::Float { min, max } => {
            // Normal in its own width: a subnormal f32 would pass as a normal f64.
            let (plain, value) = match bytes.len() {
                4 => {
                    let value = f32::from_bits(u32::try_from(uint(bytes)).unwrap_or(0));
                    (value == 0.0 || value.is_normal(), f64::from(value))
                }
                8 => {
                    let value = f64::from_bits(uint(bytes));
                    (value == 0.0 || value.is_normal(), value)
                }
                _ => return Err("is not 4 or 8 bytes long".into()),
            };
            if plain && (f64::from(*min)..=f64::from(*max)).contains(&value) {
                Ok(())
            } else {
                Err(format!("is {value:e}, not a plain float in {min} to {max}"))
            }
        }
        FieldKind::OneOf(values) => {
            sized(matches!(bytes.len(), 1 | 2 | 4 | 8))?;
            let value = uint(bytes);
            if values.contains(&value) {
                Ok(())
            } else {
                Err(format!("is {value}, not one of the claimed values"))
            }
        }
        FieldKind::Pointer { min, max } => {
            sized(matches!(bytes.len(), 4 | 8))?;
            let value = uint(bytes);
            if value == 0 || (*min..=*max).contains(&value) {
                Ok(())
            } else {
                Err(format!(
                    "is {value:#x}, neither null nor in {min:#x} to {max:#x}"
                ))
            }
        }
        FieldKind::Text { min } => {
            let text = bytes.split(|b| *b == 0).next().unwrap_or_default();
            let shown = String::from_utf8_lossy(&text[..text.len().min(16)]);
            if text.len() == bytes.len() {
                Err("has no terminating NUL".into())
            } else if !text.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                Err(format!(
                    "is not printable text (starts {})",
                    &hex[..hex.len().min(16)]
                ))
            } else if (text.len() as u64) < *min || !text.iter().any(u8::is_ascii_graphic) {
                Err(format!("is {shown:?}, not text of {min}+ characters"))
            } else {
                Ok(())
            }
        }
        FieldKind::Zero => match bytes.iter().position(|b| *b != 0) {
            None => Ok(()),
            Some(at) => Err(format!("is not zero (byte {at} is {:#04x})", bytes[at])),
        },
    }
}

/// Replays a signature claim with the key its `key` evidence holds.
pub struct SignatureChecker<'k> {
    pub key: &'k [u8],
}

impl Checker<'_> for SignatureChecker<'_> {
    const ID: &'static str = "request_signature";
    const VERSION: u32 = 6;
    type Claim = RequestSignature;
    type Evidence = HttpExchange;

    fn check(
        &self,
        claim: &RequestSignature,
        evidence: &[Item<HttpExchange>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        Ok(replay(evidence, deadline, |exchange| {
            let req = &exchange.request;
            // Header names are case-insensitive in HTTP, and HTTP/2 captures have them in lower case.
            let got = (req.headers.iter())
                .find(|h| h.name.eq_ignore_ascii_case(&claim.header))
                .map(|h| &h.value)
                .ok_or_else(|| format!("header `{}` missing", claim.header))?;
            let mac = sign(claim.algorithm, self.key, &signed_input(claim, req)?)?;
            // Hex digits may be in either case; in base64 case is part of the value.
            let (want, same) = match claim.encoding {
                SigEncoding::Hex => {
                    let want = hex::encode(mac);
                    let same = got.eq_ignore_ascii_case(&want);
                    (want, same)
                }
                SigEncoding::Base64 => {
                    let want = base64::engine::general_purpose::STANDARD.encode(mac);
                    let same = *got == want;
                    (want, same)
                }
            };
            if same {
                Ok(())
            } else {
                Err(format!("header has {got}, recomputed {want}"))
            }
        }))
    }
}

fn sign(alg: SigAlgorithm, key: &[u8], body: &[u8]) -> Result<Vec<u8>, String> {
    fn hmac<D: hmac::EagerHash>(key: &[u8], body: &[u8]) -> Result<Vec<u8>, String>
    where
        Hmac<D>: KeyInit + Mac,
    {
        let mut m = <Hmac<D> as KeyInit>::new_from_slice(key).map_err(|e| e.to_string())?;
        m.update(body);
        Ok(m.finalize().into_bytes().to_vec())
    }
    match alg {
        SigAlgorithm::HmacSha256 => hmac::<sha2::Sha256>(key, body),
        SigAlgorithm::HmacSha1 => hmac::<sha1::Sha1>(key, body),
        SigAlgorithm::KeyedMd5 => Ok(md5::Md5::new()
            .chain_update(key)
            .chain_update(body)
            .finalize()
            .to_vec()),
    }
}

pub struct SchemaChecker;

impl Checker<'_> for SchemaChecker {
    const ID: &'static str = "response_schema";
    const VERSION: u32 = 3;
    type Claim = ResponseSchema;
    type Evidence = HttpExchange;

    fn check(
        &self,
        claim: &ResponseSchema,
        evidence: &[Item<HttpExchange>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        let v = jsonschema::validator_for(&claim.schema)
            .map_err(|e| CheckError::InvalidClaim(e.to_string()))?;
        Ok(replay(evidence, deadline, |exchange| {
            let body = exchange.response.as_ref().and_then(|r| r.body.as_ref());
            json_matches(&v, body, "response")
        }))
    }
}

/// Whether a captured body is JSON that the schema accepts. `whose` names it in the detail.
fn json_matches(
    schema: &jsonschema::Validator,
    body: Option<&Body>,
    whose: &str,
) -> Result<(), String> {
    let body = body.ok_or_else(|| format!("the {whose} has no body"))?;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes(Some(body))?)
        .map_err(|e| format!("the {whose} body is not JSON: {e}"))?;
    schema
        .validate(&json)
        .map_err(|e| match e.instance_path().as_str() {
            "" => format!("{e} at the top level"),
            path => format!("{e} at {path}"),
        })
}

pub struct BodySchemaChecker;

impl Checker<'_> for BodySchemaChecker {
    const ID: &'static str = "request_body_schema";
    const VERSION: u32 = 1;
    type Claim = ledger_core::RequestBodySchema;
    type Evidence = HttpExchange;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<HttpExchange>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        let v = jsonschema::validator_for(&claim.schema)
            .map_err(|e| CheckError::InvalidClaim(e.to_string()))?;
        Ok(replay(evidence, deadline, |exchange| {
            json_matches(&v, exchange.request.body.as_ref(), "request")
        }))
    }
}

pub struct MessageSchemaChecker;

impl Checker<'_> for MessageSchemaChecker {
    const ID: &'static str = "message_schema";
    const VERSION: u32 = 1;
    type Claim = MessageSchema;
    type Evidence = Socket;

    /// Every message the claim keeps, socket by socket in the order given. The first
    /// that fails is the counterexample, named by its place on its socket; the payload is
    /// not quoted, since a message can hold a token.
    fn check(
        &self,
        claim: &MessageSchema,
        evidence: &[Item<Socket>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        let schema = jsonschema::validator_for(&claim.schema)
            .map_err(|e| CheckError::InvalidClaim(e.to_string()))?;
        let endpoint =
            Endpoint::parse(&claim.endpoint).map_err(|e| CheckError::InvalidClaim(e.into()))?;
        let fields = endpoint.body_fields();
        let (mut runs, mut failed, mut first) = (0_u64, 0_u64, None);
        for item in evidence {
            let messages = &item.data.messages;
            for (n, message) in messages.iter().enumerate() {
                if n % 1024 == 0 && Instant::now() >= deadline {
                    return Ok(Verdict::Inconclusive {
                        reason: "time limit reached before all messages were replayed".into(),
                    });
                }
                let Some(json) = picked(claim.direction, &fields, message) else {
                    continue;
                };
                runs += 1;
                let why = json.and_then(|json| schema.validate(&json).map_err(|e| failure(&e)));
                if let Err(why) = why {
                    failed += 1;
                    first.get_or_insert_with(|| {
                        let place =
                            format!("message {} of {} on the socket", n + 1, messages.len());
                        (
                            item.id.clone(),
                            format!("{place}, at {} ms: {why}", message.at),
                        )
                    });
                }
            }
        }
        Ok(match (first, NonZeroU64::new(runs)) {
            (Some((evidence, detail)), _) => {
                let mut detail = bounded(detail);
                if failed > 1 {
                    detail = format!(
                        "{detail} ({failed} of {runs} messages disagree; this is the first)"
                    );
                }
                Verdict::Refuted {
                    counterexample: Counterexample { evidence, detail },
                }
            }
            (None, Some(runs)) => Verdict::Held {
                runs,
                skipped: None,
            },
            (None, None) => Verdict::Inconclusive {
                reason: "no message is about the claim".into(),
            },
        })
    }
}

/// What failed, without the value that failed it: the keyword, where in the message,
/// and where in the schema.
fn failure(error: &jsonschema::ValidationError<'_>) -> String {
    let at = match error.instance_path().as_str() {
        "" => "the top level",
        path => path,
    };
    format!(
        "fails `{}` at {at} (schema {})",
        error.kind().keyword(),
        error.schema_path().as_str()
    )
}

/// A message a message claim speaks about, read as JSON: a text message in the claim's
/// direction that has every body field its scope names, read as a request body's are.
/// `None` for one it says nothing about; without a body field in the scope, a text that
/// is not JSON is about it and fails.
fn picked(
    direction: Direction,
    fields: &[(Vec<String>, String)],
    message: &Message,
) -> Option<Result<serde_json::Value, String>> {
    let Body::Text(text) = &message.payload else {
        return None;
    };
    if message.direction != direction {
        return None;
    }
    let json = serde_json::from_str::<serde_json::Value>(text);
    if fields.is_empty() {
        return Some(json.map_err(|e| format!("is not JSON: {e}")));
    }
    let json = json.ok()?;
    let has = |(path, value): &(Vec<String>, String)| {
        ledger_core::string_at(&json, path) == Some(value.as_str())
    };
    fields.iter().all(has).then_some(Ok(json))
}

/// Whether a socket is one a message claim speaks about: opened at the claim's address,
/// with at least one message the claim keeps. Never true for another kind of claim.
#[must_use]
pub fn socket_is_about(claim: &ClaimKind, socket: &Socket) -> bool {
    socket_not_about(claim, socket).is_none()
}

/// What a socket a claim says nothing about is, or `None` if the claim speaks about it.
fn socket_not_about(claim: &ClaimKind, socket: &Socket) -> Option<String> {
    let address = socket.address.as_str();
    // The query string can hold keys and tokens, so it stays out of the message.
    let shown = || {
        format!(
            "a socket at `{}`",
            address.split(['?', '#']).next().unwrap_or_default()
        )
    };
    let ClaimKind::MessageSchema(c) = claim else {
        return Some(shown());
    };
    let Ok(endpoint) = Endpoint::parse(&c.endpoint) else {
        return Some(shown());
    };
    if !endpoint.matches_line("WS", address) {
        return Some(shown());
    }
    let fields = endpoint.body_fields();
    let kept = (socket.messages.iter()).any(|m| picked(c.direction, &fields, m).is_some());
    (!kept).then(|| format!("{} with no message the claim keeps", shown()))
}

/// The evidence as sockets: each must be a socket the claim is about.
fn sockets(evidence: &[Raw<'_>], claim: &ClaimKind) -> Result<Vec<Item<Socket>>, CheckError> {
    let items = decode(EvidenceKind::Socket, Socket::MAX, evidence, Socket::read)?;
    let outside = (items.iter()).find_map(|i| Some((i, socket_not_about(claim, &i.data)?)));
    match outside {
        Some((item, what)) => Err(CheckError::NotApplicable(item.id.clone(), what)),
        None => Ok(items),
    }
}

/// The bytes a signature claim says are signed: the body, or its listed parts in order.
fn signed_input(claim: &RequestSignature, req: &HttpRequest) -> Result<Vec<u8>, String> {
    let body = body_bytes(req.body.as_ref())?;
    if claim.signed.is_empty() {
        return Ok(body.into_owned());
    }
    let after_host = req
        .url
        .split_once("://")
        .map_or(req.url.as_str(), |(_, rest)| {
            rest.find('/').map_or("", |slash| &rest[slash..])
        });
    let no_fragment = after_host.split('#').next().unwrap_or_default();
    let (path, query) = no_fragment.split_once('?').unwrap_or((no_fragment, ""));
    let mut input = Vec::new();
    for part in &claim.signed {
        match part {
            SignedPart::Body => input.extend_from_slice(&body),
            SignedPart::Text(text) => input.extend_from_slice(text.as_bytes()),
            SignedPart::Method => input.extend_from_slice(req.method.as_bytes()),
            SignedPart::Path => input.extend_from_slice(path.as_bytes()),
            SignedPart::Query => input.extend_from_slice(query.as_bytes()),
            SignedPart::Header(name) => {
                let header = req
                    .headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case(name));
                let header = header.ok_or_else(|| format!("signed header `{name}` missing"))?;
                input.extend_from_slice(header.value.as_bytes());
            }
        }
    }
    Ok(input)
}

/// A captured body as bytes; no body is no bytes.
fn body_bytes(body: Option<&Body>) -> Result<std::borrow::Cow<'_, [u8]>, String> {
    match body {
        None => Ok((&[][..]).into()),
        Some(Body::Text(text)) => Ok(text.as_bytes().into()),
        Some(Body::Base64(encoded)) => base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map(Into::into)
            .map_err(|e| format!("body is not valid base64: {e}")),
    }
}

/// Parses one stored HTTP exchange and makes sure its bodies decode.
fn http_exchange(bytes: &[u8]) -> Result<HttpExchange, String> {
    let exchange: HttpExchange = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    body_bytes(exchange.request.body.as_ref())?;
    body_bytes(exchange.response.as_ref().and_then(|r| r.body.as_ref()))?;
    Ok(exchange)
}

/// What a capture the claim says nothing about is: another endpoint, a response or
/// a body outside the endpoint's scope, or for a response claim another status.
/// `None` if the claim speaks about it. Unrelated traffic must not be able to refute
/// a claim, or to make it look checked.
fn not_about(
    endpoint: &Endpoint<'_>,
    scope: &Scope<'_>,
    exchange: &HttpExchange,
) -> Option<String> {
    let request = &exchange.request;
    let response = exchange.response.as_ref();
    let mismatch = endpoint.mismatch(exchange);
    match mismatch {
        Some(Mismatch::Path) => {
            // The query string can hold keys and tokens, so it stays out of the message.
            let line = request.url.split(['?', '#']).next().unwrap_or_default();
            return Some(format!("`{} {line}`", request.method));
        }
        Some(Mismatch::Query) => {
            return Some(
                "a request whose query string does not meet the endpoint's conditions".into(),
            );
        }
        _ => {}
    }
    if let Some(what) = scope.excludes(response.map(|r| r.status)) {
        return Some(what);
    }
    let Some(mismatch) = mismatch else {
        return scope.excludes_request(request);
    };
    // The body can hold keys and tokens too; a media type is only a name.
    match (mismatch, response.and_then(media_type)) {
        (Mismatch::Body, _) => {
            Some("a request whose body does not meet the endpoint's body conditions".into())
        }
        (_, Some(media)) => Some(format!("a `{media}` response")),
        (_, None) if response.is_none() => Some("a request with no response".into()),
        (_, None) => Some("a response that names no media type".into()),
    }
}

pub struct HeaderChecker;

impl Checker<'_> for HeaderChecker {
    const ID: &'static str = "request_header";
    const VERSION: u32 = 1;
    type Claim = ledger_core::RequestHeader;
    type Evidence = HttpExchange;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<HttpExchange>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        let value = jsonschema::validator_for(&claim.value)
            .map_err(|e| CheckError::InvalidClaim(e.to_string()))?;
        Ok(replay(evidence, deadline, |exchange| {
            let found = (exchange.request.headers.iter())
                .find(|h| h.name.eq_ignore_ascii_case(&claim.header))
                .ok_or_else(|| format!("header `{}` missing", claim.header))?;
            // The value can be a key or a token, so the counterexample does not quote it.
            if value.is_valid(&serde_json::Value::String(found.value.clone())) {
                Ok(())
            } else {
                Err(format!(
                    "header `{}` is sent, but its value does not match the schema",
                    claim.header
                ))
            }
        }))
    }
}

pub struct StatusChecker;

impl Checker<'_> for StatusChecker {
    const ID: &'static str = "status_set";
    const VERSION: u32 = 1;
    type Claim = ledger_core::StatusSet;
    type Evidence = HttpExchange;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<HttpExchange>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        Ok(replay(evidence, deadline, |exchange| {
            match exchange.response.as_ref().map(|r| r.status) {
                Some(status) if claim.statuses.contains(&status) => Ok(()),
                Some(status) => Err(format!("answered {status}")),
                None => Err("was never answered".into()),
            }
        }))
    }
}

pub struct RelationChecker;

impl<'e> Checker<'e> for RelationChecker {
    const ID: &'static str = "field_relation";
    const VERSION: u32 = 1;
    type Claim = ledger_core::FieldRelation;
    type Evidence = &'e [u8];

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<&'e [u8]>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        use ledger_core::Relation;
        Ok(replay(evidence, deadline, |bytes| {
            let read = |f: &ledger_core::IntField| {
                let found = slice(bytes, f.offset, f.len).map(uint).map(i128::from);
                found.ok_or_else(|| {
                    format!("the value at +{:#x} lies outside the snapshot", f.offset)
                })
            };
            let len = bytes.len() as u64;
            let value = read(&claim.field)?;
            let (expected, what) = match &claim.equals {
                Relation::SnapshotLength => (i128::from(len), "the snapshot's length".to_owned()),
                Relation::BytesAfter { from } => {
                    let rest = len.checked_sub(*from);
                    let rest =
                        rest.ok_or_else(|| format!("+{from:#x} lies outside the snapshot"))?;
                    (
                        i128::from(rest),
                        format!("the number of bytes after +{from:#x}"),
                    )
                }
                Relation::Sum { fields, plus } => {
                    let mut sum = i128::from(*plus);
                    for field in fields {
                        sum += read(field)?;
                    }
                    (sum, "the sum".to_owned())
                }
            };
            if value == expected {
                Ok(())
            } else {
                Err(format!(
                    "the value at +{:#x} is {value}, but {what} is {expected}",
                    claim.field.offset
                ))
            }
        }))
    }
}

pub struct TaggedRecordsChecker;

impl<'e> Checker<'e> for TaggedRecordsChecker {
    const ID: &'static str = "tagged_records";
    const VERSION: u32 = 1;
    type Claim = ledger_core::TaggedRecords;
    type Evidence = &'e [u8];

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<&'e [u8]>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        Ok(replay(evidence, deadline, |bytes| {
            let len = bytes.len() as u64;
            let head = claim.size_len + claim.tag_len;
            let (mut at, mut seen) = (claim.start, 0u64);
            // Each record moves `at` forward by at least its head, so the walk ends.
            while claim.count.map_or(at != len, |count| seen < count) {
                let past =
                    || format!("record {seen} at +{at:#x} runs past the end of the snapshot");
                let size = slice(bytes, at, claim.size_len)
                    .map(uint)
                    .ok_or_else(past)?;
                let tag = slice(bytes, at + claim.size_len, claim.tag_len)
                    .map(uint)
                    .ok_or_else(past)?;
                if !claim.tags.is_empty() && !claim.tags.contains(&tag) {
                    return Err(format!(
                        "record {seen} at +{at:#x} has tag {tag}, which is not a claimed tag"
                    ));
                }
                let left = len - at - head;
                if size > left {
                    return Err(format!(
                        "record {seen} at +{at:#x} claims {size} bytes of value, but {left} remain"
                    ));
                }
                at += head + size;
                seen += 1;
            }
            Ok(())
        }))
    }
}

pub struct StringTableChecker;

impl<'e> Checker<'e> for StringTableChecker {
    const ID: &'static str = "string_table";
    const VERSION: u32 = 1;
    type Claim = ledger_core::StringTable;
    type Evidence = &'e [u8];

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<&'e [u8]>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        Ok(replay(evidence, deadline, |bytes| {
            let rest = (bytes.len() as u64).saturating_sub(claim.start);
            let region = slice(bytes, claim.start, claim.len.unwrap_or(rest))
                .ok_or("the region lies outside the snapshot")?;
            let Some((&0, strings)) = region.split_last() else {
                return Err("the region does not end with a NUL".into());
            };
            let mut found = 0u64;
            for (index, text) in strings.split(|b| *b == 0).enumerate() {
                if !text.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                    return Err(format!("string {index} is not printable text"));
                }
                if (text.len() as u64) < claim.min_chars {
                    return Err(format!(
                        "string {index} has {} characters, fewer than {}",
                        text.len(),
                        claim.min_chars
                    ));
                }
                found += 1;
            }
            if found == claim.count {
                Ok(())
            } else {
                Err(format!(
                    "the region holds {found} strings, not {}",
                    claim.count
                ))
            }
        }))
    }
}

pub struct ResponseHeaderChecker;

impl Checker<'_> for ResponseHeaderChecker {
    const ID: &'static str = "response_header";
    const VERSION: u32 = 1;
    type Claim = ledger_core::ResponseHeader;
    type Evidence = HttpExchange;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<HttpExchange>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        let value = jsonschema::validator_for(&claim.value)
            .map_err(|e| CheckError::InvalidClaim(e.to_string()))?;
        Ok(replay(evidence, deadline, |exchange| {
            let headers = exchange.response.as_ref().map_or(&[][..], |r| &r.headers);
            let mut lines = (headers.iter()).filter(|h| h.name.eq_ignore_ascii_case(&claim.header));
            let mut sent = false;
            // A header can be sent several times; one line that matches is enough.
            let matched = lines.any(|h| {
                sent = true;
                value.is_valid(&serde_json::Value::String(h.value.clone()))
            });
            // The value can be a cookie or a token, so the counterexample does not quote it.
            match (matched, sent) {
                (true, _) => Ok(()),
                (false, true) => Err(format!(
                    "header `{}` is sent, but its value does not match the schema",
                    claim.header
                )),
                (false, false) => Err(format!("header `{}` missing", claim.header)),
            }
        }))
    }
}

pub struct FormatChecker;

impl<'e> Checker<'e> for FormatChecker {
    const ID: &'static str = "format";
    const VERSION: u32 = 1;
    type Claim = ledger_core::Format;
    type Evidence = &'e [u8];

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<&'e [u8]>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        let spec =
            ledger_core::format::Spec::parse(&claim.spec).map_err(CheckError::InvalidClaim)?;
        let too_big = AtomicBool::new(false);
        let verdict = replay(evidence, deadline, |bytes| {
            match format::Tree::read(&spec, bytes, claim.exact) {
                Ok(_) => Ok(()),
                Err(format::Failure::Wrong(detail)) => Err(detail),
                // Nothing is known about a file that was not read to its end: it neither
                // refutes the claim nor counts towards it.
                Err(format::Failure::TooBig) => {
                    too_big.store(true, Ordering::Relaxed);
                    Ok(())
                }
            }
        });
        Ok(match verdict {
            Verdict::Held { .. } if too_big.load(Ordering::Relaxed) => Verdict::Inconclusive {
                reason: format!(
                    "a file holds more than {} values under this description and was not read to its end",
                    format::MAX_VALUES
                ),
            },
            verdict => verdict,
        })
    }
}

pub struct CallEdgeChecker;

/// What one analysis says about a claimed call.
enum Edge {
    Calls,
    /// The caller jumps to the callee and nothing calls the callee: a tail call, or a
    /// jump inside one function that the analysis split in two.
    Jumps,
    /// Neither, with what the caller does call.
    Neither(String),
}

fn refers(f: &Function, wanted: &FunctionRef) -> bool {
    match wanted {
        FunctionRef::Address(at) => f.address == *at,
        FunctionRef::Name(name) => f.name == *name,
    }
}

fn call_edge(claim: &ledger_core::CallEdge, facts: &BinaryFacts) -> Edge {
    let functions = facts.functions.iter();
    let Some(caller) = functions.clone().find(|f| refers(f, &claim.caller)) else {
        return Edge::Neither(format!("{} is not in the recovered code", claim.caller));
    };
    // A name can stand for a recovered function or for an imported symbol.
    let mut targets: Vec<u64> = (functions.clone().filter(|f| refers(f, &claim.callee)))
        .map(|f| f.address)
        .collect();
    match &claim.callee {
        FunctionRef::Address(at) => targets.push(*at),
        FunctionRef::Name(name) => {
            let imported = facts.imports.iter().filter(|(_, import)| *import == name);
            targets.extend(imported.map(|(at, _)| *at));
        }
    }
    if targets.is_empty() {
        return Edge::Neither(format!(
            "{} is neither a recovered function nor an import that is called",
            claim.callee
        ));
    }
    if caller.calls.iter().any(|to| targets.contains(to)) {
        return Edge::Calls;
    }
    if caller.jumps.iter().any(|to| targets.contains(to)) {
        return Edge::Jumps;
    }
    let name_of = |to: &u64| {
        let function = || functions.clone().find(|f| f.address == *to);
        let name = (facts.imports.get(to).cloned()).or_else(|| function().map(|f| f.name.clone()));
        name.unwrap_or_else(|| format!("{to:#x}"))
    };
    let calls: Vec<String> = caller.calls.iter().map(name_of).collect();
    let made = if calls.is_empty() {
        String::from("it makes no direct calls")
    } else {
        format!(
            "its {} direct calls go to: {}",
            calls.len(),
            calls.join(", ")
        )
    };
    Edge::Neither(format!(
        "`{}` at {:#x} does not call {} directly; {made}",
        caller.name, caller.address, claim.callee
    ))
}

impl Checker<'_> for CallEdgeChecker {
    const ID: &'static str = "call_edge";
    const VERSION: u32 = 2;
    type Claim = ledger_core::CallEdge;
    type Evidence = BinaryFacts;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<BinaryFacts>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        // An analysis that did not recover the caller does not know what it calls, so it
        // cannot refute the claim: tools miss functions that are there.
        let recovered =
            |facts: &BinaryFacts| facts.functions.iter().any(|f| refers(f, &claim.caller));
        if let Some(blind) = evidence.iter().find(|it| !recovered(&it.data)) {
            return Err(CheckError::NotApplicable(
                blind.id.clone(),
                format!("an analysis that did not recover {}", claim.caller),
            ));
        }
        let verdict = replay(evidence, deadline, |facts| match call_edge(claim, facts) {
            Edge::Neither(detail) => Err(detail),
            Edge::Calls | Edge::Jumps => Ok(()),
        });
        // A jump is not a counterexample, and it is not a call either.
        let unclear = |facts: &BinaryFacts| matches!(call_edge(claim, facts), Edge::Jumps);
        if matches!(verdict, Verdict::Held { .. }) && evidence.iter().any(|it| unclear(&it.data)) {
            return Ok(Verdict::Inconclusive {
                reason: format!(
                    "{} jumps to {}, which nothing calls: a tail call, or a jump inside one function that the analysis split in two. The export cannot tell which",
                    claim.caller, claim.callee
                ),
            });
        }
        Ok(verdict)
    }
}

pub struct TechnologyChecker;

impl Checker<'_> for TechnologyChecker {
    const ID: &'static str = "uses_technology";
    const VERSION: u32 = 1;
    type Claim = ledger_core::UsesTechnology;
    type Evidence = TechnologyFacts;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<TechnologyFacts>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        let (name, host) = (&claim.technology, &claim.host);
        // Facts with no answer from the host never read its responses, so they cannot refute the claim.
        if let Some(blind) = evidence.iter().find(|it| read_on(&it.data, host).is_none()) {
            return Err(CheckError::NotApplicable(
                blind.id.clone(),
                format!("facts that hold nothing for `{host}`"),
            ));
        }
        Ok(replay(evidence, deadline, |facts| {
            let found = read_on(facts, host).into_iter().flatten();
            let named = found.clone().find(|(n, _)| n.eq_ignore_ascii_case(name));
            match (named, &claim.version) {
                (Some((_, t)), Some(version)) if !t.versions.contains(version) => {
                    let read: Vec<&str> = t.versions.iter().map(String::as_str).collect();
                    let read = match read.as_slice() {
                        [] => String::from("no version"),
                        read => format!("version {}", read.join(", ")),
                    };
                    Err(format!(
                        "the rules read {name} on `{host}` with {read}, not {version}"
                    ))
                }
                (Some(_), _) => Ok(()),
                (None, _) => {
                    let all: Vec<String> = found.map(|(n, t)| t.named(n)).collect();
                    let all = if all.is_empty() {
                        String::from("nothing they know")
                    } else {
                        all.join(", ")
                    };
                    Err(format!(
                        "the rules read no {name} on `{host}`; they read: {all}"
                    ))
                }
            }
        }))
    }
}

/// What the facts hold for `host`, if it answered in their session.
fn read_on<'f>(
    facts: &'f TechnologyFacts,
    host: &str,
) -> Option<&'f BTreeMap<String, ledger_core::Technology>> {
    let mut hosts = facts.hosts.iter();
    hosts
        .find(|(h, _)| h.eq_ignore_ascii_case(host))
        .map(|(_, found)| found)
}

/// Checks a `names_endpoint` claim on the calls a search found in a script's code.
pub struct NamesEndpointChecker {
    /// The scripts the sessions given with the facts loaded from the claim's address,
    /// by their source.
    pub loaded: BTreeSet<EvidenceId>,
}

/// What one search found for a claimed endpoint.
enum Reading {
    Found,
    /// The code names the path but not what the claim states besides it.
    Unclear(String),
    Missing(String),
}

/// Most addresses a refutation lists as the nearest the code does name.
const NEAREST: usize = 3;

/// Whether a segment of a claimed path is a parameter, `{name}`, which stands for any.
fn is_parameter(segment: &str) -> bool {
    segment.starts_with('{') && segment.ends_with('}')
}

fn reading(claim: &NamesEndpoint, facts: &CodeFacts) -> Reading {
    let Some((method, host, path)) = claim.parts() else {
        return Reading::Missing(format!("`{}` is not an endpoint", claim.endpoint));
    };
    let mut named = named_in(facts, &claim.script);
    let segment = |code: &str, claimed: &str| is_parameter(claimed) || fits(code, claimed);
    let host_of = |n: &Named| match (host, &n.host) {
        (None, _) => Some(true),
        (Some(h), Some(c)) => Some(fits(&c.to_ascii_lowercase(), &h.to_ascii_lowercase())),
        (Some(_), None) => None,
    };
    let method_of = |n: &Named| match (method, n.method) {
        (None, _) => Some(true),
        (Some(m), Some(c)) => Some(m.eq_ignore_ascii_case(c)),
        (Some(_), None) => None,
    };
    let mut unclear = None;
    for n in named.iter().filter(|n| same_shape(&n.path, path, segment)) {
        match (host_of(n), method_of(n)) {
            (Some(true), Some(true)) => return Reading::Found,
            (Some(false), _) | (_, Some(false)) => {}
            (host, _) if unclear.is_none() => {
                unclear = Some((n, if host.is_none() { "host" } else { "method" }));
            }
            _ => {}
        }
    }
    if let Some((n, what)) = unclear {
        let at = n
            .calls
            .first()
            .map_or_else(String::new, |c| format!(" at {}", c.at()));
        return Reading::Unclear(format!(
            "the code names `{}`{at}, which states no {what}: claim it without one",
            n.shown()
        ));
    }
    if named.is_empty() {
        return Reading::Missing(format!(
            "the search found {} calls in this code and none to an address it writes out",
            facts.found()
        ));
    }
    // The nearest share the claim's host, then the most leading segments of its path,
    // then its number of segments.
    named.sort_by_key(|n| {
        let leading = (n.path.split('/').zip(path.split('/')))
            .take_while(|(code, claimed)| segment(code, claimed))
            .count();
        let long = n.path.split('/').count() == path.split('/').count();
        std::cmp::Reverse((host_of(n) == Some(true), leading, long))
    });
    let nearest: Vec<String> = (named.iter().take(NEAREST))
        .map(|n| {
            let at = n
                .calls
                .first()
                .map_or_else(String::new, |c| format!(" at {}", c.at()));
            format!("`{}`{at}", n.shown())
        })
        .collect();
    Reading::Missing(format!(
        "the code names no call to `{}`; nearest: {}",
        claim.endpoint,
        nearest.join(", ")
    ))
}

impl Checker<'_> for NamesEndpointChecker {
    const ID: &'static str = "names_endpoint";
    const VERSION: u32 = 1;
    type Claim = NamesEndpoint;
    type Evidence = CodeFacts;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<CodeFacts>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        // Facts of another script, or of one no session says was at this address, are not about the claim.
        if let Some(other) = evidence
            .iter()
            .find(|it| !self.loaded.contains(it.data.script()))
        {
            return Err(CheckError::NotApplicable(
                other.id.clone(),
                format!(
                    "facts of a script that no session given with them loaded from `{}`",
                    claim.script
                ),
            ));
        }
        let verdict = replay(evidence, deadline, |facts| match reading(claim, facts) {
            Reading::Missing(detail) => Err(detail),
            Reading::Found | Reading::Unclear(_) => Ok(()),
        });
        let unclear = |facts: &CodeFacts| match reading(claim, facts) {
            Reading::Unclear(reason) => Some(reason),
            _ => None,
        };
        if matches!(verdict, Verdict::Held { .. })
            && let Some(reason) = evidence.iter().find_map(|it| unclear(&it.data))
        {
            return Ok(Verdict::Inconclusive { reason });
        }
        Ok(verdict)
    }
}

/// One request about a `sent_from` claim's endpoint, as a session recorded it.
pub struct Request<'e> {
    pub session: &'e Session,
    pub sent: &'e Sent,
}

/// Checks a `sent_from` claim on the stacks sessions recorded for its endpoint's requests.
pub struct SentFromChecker<'e> {
    /// The scripts' sources given with the claim, by id.
    pub sources: BTreeMap<EvidenceId, &'e str>,
    /// The tree recovered from each script given with the claim, by the script's id.
    pub trees: BTreeMap<EvidenceId, SourceTree>,
}

/// Calls of a refuted request's stack the counterexample shows, innermost first.
const INNERMOST: usize = 3;
/// Characters of a call's script address and of its function's name that it shows.
const SHOWN_ADDRESS: usize = 80;
const SHOWN_FUNCTION: usize = 40;

/// Where each call the claim is about was placed, by its script and position.
type Placed<'e> = BTreeMap<(&'e EvidenceId, u32, u32), Place<'e>>;

/// Whether a call is in the claim's script.
fn in_script(claim: &SentFrom, frame: &Frame) -> bool {
    frame.script.as_str().split(['?', '#']).next() == Some(claim.script.as_str())
}

/// Whether a call is in the claim's script and, where it names one, its function.
fn in_function(claim: &SentFrom, frame: &Frame) -> bool {
    in_script(claim, frame) && (claim.function.as_ref()).is_none_or(|name| frame.function == *name)
}

impl SentFromChecker<'_> {
    /// Places once each call in the script of a claim that names a module, by the script
    /// the session parsed from its address. A call that needs a source or a tree that
    /// was not given makes the claim uncheckable, not refuted.
    fn place<'a>(
        &'a self,
        claim: &SentFrom,
        evidence: &'a [Item<Request<'a>>],
    ) -> Result<Placed<'a>, CheckError> {
        let mut placed = Placed::new();
        if claim.module.is_none() {
            return Ok(placed);
        }
        for request in evidence.iter().map(|item| &item.data) {
            for frame in request.sent.stack.iter().filter(|f| in_script(claim, f)) {
                let [script] = request.session.sources_at(&frame.script)[..] else {
                    continue;
                };
                let key = (script, frame.line.get(), frame.column.get());
                if placed.contains_key(&key) {
                    continue;
                }
                let source = |id: &EvidenceId| self.sources.get(id).copied();
                let place = request
                    .session
                    .place(frame, source, |id| self.trees.get(id));
                match place {
                    Place::NoSource(script) => {
                        return Err(CheckError::ScriptMissing(script.clone()));
                    }
                    Place::NoTree(script, _) => {
                        return Err(CheckError::TreeMissing(script.clone()));
                    }
                    place => placed.insert(key, place),
                };
            }
        }
        Ok(placed)
    }
}

/// Where a call was placed, if it was: only a call whose address names one script is.
fn placed_at<'p>(
    frame: &Frame,
    request: &Request<'p>,
    placed: &'p Placed<'p>,
) -> Option<&'p Place<'p>> {
    let [script] = request.session.sources_at(&frame.script)[..] else {
        return None;
    };
    placed.get(&(script, frame.line.get(), frame.column.get()))
}

/// A call as a counterexample shows it: its function, where it is, and its module once placed.
fn call(frame: &Frame, request: &Request<'_>, placed: &Placed<'_>) -> String {
    let address = frame
        .script
        .as_str()
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    let address =
        (address.char_indices().nth(SHOWN_ADDRESS)).map_or(address, |(at, _)| &address[..at]);
    let function = match frame.function.as_str() {
        "" => "(top level)".to_owned(),
        name => {
            let name = name.chars().take(SHOWN_FUNCTION);
            let name: String = name.map(|c| if c.is_control() { ' ' } else { c }).collect();
            format!("`{name}`")
        }
    };
    let module = match placed_at(frame, request, placed) {
        Some(Place::Module(_, _, path)) => format!(" in {}", path.as_str()),
        Some(Place::NoModule(..)) => " in no module".to_owned(),
        _ => String::new(),
    };
    let (line, column) = (frame.line, frame.column);
    format!("{function} at {address}:{line}:{column}{module}")
}

/// What one request shows about a `sent_from` claim.
fn sent_reading(claim: &SentFrom, request: &Request<'_>, placed: &Placed<'_>) -> Reading {
    let stack = &request.sent.stack;
    if stack.is_empty() {
        return Reading::Missing(
            "the browser sent it for the page itself, as it sends the page, a tag in it or a redirect: no call is on its stack".into(),
        );
    }
    let mut unclear = None;
    for frame in stack.iter().filter(|f| in_function(claim, f)) {
        let Some(module) = &claim.module else {
            return Reading::Found;
        };
        let place = placed_at(frame, request, placed);
        match place {
            Some(Place::Module(_, _, path)) if path.as_str() == module => return Reading::Found,
            Some(Place::Module(..) | Place::NoModule(..)) => {}
            _ => {
                unclear.get_or_insert((frame, place));
            }
        }
    }
    if let Some((frame, place)) = unclear {
        let why = match place {
            Some(Place::InPage) => {
                "it is at a page's address, and the browser counts the lines of a script written inside a page in the page"
            }
            Some(Place::OffSource(_)) => "its line and column are not in the script",
            _ => "the session holds no script, or several, from its address",
        };
        return Reading::Unclear(format!(
            "the call {} could not be placed in a module: {why}",
            call(frame, request, placed)
        ));
    }
    let innermost: Vec<String> = (stack.iter().take(INNERMOST))
        .map(|frame| call(frame, request, placed))
        .collect();
    let more = match stack.len().saturating_sub(INNERMOST) {
        0 => String::new(),
        n => format!(" and {n} further out"),
    };
    Reading::Missing(format!(
        "no call on its stack is where the claim says; innermost: {}{more}",
        innermost.join(", ")
    ))
}

/// Why a `sent_from` claim is not checked when every request given is of a session that
/// records no call stacks.
const NO_STACKS: &str = "the sessions of these captures record no call stacks, as a capture through a proxy does; only a browser capture shows what sent a request";

impl<'e> Checker<'e> for SentFromChecker<'e> {
    const ID: &'static str = "sent_from";
    const VERSION: u32 = 2;
    type Claim = SentFrom;
    type Evidence = Request<'e>;

    fn check(
        &self,
        claim: &SentFrom,
        evidence: &[Item<Request<'e>>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        // A request of a session that records no stacks is evidence neither way: it is
        // not held on, and its empty stack is not the page's own request.
        let recorded: Vec<Item<Request<'e>>> = (evidence.iter())
            .filter(|item| !item.data.session.header().no_stacks)
            .map(|item| Item {
                id: item.id.clone(),
                size: item.size,
                data: Request {
                    session: item.data.session,
                    sent: item.data.sent,
                },
            })
            .collect();
        if recorded.is_empty() && !evidence.is_empty() {
            return Ok(Verdict::Inconclusive {
                reason: NO_STACKS.into(),
            });
        }
        let evidence = &recorded[..];
        let placed = self.place(claim, evidence)?;
        let verdict = replay(evidence, deadline, |request| {
            match sent_reading(claim, request, &placed) {
                Reading::Missing(detail) => Err(detail),
                Reading::Found | Reading::Unclear(_) => Ok(()),
            }
        });
        let unclear = |request: &Request<'_>| match sent_reading(claim, request, &placed) {
            Reading::Unclear(reason) => Some(reason),
            _ => None,
        };
        if matches!(verdict, Verdict::Held { .. })
            && let Some(reason) = evidence.iter().find_map(|it| unclear(&it.data))
        {
            return Ok(Verdict::Inconclusive { reason });
        }
        Ok(verdict)
    }
}

/// Checks a `flows_from` claim on sessions, each walked in the order it sent its requests.
pub struct FlowsFromChecker;

/// The first characters of an id, as agents are shown it.
fn short(id: &EvidenceId) -> &str {
    id.as_str().get(..12).unwrap_or(id.as_str())
}

/// Why `sent`, a value a request sends, does not hold the newest of the values the
/// source gave earlier in its session (`given`, oldest first). Lengths only: values are
/// keys and tokens.
fn came_from(claim: &FlowsFrom, sent: &str, given: &[(&EvidenceId, String)]) -> Result<(), String> {
    let (place, from) = (&claim.place, &claim.source_place);
    let len = sent.len();
    let Some((newest, value)) = given.last() else {
        return Err(format!(
            "it sends {len} bytes at `{place}`, and no earlier `{}` response in its session gave a value at `{from}`",
            claim.source
        ));
    };
    let (newest, got) = (short(newest), value.len());
    if got < MIN_VALUE {
        return Err(format!(
            "the newest earlier `{}` response, evidence {newest}, gave {got} bytes at `{from}`: under {MIN_VALUE} bytes, a value matches by chance",
            claim.source
        ));
    }
    if sent.contains(value.as_str()) {
        return Ok(());
    }
    let mut detail = format!(
        "it sends {len} bytes at `{place}`, which do not hold the {got} bytes the newest earlier `{}` response, evidence {newest}, gave at `{from}`",
        claim.source
    );
    let older = (given.iter().rev().skip(1))
        .find(|(_, v)| v.len() >= MIN_VALUE && sent.contains(v.as_str()));
    if let Some((older, _)) = older {
        let older = short(older);
        let _ = write!(
            detail,
            "; they hold what an older one gave, evidence {older}, so the value was replaced"
        );
    }
    Err(detail)
}

impl<'e> Checker<'e> for FlowsFromChecker {
    const ID: &'static str = "flows_from";
    const VERSION: u32 = 1;
    type Claim = FlowsFrom;
    /// One session: the exchanges given that it names, in the order it sent them.
    type Evidence = Vec<(&'e EvidenceId, &'e HttpExchange)>;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<Self::Evidence>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        let invalid = |why: &str| CheckError::InvalidClaim(why.into());
        let [(endpoint, every), (source, answered)] = flow_scopes(claim);
        let (endpoint, source) = (Endpoint::parse(endpoint), Endpoint::parse(source));
        let (endpoint, source) = (endpoint.map_err(invalid)?, source.map_err(invalid)?);
        let place = flow::Place::request(&claim.place).map_err(invalid)?;
        let gave = flow::Place::response(&claim.source_place).map_err(invalid)?;
        let Some(first) = evidence.first() else {
            return Ok(Verdict::Inconclusive {
                reason: "no session was given".into(),
            });
        };
        let (mut carried, mut skipped, mut disagree) = (0_u64, 0_u64, 0_u64);
        let (mut wrong, mut late) = (None, false);
        'sessions: for session in evidence {
            let mut earlier: Vec<(&EvidenceId, String)> = Vec::new();
            for &(id, exchange) in &session.data {
                if Instant::now() >= deadline {
                    late = true;
                    break 'sessions;
                }
                // A request is judged before its own response can give anything.
                if not_about(&endpoint, &every, exchange).is_none() {
                    match place.in_request(&exchange.request) {
                        None => skipped += 1,
                        Some(sent) => {
                            carried += 1;
                            if let Err(detail) = came_from(claim, &sent, &earlier) {
                                disagree += 1;
                                wrong.get_or_insert((id, detail));
                            }
                        }
                    }
                }
                let response = exchange.response.as_ref();
                if not_about(&source, &answered, exchange).is_none()
                    && let Some(value) = response.and_then(|r| gave.in_response(r))
                {
                    earlier.push((id, value));
                }
            }
        }
        if let Some((id, mut detail)) = wrong {
            if let Some((cut, _)) = detail.char_indices().nth(MAX_DETAIL) {
                detail.truncate(cut);
                detail.push('…');
            }
            if disagree > 1 {
                detail = format!(
                    "{detail} ({disagree} of {carried} requests disagree; this is the first)"
                );
            }
            let evidence = id.clone();
            return Ok(Verdict::Refuted {
                counterexample: Counterexample { evidence, detail },
            });
        }
        if late {
            return Ok(Verdict::Inconclusive {
                reason: "time limit reached before every session was walked".into(),
            });
        }
        match (NonZeroU64::new(carried), skipped) {
            (Some(runs), skipped) => Ok(Verdict::Held {
                runs,
                skipped: NonZeroU64::new(skipped),
            }),
            (None, 0) => Err(CheckError::NotApplicable(
                first.id.clone(),
                format!(
                    "a session in which no request given is about `{}`",
                    claim.endpoint
                ),
            )),
            (None, skipped) => Ok(Verdict::Inconclusive {
                reason: format!(
                    "none of the {skipped} requests given about `{}` sends a value at `{}`",
                    claim.endpoint, claim.place
                ),
            }),
        }
    }
}

/// The longest GraphQL document read, in bytes. What a client sends is a few kilobytes.
pub const MAX_DOCUMENT: usize = 256 << 10;

pub struct GraphqlOperationChecker;

impl Checker<'_> for GraphqlOperationChecker {
    const ID: &'static str = "graphql_operation";
    const VERSION: u32 = 1;
    type Claim = ledger_core::GraphqlOperation;
    type Evidence = HttpExchange;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<HttpExchange>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        let unread = AtomicBool::new(false);
        let verdict = replay(evidence, deadline, |exchange| {
            // A document that is not read neither refutes the claim nor counts towards it.
            operation_holds(claim, &exchange.request).unwrap_or_else(|| {
                unread.store(true, Ordering::Relaxed);
                Ok(())
            })
        });
        Ok(match verdict {
            Verdict::Held { .. } if unread.load(Ordering::Relaxed) => Verdict::Inconclusive {
                reason: format!(
                    "a document is over {MAX_DOCUMENT} bytes, nests deeper than the parser reads, or has a block string with whitespace the parser cannot read, and was not read"
                ),
            },
            verdict => verdict,
        })
    }
}

/// Whether the document a request carries gives the claim's operation its type and
/// root fields, and if not, what it shows. `None` for a document that is not read.
fn operation_holds(
    claim: &ledger_core::GraphqlOperation,
    request: &HttpRequest,
) -> Option<Result<(), String>> {
    // Only a request that carries a document is about the claim.
    let document = traffic::graphql(request).1.unwrap_or_default();
    // graphql-parser 0.4.1 panics on a block string whose indent holds whitespace
    // outside ASCII: it slices the line inside the character.
    let unsafe_block = document.contains("\"\"\"")
        && (document.chars()).any(|c| c.is_whitespace() && !c.is_ascii());
    if document.len() > MAX_DOCUMENT || unsafe_block {
        return None;
    }
    let parsed = match parse_document(&document)? {
        Ok(parsed) => parsed,
        Err(detail) => return Some(Err(detail)),
    };
    Some(operation_reads(claim, &parsed))
}

/// A captured document parsed, or why it does not parse. `None` for one that is not
/// read: past the parser's 50 nested brackets, where it stops rather than overflow the
/// stack, or one it panics on, as graphql-parser 0.4.1 was found to on one input.
fn parse_document(document: &str) -> Option<Result<query::Document<'_, &str>, String>> {
    match std::panic::catch_unwind(|| graphql_parser::parse_query::<&str>(document)) {
        Err(_) => None,
        Ok(Ok(parsed)) => Some(Ok(parsed)),
        Ok(Err(e)) if e.to_string().contains("Recursion limit exceeded") => None,
        // The first line says where; the rest can quote the document.
        Ok(Err(e)) => {
            let e = e.to_string();
            let at = e.lines().next().unwrap_or_default();
            let at = at.trim_start_matches("query parse error: ");
            Some(Err(format!("the document does not parse: {at}")))
        }
    }
}

/// What a parsed document says of the claim's operation, against the claim.
fn operation_reads<'d>(
    claim: &ledger_core::GraphqlOperation,
    document: &'d query::Document<'d, &'d str>,
) -> Result<(), String> {
    use query::{Definition, OperationDefinition as Op};
    let operations = (document.definitions.iter()).filter_map(|definition| match definition {
        Definition::Operation(Op::Query(q)) => {
            Some((OperationType::Query, q.name, &q.selection_set))
        }
        Definition::Operation(Op::Mutation(m)) => {
            Some((OperationType::Mutation, m.name, &m.selection_set))
        }
        Definition::Operation(Op::Subscription(s)) => {
            Some((OperationType::Subscription, s.name, &s.selection_set))
        }
        Definition::Operation(Op::SelectionSet(s)) => Some((OperationType::Query, None, s)),
        Definition::Fragment(_) => None,
    });
    let operations: Vec<_> = operations.collect();
    let Some((kind, _, selected)) =
        (operations.iter()).find(|(_, name, _)| *name == Some(claim.operation.as_str()))
    else {
        let held: Vec<String> = (operations.iter())
            .map(|(_, name, _)| name.map_or_else(|| "an unnamed one".into(), |n| format!("`{n}`")))
            .collect();
        return Err(format!(
            "the document holds no operation `{}`, only {}",
            claim.operation,
            held.join(", ")
        ));
    };
    if *kind != claim.operation_type {
        return Err(format!("`{}` is a {}", claim.operation, kind.word()));
    }
    let fields = root_fields(document, selected)?;
    if fields
        .iter()
        .copied()
        .ne(claim.fields.iter().map(String::as_str))
    {
        let fields: Vec<String> = fields.iter().map(|f| format!("`{f}`")).collect();
        return Err(format!(
            "`{}` selects {} at the root",
            claim.operation,
            fields.join(", ")
        ));
    }
    Ok(())
}

/// The names of the fields a selection set selects at its own level, through inline
/// fragments and the fragments it spreads, each spread once.
fn root_fields<'d>(
    document: &'d query::Document<'d, &'d str>,
    selected: &'d query::SelectionSet<'d, &'d str>,
) -> Result<BTreeSet<&'d str>, String> {
    let fragments: BTreeMap<&str, &query::SelectionSet<'_, &str>> = (document.definitions.iter())
        .filter_map(|definition| match definition {
            query::Definition::Fragment(f) => Some((f.name, &f.selection_set)),
            query::Definition::Operation(_) => None,
        })
        .collect();
    let (mut fields, mut spread, mut sets) = (BTreeSet::new(), BTreeSet::new(), vec![selected]);
    while let Some(set) = sets.pop() {
        for item in &set.items {
            match item {
                query::Selection::Field(field) => {
                    fields.insert(field.name);
                }
                query::Selection::InlineFragment(inline) => sets.push(&inline.selection_set),
                query::Selection::FragmentSpread(s) if spread.insert(s.fragment_name) => {
                    let fragment = fragments.get(s.fragment_name).ok_or_else(|| {
                        format!(
                            "the document spreads fragment `{}`, which it does not define",
                            s.fragment_name
                        )
                    })?;
                    sets.push(fragment);
                }
                query::Selection::FragmentSpread(_) => {}
            }
        }
    }
    Ok(fields)
}

/// Checks a `module_interface` claim on what a tool read in a WebAssembly module.
pub struct ModuleInterfaceChecker {
    /// The modules the sessions given with the facts compiled from the claim's
    /// address, by their bytes.
    pub loaded: BTreeSet<EvidenceId>,
}

/// One import or export as the facts hold it.
struct Entry<'f> {
    from: Option<&'f str>,
    name: &'f str,
    item: module_facts::Item,
    signature: &'f str,
}

impl Entry<'_> {
    fn shown(&self) -> String {
        let named = match self.from {
            Some(from) => format!("`{}` from `{from}`", self.name),
            None => format!("`{}`", self.name),
        };
        format!("{named}, a {} `{}`", self.item.keyword(), self.signature)
    }
}

fn entries(facts: &ModuleFacts, direction: Way) -> Vec<Entry<'_>> {
    match direction {
        Way::Import => (facts.imports.iter())
            .map(|i| Entry {
                from: Some(&i.module),
                name: &i.name,
                item: i.item,
                signature: &i.signature,
            })
            .collect(),
        Way::Export => (facts.exports.iter())
            .map(|e| Entry {
                from: None,
                name: &e.name,
                item: e.item,
                signature: &e.signature,
            })
            .collect(),
    }
}

/// Whether the module the facts were read from has what the claim names; if not, what
/// it has instead, nearest first.
fn interface(claim: &ModuleInterface, facts: &ModuleFacts) -> Result<(), String> {
    let all = entries(facts, claim.direction);
    let way = match claim.direction {
        Way::Import => "imports",
        Way::Export => "exports",
    };
    let named: Vec<&Entry<'_>> = (all.iter())
        .filter(|e| e.name == claim.name && e.from == claim.from.as_deref())
        .collect();
    let fits = |e: &Entry<'_>| {
        e.item == claim.item
            && (claim.signature.as_deref()).is_none_or(|s| canonical(s) == canonical(e.signature))
    };
    if named.iter().any(|e| fits(e)) {
        return Ok(());
    }
    if let Some(found) = named.first() {
        let not = match &claim.signature {
            Some(signature) if found.item == claim.item => format!("`{signature}`"),
            _ => format!("a {}", claim.item.keyword()),
        };
        return Err(format!("the module {way} {}, not {not}", found.shown()));
    }
    // The nearest share the claim's name but for case, hold it or are held in it,
    // then start as it does, then are as long.
    let lower = |text: &str| text.to_lowercase();
    let claimed = lower(&claim.name);
    let mut near: Vec<&Entry<'_>> = all.iter().collect();
    near.sort_by_cached_key(|e| {
        let name = lower(e.name);
        let same = name == claimed;
        let held = name.contains(&claimed) || claimed.contains(&name);
        let prefix = (name.chars().zip(claimed.chars()))
            .take_while(|(a, b)| a == b)
            .count();
        let apart = name.len().abs_diff(claimed.len());
        (std::cmp::Reverse((same, held, prefix)), apart)
    });
    let nearest: Vec<String> = near.iter().take(NEAREST).map(|e| e.shown()).collect();
    let nearest = match nearest.as_slice() {
        [] => format!("it {way} nothing"),
        nearest => format!("nearest: {}", nearest.join("; ")),
    };
    let from = (claim.from.as_deref()).map_or_else(String::new, |f| format!(" from `{f}`"));
    Err(format!(
        "the module {way} no `{}`{from}; {nearest}",
        claim.name
    ))
}

impl Checker<'_> for ModuleInterfaceChecker {
    const ID: &'static str = "module_interface";
    const VERSION: u32 = 1;
    type Claim = ModuleInterface;
    type Evidence = ModuleFacts;

    fn check(
        &self,
        claim: &Self::Claim,
        evidence: &[Item<ModuleFacts>],
        deadline: Instant,
    ) -> Result<Verdict, CheckError> {
        // Facts of another module, or of one no session says was at this address, are not about the claim.
        if let Some(other) = evidence
            .iter()
            .find(|it| !self.loaded.contains(&it.data.module))
        {
            return Err(CheckError::NotApplicable(
                other.id.clone(),
                format!(
                    "facts of a module that no session given with them loaded from `{}`",
                    claim.module
                ),
            ));
        }
        Ok(replay(evidence, deadline, |facts| interface(claim, facts)))
    }
}

/// Checks a `module_interface` claim on the module facts given with it, against the
/// modules the sessions given with them compiled from the claim's address.
fn check_module_interface(
    id: &ClaimId,
    claim: &ModuleInterface,
    evidence: &[Raw<'_>],
    limit: Duration,
) -> Result<Verdict, CheckError> {
    let (sessions, facts): (Vec<Raw<'_>>, Vec<Raw<'_>>) =
        (evidence.iter().cloned()).partition(|(_, kind, _)| *kind == EvidenceKind::Session);
    let mut loaded = BTreeSet::new();
    for (session, _, bytes) in &sessions {
        let record =
            Session::read(bytes).map_err(|why| CheckError::Malformed(session.clone(), why))?;
        let at = |address: &str| address.split(['?', '#']).next() == Some(claim.module.as_str());
        let modules = record.modules().iter().filter(|m| at(m.address.as_str()));
        loaded.extend(modules.map(|m| m.bytes.clone()));
    }
    let facts = decode(
        EvidenceKind::ModuleFacts,
        ModuleFacts::MAX,
        &facts,
        ModuleFacts::read,
    );
    run(&ModuleInterfaceChecker { loaded }, id, claim, facts, limit)
}

/// Every checker with its version. A checker missing here would have its verdicts
/// ignored once the log lists the current checkers, so `run` refuses to run one.
pub const CHECKERS: [(&str, u32); 20] = [
    (FormatChecker::ID, FormatChecker::VERSION),
    (CallEdgeChecker::ID, CallEdgeChecker::VERSION),
    (TechnologyChecker::ID, TechnologyChecker::VERSION),
    (ResponseHeaderChecker::ID, ResponseHeaderChecker::VERSION),
    (StringTableChecker::ID, StringTableChecker::VERSION),
    (TaggedRecordsChecker::ID, TaggedRecordsChecker::VERSION),
    (RelationChecker::ID, RelationChecker::VERSION),
    (RecordArrayChecker::ID, RecordArrayChecker::VERSION),
    (StatusChecker::ID, StatusChecker::VERSION),
    (BodySchemaChecker::ID, BodySchemaChecker::VERSION),
    (HeaderChecker::ID, HeaderChecker::VERSION),
    (MemoryLayoutChecker::ID, MemoryLayoutChecker::VERSION),
    (SignatureChecker::ID, SignatureChecker::VERSION),
    (SchemaChecker::ID, SchemaChecker::VERSION),
    (NamesEndpointChecker::ID, NamesEndpointChecker::VERSION),
    (MessageSchemaChecker::ID, MessageSchemaChecker::VERSION),
    (SentFromChecker::ID, SentFromChecker::VERSION),
    (FlowsFromChecker::ID, FlowsFromChecker::VERSION),
    (
        GraphqlOperationChecker::ID,
        GraphqlOperationChecker::VERSION,
    ),
    (ModuleInterfaceChecker::ID, ModuleInterfaceChecker::VERSION),
];

/// The checker that `check_claim` runs for a claim, by id and version. With the
/// claim and the evidence, this is what a recorded verdict is cached on.
#[must_use]
pub fn checker_of(claim: &ClaimKind) -> CheckerRef {
    let (id, version) = match claim {
        ClaimKind::Format(_) => (FormatChecker::ID, FormatChecker::VERSION),
        ClaimKind::CallEdge(_) => (CallEdgeChecker::ID, CallEdgeChecker::VERSION),
        ClaimKind::UsesTechnology(_) => (TechnologyChecker::ID, TechnologyChecker::VERSION),
        ClaimKind::NamesEndpoint(_) => (NamesEndpointChecker::ID, NamesEndpointChecker::VERSION),
        ClaimKind::SentFrom(_) => (SentFromChecker::ID, SentFromChecker::VERSION),
        ClaimKind::ModuleInterface(_) => {
            (ModuleInterfaceChecker::ID, ModuleInterfaceChecker::VERSION)
        }
        ClaimKind::ResponseHeader(_) => (ResponseHeaderChecker::ID, ResponseHeaderChecker::VERSION),
        ClaimKind::StringTable(_) => (StringTableChecker::ID, StringTableChecker::VERSION),
        ClaimKind::TaggedRecords(_) => (TaggedRecordsChecker::ID, TaggedRecordsChecker::VERSION),
        ClaimKind::FieldRelation(_) => (RelationChecker::ID, RelationChecker::VERSION),
        ClaimKind::RecordArray(_) => (RecordArrayChecker::ID, RecordArrayChecker::VERSION),
        ClaimKind::StatusSet(_) => (StatusChecker::ID, StatusChecker::VERSION),
        ClaimKind::RequestBodySchema(_) => (BodySchemaChecker::ID, BodySchemaChecker::VERSION),
        ClaimKind::RequestHeader(_) => (HeaderChecker::ID, HeaderChecker::VERSION),
        ClaimKind::MemoryLayout(_) => (MemoryLayoutChecker::ID, MemoryLayoutChecker::VERSION),
        ClaimKind::RequestSignature(_) => (SignatureChecker::ID, SignatureChecker::VERSION),
        ClaimKind::ResponseSchema(_) => (SchemaChecker::ID, SchemaChecker::VERSION),
        ClaimKind::MessageSchema(_) => (MessageSchemaChecker::ID, MessageSchemaChecker::VERSION),
        ClaimKind::FlowsFrom(_) => (FlowsFromChecker::ID, FlowsFromChecker::VERSION),
        ClaimKind::GraphqlOperation(_) => (
            GraphqlOperationChecker::ID,
            GraphqlOperationChecker::VERSION,
        ),
    };
    CheckerRef {
        id: id.to_owned(),
        version,
    }
}

/// Saved evidence as stored: its id, its declared kind and its bytes.
pub type Raw<'e> = (EvidenceId, EvidenceKind, &'e [u8]);

fn decode<'e, E>(
    want: EvidenceKind,
    max: usize,
    raw: &[Raw<'e>],
    parse: impl Fn(&'e [u8]) -> Result<E, String>,
) -> Result<Vec<Item<E>>, CheckError> {
    raw.iter()
        .map(|(id, kind, bytes)| {
            if *kind != want {
                return Err(CheckError::WrongEvidence(*kind));
            }
            if bytes.len() > max {
                return Err(CheckError::TooLarge(id.clone(), bytes.len(), max));
            }
            let data = parse(bytes).map_err(|e| CheckError::Malformed(id.clone(), e))?;
            Ok(Item {
                id: id.clone(),
                size: bytes.len(),
                data,
            })
        })
        .collect()
}

/// Which of an endpoint's exchanges a web claim is about.
enum Scope<'a> {
    /// Every request, answered or not.
    Any,
    /// Requests that got a response.
    Answered,
    /// Requests the server did not turn down.
    Accepted,
    /// Responses with exactly this status.
    Status(u16),
    /// Requests that name this GraphQL operation and carry a document.
    Operation(&'a str),
}

impl Scope<'_> {
    /// Why a request is not about a claim on one GraphQL operation, if it is not.
    fn excludes_request(&self, request: &HttpRequest) -> Option<String> {
        let Self::Operation(name) = self else {
            return None;
        };
        let (named, document) = traffic::graphql(request);
        if named.as_deref() != Some(*name) {
            return Some(format!("a request that does not name operation `{name}`"));
        }
        (document.is_none())
            .then(|| "a request that carries no document, as a persisted query does".into())
    }

    /// Why a capture with this response status is not about the claim, if it is not.
    fn excludes(&self, got: Option<u16>) -> Option<String> {
        match (self, got) {
            (Self::Answered | Self::Status(_), None) => Some("a request with no response".into()),
            (Self::Accepted, Some(status)) if status >= 400 => {
                Some(format!("a request the server answered with {status}"))
            }
            (Self::Status(want), Some(status)) if status != *want => {
                Some(format!("a {status} response"))
            }
            _ => None,
        }
    }
}

/// The endpoint a web claim is about and which of its exchanges, or `None` for a
/// claim about snapshots or binaries.
fn scope(claim: &ClaimKind) -> Option<(&str, Scope<'_>)> {
    match claim {
        ClaimKind::GraphqlOperation(c) => Some((&c.endpoint, Scope::Operation(&c.operation))),
        ClaimKind::StatusSet(c) => Some((&c.endpoint, Scope::Answered)),
        ClaimKind::RequestBodySchema(c) => Some((&c.endpoint, Scope::Any)),
        ClaimKind::RequestHeader(c) => Some((&c.endpoint, Scope::Any)),
        ClaimKind::RequestSignature(c) => Some((&c.endpoint, Scope::Accepted)),
        ClaimKind::ResponseSchema(c) => Some((&c.endpoint, Scope::Status(c.status))),
        ClaimKind::ResponseHeader(c) => Some((&c.endpoint, Scope::Status(c.status))),
        ClaimKind::SentFrom(c) => Some((&c.endpoint, Scope::Any)),
        ClaimKind::MemoryLayout(_)
        | ClaimKind::RecordArray(_)
        | ClaimKind::FieldRelation(_)
        | ClaimKind::TaggedRecords(_)
        | ClaimKind::StringTable(_)
        | ClaimKind::Format(_)
        | ClaimKind::CallEdge(_)
        | ClaimKind::UsesTechnology(_)
        | ClaimKind::NamesEndpoint(_)
        | ClaimKind::MessageSchema(_)
        | ClaimKind::FlowsFrom(_)
        | ClaimKind::ModuleInterface(_) => None,
    }
}

/// A flow claim's two endpoints and which of their exchanges it reads: every request
/// to the first, and the answered ones of the second.
fn flow_scopes(claim: &FlowsFrom) -> [(&str, Scope<'_>); 2] {
    [
        (&claim.endpoint, Scope::Any),
        (&claim.source, Scope::Answered),
    ]
}

/// Every endpoint a claim reads captures of, with which of them: one for a web claim,
/// two for a flow claim, none for a claim about snapshots or binaries.
fn scopes(claim: &ClaimKind) -> [Option<(&str, Scope<'_>)>; 2] {
    match claim {
        ClaimKind::FlowsFrom(c) => flow_scopes(c).map(Some),
        _ => [scope(claim), None],
    }
}

/// The endpoint a web claim is about, as written; `None` for a claim about snapshots
/// or binaries, and for a flow claim, which no single endpoint states.
#[must_use]
pub fn endpoint_of(claim: &ClaimKind) -> Option<&str> {
    scope(claim).map(|(endpoint, _)| endpoint)
}

/// Every endpoint whose captures a claim reads, as written.
pub fn endpoints_of(claim: &ClaimKind) -> impl Iterator<Item = &str> {
    scopes(claim)
        .into_iter()
        .flatten()
        .map(|(endpoint, _)| endpoint)
}

/// Whether a captured exchange is one a claim speaks about: its endpoint with its
/// scope, and the kind of response the claim covers; for a flow claim, either of its
/// two. Never true for a claim about snapshots.
#[must_use]
pub fn is_about(claim: &ClaimKind, exchange: &HttpExchange) -> bool {
    scopes(claim)
        .into_iter()
        .flatten()
        .any(|(endpoint, scope)| {
            Endpoint::parse(endpoint).is_ok_and(|e| not_about(&e, &scope, exchange).is_none())
        })
}

/// A capture as `claim` needs it to say whether the claim is about it: what the index
/// holds, or the stored capture where the claim reads more than the index holds. `None`
/// when the index already rules it out.
///
/// # Errors
/// `read` fails.
pub fn capture_for<E>(
    claim: &ClaimKind,
    endpoint: &Endpoint<'_>,
    indexed: &Indexed,
    read: impl FnOnce() -> Result<HttpExchange, E>,
) -> Result<Option<HttpExchange>, E> {
    let ClaimKind::GraphqlOperation(c) = claim else {
        return indexed.for_endpoint(endpoint, read);
    };
    // The index holds the operation a request names; the document only the capture.
    if !(indexed.names(&c.operation) && endpoint.matches_line(&indexed.method, &indexed.url)) {
        return Ok(None);
    }
    read().map(Some)
}

/// For each group of captured traffic, whether a claim in `claims` is about at least
/// one of its captures, decided as [`is_about`] decides it. `read` gives the stored
/// capture at a position of `captured`, for a claim that reads more than the index holds.
///
/// # Errors
/// `read` fails.
pub fn covered<E>(
    groups: &[Group],
    captured: &[Indexed],
    claims: &[&ClaimKind],
    mut read: impl FnMut(usize) -> Result<HttpExchange, E>,
) -> Result<Vec<bool>, E> {
    let claims: Vec<(&ClaimKind, Endpoint<'_>)> = (claims.iter())
        .filter_map(|claim| Some((*claim, Endpoint::parse(endpoint_of(claim)?).ok()?)))
        .collect();
    let mut covered = Vec::with_capacity(groups.len());
    for group in groups {
        // A path that no endpoint can write is tried capture by capture.
        let template = Endpoint::parse(&group.endpoint).ok();
        let mut found = false;
        'claims: for (claim, endpoint) in &claims {
            if template.is_some_and(|t| !endpoint.may_meet(&t)) {
                continue;
            }
            for &at in &group.captures {
                let exchange = capture_for(claim, endpoint, &captured[at], || read(at))?;
                if exchange.is_some_and(|e| is_about(claim, &e)) {
                    found = true;
                    break 'claims;
                }
            }
        }
        covered.push(found);
    }
    Ok(covered)
}

/// The evidence as captures of the claim's endpoint: each must be an HTTP exchange
/// the claim is about.
fn exchanges(
    evidence: &[Raw<'_>],
    claim: &ClaimKind,
) -> Result<Vec<Item<HttpExchange>>, CheckError> {
    let (endpoint, scope) =
        scope(claim).ok_or_else(|| CheckError::InvalidClaim("not a web claim".into()))?;
    let endpoint = Endpoint::parse(endpoint).map_err(|e| CheckError::InvalidClaim(e.into()))?;
    let items = decode(
        EvidenceKind::HttpExchange,
        MAX_PARSED_EVIDENCE,
        evidence,
        http_exchange,
    )?;
    let outside = (items.iter()).find_map(|i| Some((i, not_about(&endpoint, &scope, &i.data)?)));
    match outside {
        Some((item, what)) => Err(CheckError::NotApplicable(item.id.clone(), what)),
        None => Ok(items),
    }
}

/// What a `sent_from` claim is checked on, read: the sessions given, and the scripts'
/// sources and the trees recovered from them, for the module the claim may name.
struct Given<'e> {
    sessions: Vec<(EvidenceId, Session)>,
    checker: SentFromChecker<'e>,
}

impl<'e> Given<'e> {
    /// Every session, script and tree in `evidence`. Captures are read by [`captures_of`].
    fn read(evidence: &[Raw<'e>]) -> Result<Self, CheckError> {
        let mut given = Self {
            sessions: Vec::new(),
            checker: SentFromChecker {
                sources: BTreeMap::new(),
                trees: BTreeMap::new(),
            },
        };
        for (id, kind, bytes) in evidence {
            let malformed = |why| CheckError::Malformed(id.clone(), why);
            match kind {
                EvidenceKind::Session => given
                    .sessions
                    .push((id.clone(), Session::read(bytes).map_err(malformed)?)),
                EvidenceKind::Artifact => {
                    let text = std::str::from_utf8(bytes).map_err(|e| malformed(e.to_string()))?;
                    given.checker.sources.insert(id.clone(), text);
                }
                EvidenceKind::SourceTree => {
                    let tree = SourceTree::read(bytes).map_err(malformed)?;
                    given.checker.trees.insert(tree.script().clone(), tree);
                }
                EvidenceKind::HttpExchange => {}
                other => return Err(CheckError::WrongEvidence(*other)),
            }
        }
        Ok(given)
    }

    /// Each request a given session recorded of the captures given, each capture the
    /// size it is stored at. A capture no given session recorded is refused, and so is
    /// a session that recorded none of them: neither says what sent a request.
    fn requests(
        &self,
        captures: &[Item<HttpExchange>],
    ) -> Result<Vec<Item<Request<'_>>>, CheckError> {
        let sizes: BTreeMap<&EvidenceId, usize> =
            captures.iter().map(|c| (&c.id, c.size)).collect();
        let mut requests = Vec::new();
        let mut recorded = BTreeSet::new();
        for (id, session) in &self.sessions {
            let before = requests.len();
            for sent in session.exchanges() {
                if let Some(&size) = sizes.get(&sent.exchange) {
                    recorded.insert(&sent.exchange);
                    let data = Request { session, sent };
                    requests.push(Item {
                        id: sent.exchange.clone(),
                        size,
                        data,
                    });
                }
            }
            if requests.len() == before {
                let what = "a session that recorded none of the captures given with it".into();
                return Err(CheckError::NotApplicable(id.clone(), what));
            }
        }
        if let Some(capture) = captures.iter().find(|c| !recorded.contains(&c.id)) {
            let what = "a capture that no session given with it recorded".into();
            return Err(CheckError::NotApplicable(capture.id.clone(), what));
        }
        Ok(requests)
    }
}

/// The HTTP exchanges among `evidence`, each one the claim is about.
fn captures_of(
    evidence: &[Raw<'_>],
    claim: &ClaimKind,
) -> Result<Vec<Item<HttpExchange>>, CheckError> {
    let captures: Vec<Raw<'_>> = (evidence.iter())
        .filter(|(_, kind, _)| *kind == EvidenceKind::HttpExchange)
        .cloned()
        .collect();
    exchanges(&captures, claim)
}

/// A flow claim's evidence, read: the sessions, and by id the exchanges they name.
type Flows = (Vec<Item<Session>>, BTreeMap<EvidenceId, HttpExchange>);

/// A flow claim's evidence: the sessions, and the exchanges they name that the claim
/// is about. An exchange no session given names has no place in an order.
fn flow_evidence(evidence: &[Raw<'_>], claim: &FlowsFrom) -> Result<Flows, CheckError> {
    let (sessions, captures): (Vec<Raw<'_>>, Vec<Raw<'_>>) =
        (evidence.iter().cloned()).partition(|(_, kind, _)| *kind == EvidenceKind::Session);
    let sessions = decode(
        EvidenceKind::Session,
        Session::MAX,
        &sessions,
        Session::read,
    )?;
    let captures = decode(
        EvidenceKind::HttpExchange,
        MAX_PARSED_EVIDENCE,
        &captures,
        http_exchange,
    )?;
    let named: BTreeSet<&EvidenceId> = (sessions.iter())
        .flat_map(|s| s.data.exchanges())
        .map(|sent| &sent.exchange)
        .collect();
    let [(endpoint, asked), (source, answered)] = flow_scopes(claim);
    let invalid = |why: &str| CheckError::InvalidClaim(why.into());
    let (endpoint, source) = (Endpoint::parse(endpoint), Endpoint::parse(source));
    let (endpoint, source) = (endpoint.map_err(invalid)?, source.map_err(invalid)?);
    for capture in &captures {
        if let Some(what) = not_about(&endpoint, &asked, &capture.data)
            && not_about(&source, &answered, &capture.data).is_some()
        {
            return Err(CheckError::NotApplicable(capture.id.clone(), what));
        }
        if !named.contains(&capture.id) {
            return Err(CheckError::NotApplicable(
                capture.id.clone(),
                "an exchange that no session given with it names, so when it was sent is unknown"
                    .into(),
            ));
        }
    }
    let captures = captures.into_iter().map(|c| (c.id, c.data)).collect();
    Ok((sessions, captures))
}

/// The parts of a HAR file that become evidence. Everything else in the file is ignored.
#[derive(serde::Deserialize)]
struct Har {
    log: HarLog,
}

#[derive(serde::Deserialize)]
struct HarLog {
    entries: Vec<HarEntry>,
}

#[derive(serde::Deserialize)]
struct HarEntry {
    request: HarRequest,
    response: Option<HarResponse>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarRequest {
    method: String,
    url: String,
    #[serde(default)]
    headers: Vec<ledger_core::Header>,
    post_data: Option<HarContent>,
}

#[derive(serde::Deserialize)]
struct HarResponse {
    status: u16,
    #[serde(default)]
    headers: Vec<ledger_core::Header>,
    content: Option<HarContent>,
}

#[derive(serde::Deserialize)]
struct HarContent {
    text: Option<String>,
    encoding: Option<String>,
}

impl HarContent {
    fn body(self) -> Option<Body> {
        let base64 = self.encoding.as_deref() == Some("base64");
        self.text.map(|text| {
            if base64 {
                Body::Base64(text)
            } else {
                Body::Text(text)
            }
        })
    }
}

/// The exchanges recorded in a HAR file, one per entry, or `None` if the bytes
/// are not a HAR file.
#[must_use]
pub fn har_exchanges(bytes: &[u8]) -> Option<Vec<HttpExchange>> {
    let har: Har = serde_json::from_slice(bytes).ok()?;
    let exchange = |entry: HarEntry| HttpExchange {
        request: HttpRequest {
            method: entry.request.method,
            url: entry.request.url,
            headers: entry.request.headers,
            body: entry.request.post_data.and_then(HarContent::body),
        },
        // HAR writes status 0 for a request that was never answered.
        response: entry
            .response
            .filter(|r| r.status != 0)
            .map(|r| ledger_core::HttpResponse {
                status: r.status,
                headers: r.headers,
                body: r.content.and_then(HarContent::body),
            }),
    };
    Some(har.log.entries.into_iter().map(exchange).collect())
}

/// The commands Rizin is run with, in the order [`rizin_facts`] reads their output:
/// the file's format, its hashes, its imports, its relocations, then the analysis
/// and the functions it found.
///
/// The plain `aaa` analysis left 7% to 59% of the code ranges in four programs' unwind
/// tables in no function. Looking for a function after the end of each one found
/// (`analysis.hasnext`) and scanning for function preludes (`aap`) brings that down to
/// 0% to 12%, and Rizin's calls still agree with a second disassembler in over 99.7%
/// of the functions that can be compared (`docs/trials/rzil-coverage.md`).
pub const RIZIN_COMMANDS: &str = "iIj; iTj; iij; irj; e analysis.hasnext=true; aaa; aap; aflj";

/// What Rizin printed, one value per command.
struct RizinExport {
    hashes: RizinHashes,
    imports: Vec<RizinImport>,
    relocs: Vec<RizinReloc>,
    functions: Vec<RizinFunction>,
}

#[derive(serde::Deserialize)]
struct RizinFormat {
    /// `elf`, `pe`, `mach0` and so on; absent for a file Rizin does not recognise.
    bintype: Option<String>,
}

#[derive(serde::Deserialize)]
struct RizinHashes {
    sha256: String,
}

#[derive(serde::Deserialize)]
struct RizinFunction {
    offset: u64,
    name: String,
    #[serde(default)]
    callrefs: Vec<RizinRef>,
}

#[derive(serde::Deserialize)]
struct RizinRef {
    to: u64,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(serde::Deserialize)]
struct RizinImport {
    name: String,
    /// The stub or table slot calls to the import go through, where the format has one.
    plt: Option<u64>,
}

#[derive(serde::Deserialize)]
struct RizinReloc {
    name: Option<String>,
    vaddr: u64,
}

/// The functions and direct calls in what Rizin printed for [`RIZIN_COMMANDS`]. A jump
/// to an import, or to another function that something calls, is a tail call and
/// counts as a call; any other jump does not. `tool` names the Rizin that ran.
///
/// # Errors
/// The output is not the four JSON values the commands print, or holds no function.
pub fn rizin_facts(tool: &str, output: &[u8]) -> Result<BinaryFacts, String> {
    use serde::Deserialize as _;
    let mut values = serde_json::Deserializer::from_slice(output);
    let next = |what: &str| format!("{what} are missing or malformed");
    let format = RizinFormat::deserialize(&mut values).map_err(|_| next("the file's format"))?;
    // Rizin will disassemble any bytes; only a format it recognises says where the code is.
    if format.bintype.is_none() {
        return Err(String::from("the file is not a program format Rizin knows"));
    }
    let hashes = RizinHashes::deserialize(&mut values).map_err(|_| next("the file's hashes"))?;
    let imports = Vec::<RizinImport>::deserialize(&mut values).map_err(|_| next("the imports"))?;
    let relocs =
        Vec::<RizinReloc>::deserialize(&mut values).map_err(|_| next("the relocations"))?;
    let functions =
        Vec::<RizinFunction>::deserialize(&mut values).map_err(|_| next("the functions"))?;
    if functions.is_empty() {
        return Err(String::from("no function was recovered"));
    }
    let export = RizinExport {
        hashes,
        imports,
        relocs,
        functions,
    };
    let imported: BTreeSet<&str> = export.imports.iter().map(|i| i.name.as_str()).collect();
    // A call reaches an import through a stub function, a table slot or a relocated
    // pointer, depending on the file format and how the binary was linked.
    let stubs = (export.functions.iter())
        .filter_map(|f| Some((f.offset, f.name.strip_prefix("sym.imp.")?.to_owned())));
    let slots = (export.imports.iter()).filter_map(|i| Some((i.plt?, i.name.clone())));
    let relocs = export.relocs.iter().filter_map(|r| {
        let name = r.name.as_deref().filter(|name| imported.contains(name))?;
        Some((r.vaddr, name.to_owned()))
    });
    let mut imports: BTreeMap<u64, String> = stubs.chain(slots).chain(relocs).collect();
    let starts: BTreeSet<u64> = export.functions.iter().map(|f| f.offset).collect();
    // Rizin also splits pieces of a function off as functions of their own, so only a
    // function something calls is one a jump can leave for.
    let entries: BTreeSet<u64> = (export.functions.iter().flat_map(|f| &f.callrefs))
        .filter(|r| r.kind == "CALL" && starts.contains(&r.to))
        .map(|r| r.to)
        .collect();
    let function = |f: RizinFunction| {
        let leaves =
            |to: u64| to != f.offset && (entries.contains(&to) || imports.contains_key(&to));
        let called = |r: &RizinRef| r.kind == "CALL" || (r.kind == "CODE" && leaves(r.to));
        // A jump to a function nothing calls is kept apart: it may be a tail call.
        let jumped = |r: &RizinRef| {
            r.kind == "CODE" && r.to != f.offset && starts.contains(&r.to) && !leaves(r.to)
        };
        Function {
            address: f.offset,
            name: f.name,
            calls: (f.callrefs.iter().filter(|r| called(r)))
                .map(|r| r.to)
                .collect(),
            jumps: (f.callrefs.iter().filter(|r| jumped(r)))
                .map(|r| r.to)
                .collect(),
        }
    };
    let functions: Vec<Function> = export.functions.into_iter().map(function).collect();
    // Only imports something calls are kept: the rest cannot be the callee of a claim that holds.
    let called: BTreeSet<u64> = functions.iter().flat_map(|f| &f.calls).copied().collect();
    imports.retain(|at, _| called.contains(at));
    Ok(BinaryFacts {
        tool: format!("{tool} ({RIZIN_COMMANDS})"),
        sha256: export.hashes.sha256,
        functions,
        imports,
    })
}

/// The evidence as what a tool recovered, stored as JSON of `kind`.
fn facts<F: serde::de::DeserializeOwned>(
    kind: EvidenceKind,
    evidence: &[Raw<'_>],
) -> Result<Vec<Item<F>>, CheckError> {
    let parse = |bytes| serde_json::from_slice(bytes).map_err(|e| e.to_string());
    decode(kind, MAX_PARSED_EVIDENCE, evidence, parse)
}

/// The evidence as snapshots: files given as they are, and live captures with what
/// was seen when they were taken. The bytes are only sliced, never parsed.
fn captures<'e>(evidence: &[Raw<'e>]) -> Result<Vec<Item<Snapshot<'e>>>, CheckError> {
    (evidence.iter())
        .map(|(id, kind, bytes)| {
            let data = match kind {
                EvidenceKind::MemorySnapshot => Snapshot {
                    bytes,
                    observed: BTreeMap::new(),
                },
                EvidenceKind::LiveSnapshot => {
                    let (capture, memory) = ledger_core::Capture::split(bytes)
                        .map_err(|why| CheckError::Malformed(id.clone(), why))?;
                    Snapshot {
                        bytes: memory,
                        observed: capture.observed,
                    }
                }
                other => return Err(CheckError::WrongEvidence(*other)),
            };
            Ok(Item {
                id: id.clone(),
                size: bytes.len(),
                data,
            })
        })
        .collect()
}

/// The evidence as the bytes of snapshots, for the claims that take no account of
/// what was seen at a capture.
fn snapshots<'e>(evidence: &[Raw<'e>]) -> Result<Vec<Item<&'e [u8]>>, CheckError> {
    let bytes = |it: Item<Snapshot<'e>>| Item {
        id: it.id,
        size: it.size,
        data: it.data.bytes,
    };
    Ok(captures(evidence)?.into_iter().map(bytes).collect())
}

/// Runs one checker inside a trace span, giving it `limit` to finish.
fn run<'e, C: Checker<'e>>(
    checker: &C,
    id: &ClaimId,
    claim: &C::Claim,
    evidence: Result<Vec<Item<C::Evidence>>, CheckError>,
    limit: Duration,
) -> Result<Verdict, CheckError> {
    if !CHECKERS.contains(&(C::ID, C::VERSION)) {
        return Err(CheckError::InvalidClaim(format!(
            "checker `{}` is not listed in CHECKERS",
            C::ID
        )));
    }
    let span = tracing::info_span!("check", claim = %id, checker = C::ID, version = C::VERSION);
    let _entered = span.enter();
    let start = Instant::now();
    let verdict = checker.check(claim, &evidence?, start + limit);
    // Only the outcome is logged: details can quote evidence.
    let outcome = match &verdict {
        Ok(Verdict::Held { .. }) => "held",
        Ok(Verdict::Refuted { .. }) => "refuted",
        Ok(Verdict::Inconclusive { .. }) => "inconclusive",
        Err(_) => "error",
    };
    tracing::info!(elapsed = ?start.elapsed(), outcome, "checked");
    verdict
}

/// Checks a flow claim on each session given, walking the exchanges given that it names
/// in the order it sent them.
fn check_flow(
    id: &ClaimId,
    claim: &FlowsFrom,
    evidence: &[Raw<'_>],
    limit: Duration,
) -> Result<Verdict, CheckError> {
    let (sessions, captures) = match flow_evidence(evidence, claim) {
        Ok(read) => read,
        Err(e) => return run(&FlowsFromChecker, id, claim, Err(e), limit),
    };
    let walk = |session: &Item<Session>| Item {
        id: session.id.clone(),
        size: session.size,
        data: (session.data.exchanges().iter())
            .filter_map(|sent| captures.get_key_value(&sent.exchange))
            .collect(),
    };
    let walks = sessions.iter().map(walk).collect();
    run(&FlowsFromChecker, id, claim, Ok(walks), limit)
}

/// Decodes raw evidence for the claim's kind and runs the matching checker
/// inside a trace span, giving it `limit` to finish.
///
/// # Errors
/// Evidence of the wrong kind, oversized or undecodable evidence, evidence that
/// is not about the claim, or an uncheckable claim.
pub fn check_claim(
    id: &ClaimId,
    claim: &ClaimKind,
    evidence: &[Raw<'_>],
    limit: Duration,
) -> Result<Verdict, CheckError> {
    match claim {
        ClaimKind::Format(c) => run(&FormatChecker, id, c, snapshots(evidence), limit),
        ClaimKind::CallEdge(c) => {
            let facts = facts(EvidenceKind::BinaryFacts, evidence);
            run(&CallEdgeChecker, id, c, facts, limit)
        }
        ClaimKind::UsesTechnology(c) => {
            let facts = facts(EvidenceKind::TechnologyFacts, evidence);
            run(&TechnologyChecker, id, c, facts, limit)
        }
        ClaimKind::NamesEndpoint(c) => {
            // The sessions say which script was at the claim's address; the facts are of one script.
            let (sessions, facts): (Vec<Raw<'_>>, Vec<Raw<'_>>) =
                (evidence.iter().cloned()).partition(|(_, kind, _)| *kind == EvidenceKind::Session);
            let mut loaded = BTreeSet::new();
            for (session, _, bytes) in &sessions {
                let record = Session::read(bytes)
                    .map_err(|why| CheckError::Malformed(session.clone(), why))?;
                let there =
                    |address: &str| address.split(['?', '#']).next() == Some(c.script.as_str());
                let scripts = record
                    .scripts()
                    .iter()
                    .filter(|s| there(s.address.as_str()));
                loaded.extend(scripts.map(|s| s.source.clone()));
            }
            let facts = decode(
                EvidenceKind::CodeFacts,
                CodeFacts::MAX,
                &facts,
                CodeFacts::read,
            );
            run(&NamesEndpointChecker { loaded }, id, c, facts, limit)
        }
        ClaimKind::ModuleInterface(c) => check_module_interface(id, c, evidence, limit),
        ClaimKind::SentFrom(c) => {
            let given = Given::read(evidence)?;
            let requests = given.requests(&captures_of(evidence, claim)?);
            run(&given.checker, id, c, requests, limit)
        }
        ClaimKind::FlowsFrom(c) => check_flow(id, c, evidence, limit),
        ClaimKind::ResponseHeader(c) => run(
            &ResponseHeaderChecker,
            id,
            c,
            exchanges(evidence, claim),
            limit,
        ),
        ClaimKind::StringTable(c) => run(&StringTableChecker, id, c, snapshots(evidence), limit),
        ClaimKind::TaggedRecords(c) => {
            run(&TaggedRecordsChecker, id, c, snapshots(evidence), limit)
        }
        ClaimKind::FieldRelation(c) => run(&RelationChecker, id, c, snapshots(evidence), limit),
        ClaimKind::RecordArray(c) => run(&RecordArrayChecker, id, c, snapshots(evidence), limit),
        ClaimKind::MemoryLayout(c) => run(&MemoryLayoutChecker, id, c, captures(evidence), limit),
        ClaimKind::StatusSet(c) => run(&StatusChecker, id, c, exchanges(evidence, claim), limit),
        ClaimKind::RequestBodySchema(c) => {
            run(&BodySchemaChecker, id, c, exchanges(evidence, claim), limit)
        }
        ClaimKind::RequestHeader(c) => {
            run(&HeaderChecker, id, c, exchanges(evidence, claim), limit)
        }
        ClaimKind::ResponseSchema(c) => {
            run(&SchemaChecker, id, c, exchanges(evidence, claim), limit)
        }
        ClaimKind::MessageSchema(c) => run(
            &MessageSchemaChecker,
            id,
            c,
            sockets(evidence, claim),
            limit,
        ),
        ClaimKind::GraphqlOperation(c) => {
            let captures = exchanges(evidence, claim);
            run(&GraphqlOperationChecker, id, c, captures, limit)
        }
        ClaimKind::RequestSignature(c) => {
            // The key travels with the captures as secret evidence; it is not a capture.
            let captures: Vec<Raw<'_>> = (evidence.iter())
                .filter(|(_, kind, _)| *kind != EvidenceKind::Secret)
                .cloned()
                .collect();
            let key = (evidence.iter())
                .find(|(e, kind, _)| *e == c.key && *kind == EvidenceKind::Secret)
                .map(|(_, _, bytes)| *bytes)
                .ok_or_else(|| CheckError::MissingKey(c.key.clone()))?;
            run(
                &SignatureChecker { key },
                id,
                c,
                exchanges(&captures, claim),
                limit,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ledger_core::{FieldLayout, Header, HttpRequest, HttpResponse};

    /// A captured exchange: a POST with one header and a text body, answered with JSON.
    fn exchange(
        url: &str,
        header: (&str, &str),
        body: &str,
        status: u16,
        response: &serde_json::Value,
    ) -> HttpExchange {
        HttpExchange {
            request: HttpRequest {
                method: "POST".into(),
                url: url.into(),
                headers: vec![Header {
                    name: header.0.into(),
                    value: header.1.into(),
                }],
                body: Some(Body::Text(body.into())),
            },
            response: Some(HttpResponse {
                status,
                headers: vec![],
                body: Some(Body::Text(response.to_string())),
            }),
        }
    }

    fn stored(exchange: &HttpExchange) -> Result<Vec<u8>, CheckError> {
        serde_json::to_vec(exchange).map_err(|e| CheckError::InvalidClaim(e.to_string()))
    }

    fn item<E>(name: &[u8], data: E) -> Item<E> {
        Item {
            id: EvidenceId::of(name),
            size: name.len(),
            data,
        }
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    /// Both were seen in trial 2: a true claim refuted by lower-case header names, and
    /// a damaged base64 signature accepted.
    #[test]
    fn header_names_ignore_case_and_base64_does_not() -> Result<(), CheckError> {
        let claim = RequestSignature {
            endpoint: "POST /purchase".into(),
            header: "X-Sig".into(),
            algorithm: SigAlgorithm::HmacSha1,
            encoding: SigEncoding::Base64,
            key: EvidenceId::of(KEY),
            signed: vec![],
        };
        let mac = sign(claim.algorithm, &[0x00, 0xff, 0x10], b"item=1")
            .map_err(CheckError::InvalidClaim)?;
        let good = base64::engine::general_purpose::STANDARD.encode(mac);
        assert_ne!(
            good,
            good.to_lowercase(),
            "the test needs a signature with capitals"
        );
        let request = |header: &str, value: &str| {
            exchange(
                "/purchase",
                (header, value),
                "item=1",
                200,
                &serde_json::json!({}),
            )
        };
        let held = |request| -> Result<bool, CheckError> {
            let checker = SignatureChecker { key: KEY };
            let verdict = checker.check(&claim, &[item(b"r", request)], soon())?;
            Ok(matches!(verdict, Verdict::Held { .. }))
        };
        assert!(held(request("x-sig", &good))?);
        assert!(!held(request("X-Sig", &good.to_lowercase()))?);
        Ok(())
    }

    const KEY: &[u8] = &[0x00, 0xff, 0x10];
    const OTHER_KEY: &[u8] = &[0x00, 0xff, 0x11];

    fn signed(claim: &RequestSignature, body: &str) -> Result<Vec<u8>, CheckError> {
        let mac = sign(claim.algorithm, KEY, body.as_bytes()).map_err(CheckError::InvalidClaim)?;
        let header = (claim.header.as_str(), hex::encode(mac));
        let url = "https://game.example/score?session=abc";
        stored(&exchange(
            url,
            (header.0, &header.1),
            body,
            200,
            &serde_json::json!({}),
        ))
    }

    /// Runs every claim over the same evidence and returns how many were refuted.
    fn refuted(
        claims: &[ClaimKind],
        kind: EvidenceKind,
        evidence: &[Vec<u8>],
    ) -> Result<usize, CheckError> {
        let mut raw: Vec<Raw<'_>> = (evidence.iter())
            .map(|bytes| (EvidenceId::of(bytes), kind, &bytes[..]))
            .collect();
        // Signature claims cite their key as evidence; both keys are on hand.
        if claims
            .iter()
            .all(|c| matches!(c, ClaimKind::RequestSignature(_)))
        {
            raw.extend([KEY, OTHER_KEY].map(|k| (EvidenceId::of(k), EvidenceKind::Secret, k)));
        }
        let mut caught = 0;
        for claim in claims {
            let verdict = check_claim(&ClaimId::of(b"c"), claim, &raw, Duration::from_secs(5))?;
            caught += usize::from(matches!(verdict, Verdict::Refuted { .. }));
        }
        Ok(caught)
    }

    /// Seeded errors: each kind's true claim holds and every deliberately wrong variant is refuted.
    #[test]
    fn seeded_wrong_claims_are_refuted() -> Result<(), CheckError> {
        let truth = RequestSignature {
            endpoint: "POST game.example/score".into(),
            header: "X-Sig".into(),
            algorithm: SigAlgorithm::HmacSha256,
            encoding: SigEncoding::Hex,
            key: EvidenceId::of(KEY),
            signed: vec![],
        };
        let requests = [signed(&truth, "score=10")?, signed(&truth, "score=9000")?];
        let wrong = |edit: fn(&mut RequestSignature)| {
            let mut claim = truth.clone();
            edit(&mut claim);
            ClaimKind::RequestSignature(claim)
        };
        let seeded = [
            wrong(|c| c.key = EvidenceId::of(OTHER_KEY)),
            wrong(|c| c.algorithm = SigAlgorithm::HmacSha1),
            wrong(|c| c.algorithm = SigAlgorithm::KeyedMd5),
            wrong(|c| c.encoding = SigEncoding::Base64),
            wrong(|c| c.header = "X-Signature".into()),
        ];
        let kind = EvidenceKind::HttpExchange;
        assert_eq!(
            refuted(
                &[ClaimKind::RequestSignature(truth.clone())],
                kind,
                &requests
            )?,
            0
        );
        assert_eq!(refuted(&seeded, kind, &requests)?, seeded.len());

        let profile = |json| stored(&exchange("/profile", ("a", "b"), "", 200, &json));
        let responses = [
            profile(serde_json::json!({"level": 3, "name": "ann"}))?,
            profile(serde_json::json!({"level": 70, "name": "bo"}))?,
        ];
        let schema = |schema: serde_json::Value| {
            ClaimKind::ResponseSchema(ResponseSchema {
                endpoint: "POST /profile".into(),
                status: 200,
                schema,
            })
        };
        let level = |v: serde_json::Value| schema(serde_json::json!({"properties": {"level": v}}));
        let seeded = [
            level(serde_json::json!({"type": "string"})),
            level(serde_json::json!({"maximum": 50})),
            level(serde_json::json!({"enum": [1, 2, 3]})),
            schema(serde_json::json!({"required": ["guild"]})),
            schema(
                serde_json::json!({"properties": {"level": true}, "additionalProperties": false}),
            ),
        ];
        let kind = EvidenceKind::HttpExchange;
        assert_eq!(
            refuted(
                &[level(serde_json::json!({"type": "integer"}))],
                kind,
                &responses
            )?,
            0
        );
        assert_eq!(refuted(&seeded, kind, &responses)?, seeded.len());

        Ok(())
    }

    #[test]
    fn a_lone_space_is_not_text() {
        // The miss of trial 1: a record header `20 00 ..` read as the string " ".
        let field = [0x20, 0x00, 0x80, 0x07, b'c', b'1', b'a', b'0'];
        assert!(field_holds(&FieldKind::Text { min: 1 }, &field).is_err());
        assert!(field_holds(&FieldKind::Text { min: 3 }, b"c1a0\0\xff\xff\xff").is_ok());
        assert!(field_holds(&FieldKind::Text { min: 5 }, b"c1a0\0\xff\xff\xff").is_err());
    }

    /// Trial 2: a claim filed under a made-up endpoint held, and requests to another
    /// endpoint refuted a true claim. Captures that are not about the claim are refused.
    #[test]
    fn captures_of_another_endpoint_or_status_are_refused() -> Result<(), CheckError> {
        let id = ClaimId::of(b"c");
        let limit = Duration::from_secs(5);
        let raw = |e: &HttpExchange| {
            Ok::<_, CheckError>((EvidenceId::of(b"e"), EvidenceKind::HttpExchange, stored(e)?))
        };
        let about = |claim: &ClaimKind,
                     e: &HttpExchange|
         -> Result<Result<Verdict, CheckError>, CheckError> {
            let (id_e, kind, bytes) = raw(e)?;
            Ok(check_claim(&id, claim, &[(id_e, kind, &bytes[..])], limit))
        };
        let schema = |endpoint: &str| {
            ClaimKind::ResponseSchema(ResponseSchema {
                endpoint: endpoint.into(),
                status: 200,
                schema: serde_json::json!({"required": ["id"]}),
            })
        };
        let ok = serde_json::json!({"id": 1});
        let serde = exchange(
            "https://crates.io/api/v1/crates/serde?include=x",
            ("a", "b"),
            "",
            200,
            &ok,
        );
        let claim = schema("POST crates.io/api/v1/crates/{name}");
        assert!(matches!(about(&claim, &serde)?, Ok(Verdict::Held { .. })));
        // Another path, another host, another status: none of them is evidence for this claim.
        let owners = exchange(
            "https://crates.io/api/v1/crates/serde/owners",
            ("a", "b"),
            "",
            200,
            &ok,
        );
        let other_host = exchange(
            "https://docs.rs/api/v1/crates/serde",
            ("a", "b"),
            "",
            200,
            &ok,
        );
        let not_found = exchange(
            "https://crates.io/api/v1/crates/nope",
            ("a", "b"),
            "",
            404,
            &serde_json::json!({"errors": []}),
        );
        for capture in [&owners, &other_host, &not_found] {
            assert!(matches!(
                about(&claim, capture)?,
                Err(CheckError::NotApplicable(..))
            ));
        }
        assert!(matches!(
            about(&schema("POST /api/v9/nowhere"), &serde)?,
            Err(CheckError::NotApplicable(..))
        ));
        // An endpoint with query conditions takes only the requests that meet them.
        let narrowed = schema("POST crates.io/api/v1/crates/{name}?include=x");
        assert!(matches!(
            about(&narrowed, &serde)?,
            Ok(Verdict::Held { .. })
        ));
        let other = schema("POST crates.io/api/v1/crates/{name}?!include");
        assert!(matches!(
            about(&other, &serde)?,
            Err(CheckError::NotApplicable(..))
        ));
        // The query string, which can hold keys, is not echoed.
        if let Err(e) = about(&schema("POST /nowhere"), &serde)? {
            assert!(!e.to_string().contains("include"), "{e}");
        }
        Ok(())
    }

    /// Trial 5's pages and files, and two GraphQL operations at one address: a capture
    /// outside an endpoint's scope is not about the claim, for the check and for `is_about`.
    #[test]
    fn captures_outside_an_endpoint_scope_are_refused() -> Result<(), CheckError> {
        let id = ClaimId::of(b"c");
        let verdict = |claim: &ClaimKind, captures: &[&HttpExchange]| {
            let stored: Vec<Vec<u8>> = captures
                .iter()
                .map(|e| stored(e))
                .collect::<Result<_, _>>()?;
            let raw: Vec<Raw<'_>> = (stored.iter())
                .map(|bytes| {
                    (
                        EvidenceId::of(bytes),
                        EvidenceKind::HttpExchange,
                        &bytes[..],
                    )
                })
                .collect();
            Ok::<_, CheckError>(check_claim(&id, claim, &raw, Duration::from_secs(5)))
        };
        let typed = |url: &str, media: &str| {
            let mut e = exchange(url, ("a", "b"), "", 200, &serde_json::json!({}));
            e.request.method = "GET".into();
            if let Some(response) = &mut e.response {
                response.headers.push(ledger_core::Header {
                    name: "Content-Type".into(),
                    value: media.into(),
                });
            }
            e
        };
        let (about, logo) = (
            typed("https://site.example/about", "text/html; charset=utf-8"),
            typed("https://site.example/logo.png", "image/png"),
        );
        let pages = ClaimKind::StatusSet(ledger_core::StatusSet {
            endpoint: "GET /{page} type=text/html".into(),
            statuses: [200].into(),
        });
        assert!(is_about(&pages, &about) && !is_about(&pages, &logo));
        assert!(matches!(
            verdict(&pages, &[&about])?,
            Ok(Verdict::Held { .. })
        ));
        let refused = verdict(&pages, &[&about, &logo])?;
        assert!(
            matches!(&refused, Err(CheckError::NotApplicable(_, what)) if what == "a `image/png` response"),
            "{refused:?}"
        );
        let mut unanswered = about.clone();
        unanswered.response = None;
        assert!(!is_about(&pages, &unanswered));

        let graphql = |operation: &str| {
            let body = format!(
                r#"{{"operationName": "{operation}", "variables": {{"token": "s3cret"}}}}"#
            );
            exchange(
                "https://api.shop.example/graphql",
                ("a", "b"),
                &body,
                200,
                &serde_json::json!({"data": {}}),
            )
        };
        let (get_cart, add_item) = (graphql("GetCart"), graphql("AddItem"));
        let cart = ClaimKind::RequestBodySchema(ledger_core::RequestBodySchema {
            endpoint: "POST api.shop.example/graphql body.operationName=GetCart".into(),
            schema: serde_json::json!({"required": ["operationName"]}),
        });
        assert!(is_about(&cart, &get_cart) && !is_about(&cart, &add_item));
        assert!(matches!(
            verdict(&cart, &[&get_cart])?,
            Ok(Verdict::Held { .. })
        ));
        match verdict(&cart, &[&add_item])? {
            Err(CheckError::NotApplicable(_, what)) => {
                assert!(
                    what.contains("body conditions") && !what.contains("s3cret"),
                    "{what}"
                );
            }
            other => return Err(CheckError::InvalidClaim(format!("{other:?}"))),
        }
        Ok(())
    }

    #[test]
    fn the_smallest_capture_that_disagrees_is_shown() -> Result<(), CheckError> {
        let claim = MemoryLayout {
            type_name: "T".into(),
            size: 64,
            fields: vec![],
        };
        // Sizes 40, 80, 8 and 20: three are too short, and the 8-byte one is the smallest.
        let snapshots = [vec![0u8; 40], vec![0; 80], vec![0; 8], vec![0; 20]];
        let items: Vec<Item<Snapshot<'_>>> = (snapshots.iter())
            .map(|bytes| Item {
                id: EvidenceId::of(bytes),
                size: bytes.len(),
                data: plain(&bytes[..]),
            })
            .collect();
        let Verdict::Refuted { counterexample } =
            MemoryLayoutChecker.check(&claim, &items, soon())?
        else {
            return Err(CheckError::InvalidClaim("expected a refutation".into()));
        };
        assert_eq!(counterexample.evidence, EvidenceId::of(&[0u8; 8]));
        assert!(
            counterexample
                .detail
                .ends_with("(3 of 4 captures disagree; this is the smallest)"),
            "{}",
            counterexample.detail
        );
        Ok(())
    }

    #[test]
    fn counterexample_details_are_bounded() -> Result<(), CheckError> {
        // Seen in trial 3: the schema validator quoted a 3,000 character array.
        let claim = ResponseSchema {
            endpoint: "POST /p".into(),
            status: 200,
            schema: serde_json::json!({"properties": {"items": {"maxItems": 0}}}),
        };
        let long = serde_json::json!({"items": vec!["oran-berry"; 500]});
        let capture = exchange("/p", ("a", "b"), "", 200, &long);
        let verdict = SchemaChecker.check(&claim, &[item(b"e", capture)], soon())?;
        let Verdict::Refuted { counterexample } = verdict else {
            return Err(CheckError::InvalidClaim("expected a refutation".into()));
        };
        assert_eq!(counterexample.detail.chars().count(), MAX_DETAIL + 1);
        Ok(())
    }

    /// Trial 2's session endpoint signs a timestamp header, a dot and the body; and a
    /// request the server rejected is not evidence about accepted ones.
    #[test]
    fn signatures_over_several_parts_and_only_accepted_requests() -> Result<(), CheckError> {
        let mut claim = RequestSignature {
            endpoint: "POST /session".into(),
            header: "X-Auth".into(),
            algorithm: SigAlgorithm::HmacSha256,
            encoding: SigEncoding::Hex,
            key: EvidenceId::of(KEY),
            signed: vec![
                SignedPart::Header("x-timestamp".into()),
                SignedPart::Text(".".into()),
                SignedPart::Body,
                SignedPart::Method,
                SignedPart::Path,
                SignedPart::Query,
            ],
        };
        let mac = sign(
            claim.algorithm,
            &[0x00, 0xff, 0x10],
            b"1795000000.{}POST/sessiona=1",
        )
        .map_err(CheckError::InvalidClaim)?;
        let capture = |status: u16| {
            let url = "https://game.example/session?a=1#top";
            let mut e = exchange(
                url,
                ("X-Auth", &hex::encode(&mac)),
                "{}",
                status,
                &serde_json::json!({}),
            );
            e.request.headers.push(Header {
                name: "X-Timestamp".into(),
                value: "1795000000".into(),
            });
            stored(&e)
        };
        let id = ClaimId::of(b"c");
        let run = |claim: &RequestSignature,
                   status: u16|
         -> Result<Result<Verdict, CheckError>, CheckError> {
            let bytes = capture(status)?;
            let raw = (EvidenceId::of(b"e"), EvidenceKind::HttpExchange, &bytes[..]);
            let claim = ClaimKind::RequestSignature(claim.clone());
            let key = (EvidenceId::of(KEY), EvidenceKind::Secret, KEY);
            Ok(check_claim(
                &id,
                &claim,
                &[raw, key],
                Duration::from_secs(5),
            ))
        };
        assert!(matches!(run(&claim, 200)?, Ok(Verdict::Held { .. })));
        assert!(matches!(
            run(&claim, 401)?,
            Err(CheckError::NotApplicable(..))
        ));
        // The body alone is not what this endpoint signs.
        claim.signed.clear();
        assert!(matches!(run(&claim, 200)?, Ok(Verdict::Refuted { .. })));
        Ok(())
    }

    #[test]
    fn header_claims_hold_refute_and_keep_the_value_out() -> Result<(), CheckError> {
        let claim = |header: &str, value: serde_json::Value| ledger_core::RequestHeader {
            endpoint: "POST /query".into(),
            header: header.into(),
            value,
        };
        let capture = exchange(
            "/query",
            ("X-Api-Key", "s3cret-token-0123456789"),
            "{}",
            200,
            &serde_json::json!({}),
        );
        let verdict = |claim| HeaderChecker.check(&claim, &[item(b"e", capture.clone())], soon());
        // Names are matched without regard to case, as everywhere.
        assert!(matches!(
            verdict(claim("x-api-key", serde_json::json!({"minLength": 20})))?,
            Verdict::Held { .. }
        ));
        assert!(matches!(
            verdict(claim("x-api-key", serde_json::json!(true)))?,
            Verdict::Held { .. }
        ));
        let Verdict::Refuted { counterexample } = verdict(claim(
            "x-api-key",
            serde_json::json!({"pattern": "^Bearer "}),
        ))?
        else {
            return Err(CheckError::InvalidClaim("expected a refutation".into()));
        };
        assert!(
            !counterexample.detail.contains("s3cret"),
            "{}",
            counterexample.detail
        );
        assert!(matches!(
            verdict(claim("authorization", serde_json::json!(true)))?,
            Verdict::Refuted { .. }
        ));
        Ok(())
    }

    #[test]
    fn request_body_claims_hold_and_refute() -> Result<(), CheckError> {
        let claim = |schema| ledger_core::RequestBodySchema {
            endpoint: "POST /query".into(),
            schema,
        };
        let search = exchange(
            "/query",
            ("a", "b"),
            r#"{"query": "rust", "page": 0}"#,
            200,
            &serde_json::json!({}),
        );
        let form = exchange(
            "/query",
            ("a", "b"),
            "query=rust&page=0",
            200,
            &serde_json::json!({}),
        );
        let run = |schema, capture: &HttpExchange| {
            BodySchemaChecker.check(&claim(schema), &[item(b"e", capture.clone())], soon())
        };
        let asks =
            serde_json::json!({"required": ["query"], "properties": {"page": {"type": "integer"}}});
        assert!(matches!(run(asks.clone(), &search)?, Verdict::Held { .. }));
        let wrong = serde_json::json!({"properties": {"page": {"type": "string"}}});
        assert!(
            matches!(run(wrong, &search)?, Verdict::Refuted { counterexample } if counterexample.detail.contains("/page"))
        );
        assert!(
            matches!(run(asks, &form)?, Verdict::Refuted { counterexample } if counterexample.detail.contains("not JSON"))
        );
        Ok(())
    }

    /// A GraphQL operation as a client sends it: by POST with its name and document in a
    /// JSON body, or by GET with both in the query string.
    fn graphql(get: bool, name: &str, document: Option<&str>) -> HttpExchange {
        let mut sent = exchange(
            "https://api.shop.example/graphql",
            ("a", "b"),
            "",
            200,
            &serde_json::json!({}),
        );
        if get {
            let query = document.map(|d| {
                format!(
                    "&query={}",
                    d.replace(' ', "+").replace('{', "%7B").replace('}', "%7D")
                )
            });
            sent.request.method = "GET".into();
            sent.request.url = format!(
                "{}?operationName={name}{}",
                sent.request.url,
                query.unwrap_or_default()
            );
            sent.request.body = None;
        } else {
            let mut body = serde_json::json!({"operationName": name, "variables": {"user": 7}});
            match document {
                Some(document) => body["query"] = document.into(),
                None => {
                    body["extensions"] =
                        serde_json::json!({"persistedQuery": {"version": 1, "sha256Hash": "ab12"}});
                }
            }
            sent.request.body = Some(Body::Text(body.to_string()));
        }
        sent
    }

    fn operation_claim(
        endpoint: &str,
        name: &str,
        operation_type: OperationType,
        fields: &[&str],
    ) -> ClaimKind {
        ClaimKind::GraphqlOperation(ledger_core::GraphqlOperation {
            endpoint: endpoint.into(),
            operation: name.into(),
            operation_type,
            fields: fields.iter().map(|f| (*f).to_owned()).collect(),
        })
    }

    /// The claim checked on these captures, through `check_claim` as the server does.
    fn checked_on(claim: &ClaimKind, captures: &[HttpExchange]) -> Result<Verdict, CheckError> {
        let stored: Vec<(EvidenceId, Vec<u8>)> = (captures.iter())
            .map(|c| Ok((EvidenceId::of(&stored(c)?), stored(c)?)))
            .collect::<Result<_, CheckError>>()?;
        let raw: Vec<Raw<'_>> = (stored.iter())
            .map(|(id, bytes)| (id.clone(), EvidenceKind::HttpExchange, &bytes[..]))
            .collect();
        check_claim(&ClaimId::of(b"c"), claim, &raw, Duration::from_secs(5))
    }

    #[test]
    fn graphql_operation_claims_hold_and_refute_with_what_the_document_shows()
    -> Result<(), CheckError> {
        const CART: &str = "query GetCart($u: ID) { mine: cart(user: $u) { sku } ...Me ... on Query { cart { id } } } fragment Me on Query { me { name } }";
        let captures = [
            graphql(false, "GetCart", Some(CART)),
            graphql(true, "GetCart", Some(CART)),
        ];
        let claim = |kind, fields: &[&str]| {
            operation_claim("POST api.shop.example/graphql", "GetCart", kind, fields)
        };
        let get = |kind, fields: &[&str]| {
            operation_claim("GET api.shop.example/graphql", "GetCart", kind, fields)
        };
        let refuted = |verdict: Verdict| match verdict {
            Verdict::Refuted { counterexample } => counterexample.detail,
            other => format!("{other:?}"),
        };
        // Fields are read by name through aliases, inline fragments and spread fragments.
        let held = |verdict| matches!(verdict, Verdict::Held { runs, .. } if runs.get() == 1);
        assert!(held(checked_on(
            &claim(OperationType::Query, &["cart", "me"]),
            &captures[..1]
        )?));
        assert!(held(checked_on(
            &get(OperationType::Query, &["cart", "me"]),
            &captures[1..]
        )?));
        assert_eq!(
            refuted(checked_on(
                &claim(OperationType::Mutation, &["cart", "me"]),
                &captures[..1]
            )?),
            "`GetCart` is a query"
        );
        assert_eq!(
            refuted(checked_on(
                &claim(OperationType::Query, &["cart"]),
                &captures[..1]
            )?),
            "`GetCart` selects `cart`, `me` at the root"
        );
        let query = claim(OperationType::Query, &["cart"]);
        for (document, detail) in [
            (
                "query Other { cart } { me }",
                "the document holds no operation `GetCart`, only `Other`, an unnamed one",
            ),
            (
                "query GetCart { ...Gone }",
                "the document spreads fragment `Gone`, which it does not define",
            ),
            (
                "query GetCart { cart(token: \"s3cret\" }",
                "the document does not parse: Parse error at 1:38",
            ),
        ] {
            let sent = graphql(false, "GetCart", Some(document));
            assert_eq!(refuted(checked_on(&query, &[sent])?), detail, "{document}");
        }
        Ok(())
    }

    #[test]
    fn a_graphql_operation_claim_is_about_the_requests_that_name_it_with_a_document()
    -> Result<(), CheckError> {
        let claim = operation_claim(
            "POST api.shop.example/graphql",
            "GetCart",
            OperationType::Query,
            &["cart"],
        );
        let cart = graphql(false, "GetCart", Some("query GetCart { cart }"));
        let add = graphql(false, "AddItem", Some("mutation AddItem { add }"));
        let persisted = graphql(false, "GetCart", None);
        assert!(is_about(&claim, &cart));
        assert!(!is_about(&claim, &add) && !is_about(&claim, &persisted));
        // Given as evidence anyway, each is refused with what it is.
        for (capture, what) in [
            (&add, "does not name operation `GetCart`"),
            (&persisted, "as a persisted query does"),
        ] {
            let refused = checked_on(&claim, &[cart.clone(), capture.clone()]);
            assert!(
                matches!(&refused, Err(CheckError::NotApplicable(_, why)) if why.contains(what)),
                "{refused:?}"
            );
        }
        // The index rules out another operation before the capture is read, and the
        // claim covers the row of its own operation only.
        let captured = [&cart, &add, &persisted].map(Indexed::of);
        let endpoint = Endpoint::parse("POST api.shop.example/graphql")
            .map_err(|e| CheckError::InvalidClaim(e.into()))?;
        let never = || Err::<HttpExchange, ()>(());
        assert_eq!(
            capture_for(&claim, &endpoint, &captured[1], never),
            Ok(None)
        );
        assert_eq!(capture_for(&claim, &endpoint, &captured[0], never), Err(()));
        let groups = traffic::group(&captured);
        let stored = [cart, add, persisted];
        let covered = covered(&groups, &captured, &[&claim], |at| {
            Ok::<_, ()>(stored[at].clone())
        });
        let rows: Vec<(&str, bool)> = groups
            .iter()
            .map(|g| g.endpoint.as_str())
            .zip(covered.unwrap_or_default())
            .collect();
        assert_eq!(
            rows,
            [
                (
                    "POST api.shop.example/graphql body.operationName=AddItem",
                    false
                ),
                (
                    "POST api.shop.example/graphql body.operationName=GetCart",
                    true
                ),
            ]
        );
        Ok(())
    }

    #[test]
    fn documents_past_the_limits_are_not_read() -> Result<(), CheckError> {
        let claim = operation_claim("POST /graphql", "Q", OperationType::Query, &["a"]);
        let sent = |document: String| {
            let mut sent = graphql(false, "Q", Some(&document));
            sent.request.url = "/graphql".into();
            sent
        };
        let nested = |depth: usize| {
            sent(format!(
                "query Q {{ a {}{} }}",
                "{ a ".repeat(depth),
                "}".repeat(depth)
            ))
        };
        let unread = [
            sent(format!("query Q {{ a }} #{}", "x".repeat(MAX_DOCUMENT))),
            nested(10_000),
            sent("query Q { a(s: \"\"\"\n  x\n \u{3000}y\n\"\"\") }".into()),
        ];
        for capture in &unread {
            let verdict = checked_on(&claim, &[sent("query Q { a }".into()), capture.clone()])?;
            assert!(
                matches!(verdict, Verdict::Inconclusive { .. }),
                "{verdict:?}"
            );
        }
        // What is not read hides no refutation, and a document of real depth is read.
        let wrong = sent("query Q { b }".into());
        let verdict = checked_on(&claim, &[wrong, unread[1].clone()])?;
        assert!(matches!(verdict, Verdict::Refuted { .. }), "{verdict:?}");
        let verdict = checked_on(&claim, &[nested(45)])?;
        assert!(matches!(verdict, Verdict::Held { .. }), "{verdict:?}");
        Ok(())
    }

    #[test]
    fn a_document_the_parser_panics_on_is_not_read() {
        // The block string the pre-check keeps from the parser, given to it directly:
        // graphql-parser 0.4.1 panics on it, and the panic is caught.
        let panics = "query Q { a(s: \"\"\"\n  x\n \u{3000}y\n\"\"\") }";
        assert!(parse_document(panics).is_none());
        assert!(parse_document("query Q { a }").is_some_and(|parsed| parsed.is_ok()));
        let broken = parse_document("query Q { a(");
        assert!(broken.is_some_and(|parsed| parsed.is_err()));
    }

    #[test]
    fn status_claims_hold_refute_and_skip_unanswered_requests() -> Result<(), CheckError> {
        let claim = |statuses: &[u16]| {
            ClaimKind::StatusSet(ledger_core::StatusSet {
                endpoint: "POST /crates/{name}".into(),
                statuses: statuses.iter().copied().collect(),
            })
        };
        let found = stored(&exchange(
            "/crates/serde",
            ("a", "b"),
            "",
            200,
            &serde_json::json!({}),
        ))?;
        let missing = stored(&exchange(
            "/crates/nope",
            ("a", "b"),
            "",
            404,
            &serde_json::json!({}),
        ))?;
        let mut unanswered = exchange("/crates/slow", ("a", "b"), "", 200, &serde_json::json!({}));
        unanswered.response = None;
        let unanswered = stored(&unanswered)?;
        let run = |claim: &ClaimKind, captures: &[&Vec<u8>]| {
            let raw: Vec<Raw<'_>> = (captures.iter())
                .map(|bytes| {
                    (
                        EvidenceId::of(bytes),
                        EvidenceKind::HttpExchange,
                        &bytes[..],
                    )
                })
                .collect();
            check_claim(&ClaimId::of(b"c"), claim, &raw, Duration::from_secs(5))
        };
        assert!(matches!(
            run(&claim(&[200, 404]), &[&found, &missing])?,
            Verdict::Held { .. }
        ));
        assert!(matches!(
            run(&claim(&[200]), &[&found, &missing])?,
            Verdict::Refuted { counterexample } if counterexample.detail == "answered 404"
        ));
        assert!(matches!(
            run(&claim(&[200]), &[&unanswered]),
            Err(CheckError::NotApplicable(..))
        ));
        Ok(())
    }

    /// Trial 1's `.HL3` files: a count, then that many 4-byte entity indices, and nothing else.
    #[test]
    fn record_arrays_follow_their_count() -> Result<(), CheckError> {
        let claim = ledger_core::RecordArray {
            type_name: "EntityList".into(),
            count_offset: 0,
            count_len: 4,
            first: 4,
            stride: 4,
            fields: vec![FieldLayout {
                name: "index".into(),
                offset: 0,
                len: 4,
                is: Some(FieldKind::Uint { min: 1, max: 4095 }),
            }],
            exact: true,
        };
        let file = |count: u32, values: &[u32]| {
            let mut bytes = count.to_le_bytes().to_vec();
            for v in values {
                bytes.extend(v.to_le_bytes());
            }
            bytes
        };
        let verdict =
            |bytes: Vec<u8>| RecordArrayChecker.check(&claim, &[item(b"e", &bytes[..])], soon());
        let detail = |bytes: Vec<u8>| match verdict(bytes) {
            Ok(Verdict::Refuted { counterexample }) => counterexample.detail,
            other => format!("{other:?}"),
        };
        assert!(matches!(
            verdict(file(3, &[1, 183, 320]))?,
            Verdict::Held { .. }
        ));
        assert!(
            matches!(verdict(file(0, &[]))?, Verdict::Held { .. }),
            "an empty list is a list"
        );
        assert!(detail(file(4, &[1, 183, 320])).starts_with("the count is 4, which needs more"));
        assert!(detail(file(2, &[1, 183, 320])).contains("4 more bytes follow"));
        assert!(detail(file(3, &[1, 183, 9000])).starts_with("record 2: field `index`"));
        assert!(detail(file(u32::MAX, &[1])).starts_with("the count is 4294967295"));
        Ok(())
    }

    /// Trial 1's directory entries: a name, a size, then exactly that many bytes of data.
    #[test]
    fn field_relations_hold_and_refute() {
        use ledger_core::{FieldRelation, IntField, Relation};
        // 8 bytes of name, a 4-byte size, a 4-byte header length, then the data.
        let entry = |size: u32, data: usize| {
            let mut bytes = b"c1a0.HL1".to_vec();
            bytes.extend(size.to_le_bytes());
            bytes.extend(16u32.to_le_bytes());
            bytes.extend(vec![0xAB; data]);
            bytes
        };
        let claim = |offset, equals| FieldRelation {
            type_name: "Entry".into(),
            field: IntField { offset, len: 4 },
            equals,
        };
        let detail = |claim: &FieldRelation, bytes: &[u8]| match RelationChecker.check(
            claim,
            &[item(b"e", bytes)],
            soon(),
        ) {
            Ok(Verdict::Refuted { counterexample }) => counterexample.detail,
            Ok(Verdict::Held { .. }) => "held".to_owned(),
            other => format!("{other:?}"),
        };
        let size_is_rest = claim(8, Relation::BytesAfter { from: 16 });
        assert_eq!(detail(&size_is_rest, &entry(40, 40)), "held");
        assert_eq!(
            detail(&size_is_rest, &entry(40, 39)),
            "the value at +0x8 is 40, but the number of bytes after +0x10 is 39"
        );
        assert_eq!(
            detail(&claim(8, Relation::BytesAfter { from: 99 }), &entry(40, 40)),
            "+0x63 lies outside the snapshot"
        );
        // size + header length = the whole entry
        let whole = Relation::Sum {
            fields: vec![IntField { offset: 8, len: 4 }],
            plus: 0,
        };
        assert_eq!(detail(&claim(12, whole), &entry(16, 5)), "held");
        let sum = Relation::Sum {
            fields: vec![
                IntField { offset: 8, len: 4 },
                IntField { offset: 12, len: 4 },
            ],
            plus: 0,
        };
        let mut total = entry(40, 40);
        total.extend(56u32.to_le_bytes());
        assert_eq!(detail(&claim(56, sum), &total), "held");
        assert_eq!(
            detail(&claim(56, Relation::SnapshotLength), &total),
            "the value at +0x38 is 56, but the snapshot's length is 60"
        );
    }

    /// Trial 1's save body: (size, token, value) records, as in `04 00 21 0b 03 00 00 00`.
    #[test]
    fn tagged_records_are_walked_to_their_end() {
        let record = |tag: u16, value: &[u8]| {
            let mut bytes = u16::try_from(value.len())
                .unwrap_or(0)
                .to_le_bytes()
                .to_vec();
            bytes.extend(tag.to_le_bytes());
            bytes.extend(value);
            bytes
        };
        let body = [
            record(2849, &[3, 0, 0, 0]),
            record(892, &[12, 0, 0, 0]),
            record(1920, b"c1a1f\0\0\0"),
        ]
        .concat();
        let claim = |count, tags: &[u64]| ledger_core::TaggedRecords {
            type_name: "GameHeader".into(),
            start: 0,
            size_len: 2,
            tag_len: 2,
            count,
            tags: tags.iter().copied().collect(),
        };
        let detail = |claim: &ledger_core::TaggedRecords, bytes: &[u8]| match TaggedRecordsChecker
            .check(claim, &[item(b"e", bytes)], soon())
        {
            Ok(Verdict::Refuted { counterexample }) => counterexample.detail,
            Ok(Verdict::Held { .. }) => "held".to_owned(),
            other => format!("{other:?}"),
        };
        assert_eq!(detail(&claim(None, &[]), &body), "held");
        assert_eq!(detail(&claim(Some(3), &[2849, 892, 1920]), &body), "held");
        assert_eq!(
            detail(&claim(Some(2), &[2849, 892]), &body),
            "held",
            "a count stops the walk early"
        );
        assert_eq!(
            detail(&claim(None, &[2849, 892]), &body),
            "record 2 at +0x10 has tag 1920, which is not a claimed tag"
        );
        assert_eq!(
            detail(&claim(Some(4), &[]), &body),
            "record 3 at +0x1c runs past the end of the snapshot"
        );
        // One byte short: the last record claims more than is left, and a stray byte is not a record.
        assert_eq!(
            detail(&claim(None, &[]), &body[..body.len() - 1]),
            "record 2 at +0x10 claims 8 bytes of value, but 7 remain"
        );
        let stray = [body.clone(), vec![0xFF]].concat();
        assert_eq!(
            detail(&claim(None, &[]), &stray),
            "record 3 at +0x1c runs past the end of the snapshot"
        );
    }

    /// Trial 1's token table: a fixed number of strings, most of them empty, in a fixed region.
    #[test]
    fn string_tables_are_counted_and_read() {
        let claim = |len, count, min_chars| ledger_core::StringTable {
            type_name: "TokenTable".into(),
            start: 4,
            len,
            count,
            min_chars,
        };
        let detail = |claim: &ledger_core::StringTable, bytes: &[u8]| match StringTableChecker
            .check(claim, &[item(b"e", bytes)], soon())
        {
            Ok(Verdict::Refuted { counterexample }) => counterexample.detail,
            Ok(Verdict::Held { .. }) => "held".to_owned(),
            other => format!("{other:?}"),
        };
        // Four header bytes, then "", "mapName", "", "GENT", then two bytes of something else.
        let file = b"JSAV\0mapName\0\0GENT\0\x07\x08";
        assert_eq!(detail(&claim(Some(15), 4, 0), file), "held");
        assert_eq!(
            detail(&claim(Some(15), 5, 0), file),
            "the region holds 4 strings, not 5"
        );
        assert_eq!(
            detail(&claim(Some(15), 4, 1), file),
            "string 0 has 0 characters, fewer than 1"
        );
        assert_eq!(
            detail(&claim(Some(14), 4, 0), file),
            "the region does not end with a NUL"
        );
        assert_eq!(
            detail(&claim(None, 4, 0), file),
            "the region does not end with a NUL"
        );
        assert_eq!(
            detail(&claim(Some(99), 4, 0), file),
            "the region lies outside the snapshot"
        );
        let binary = b"JSAV\0map\xffName\0";
        assert_eq!(
            detail(&claim(None, 2, 0), binary),
            "string 1 is not printable text"
        );
    }

    /// A snapshot nobody was watching when it was taken.
    fn plain(bytes: &[u8]) -> Snapshot<'_> {
        Snapshot {
            bytes,
            observed: BTreeMap::new(),
        }
    }

    /// A capture of 12 bytes: hp 73 as a u32, armor 21.25 as an f32, then a signed -1
    /// nobody watched. The human saw 73 HP, armor between 20.5 and 21.5, and 12 rounds.
    fn live_capture() -> Result<(Vec<u8>, Vec<u8>), CheckError> {
        let seen =
            |name: &str, min: f64, max: f64| (name.to_owned(), ledger_core::Observed { min, max });
        let capture = ledger_core::Capture {
            process: "game".into(),
            pid: 4242,
            address: 0x7f00_1000,
            observed: BTreeMap::from([
                seen("hp", 73.0, 73.0),
                seen("armor", 20.5, 21.5),
                seen("ammo", 12.0, 12.0),
            ]),
        };
        let mut memory = 73u32.to_le_bytes().to_vec();
        memory.extend_from_slice(&21.25f32.to_le_bytes());
        memory.extend_from_slice(&(-1i32).to_le_bytes());
        let stored =
            (capture.encode(&memory)).map_err(|e| CheckError::InvalidClaim(e.to_string()))?;
        Ok((stored, memory))
    }

    #[test]
    fn a_layout_must_read_what_was_seen_at_a_live_capture() -> Result<(), CheckError> {
        let (stored, _) = live_capture()?;
        let field = |name: &str, offset, len, is| ledger_core::FieldLayout {
            name: name.into(),
            offset,
            len,
            is,
        };
        let float = Some(FieldKind::Float {
            min: -1000,
            max: 1000,
        });
        let detail = |fields: Vec<ledger_core::FieldLayout>| {
            let claim = ClaimKind::MemoryLayout(MemoryLayout {
                type_name: "Player".into(),
                size: 12,
                fields,
            });
            let evidence = [(
                EvidenceId::of(&stored),
                EvidenceKind::LiveSnapshot,
                &stored[..],
            )];
            match check_claim(
                &ClaimId::of(b"c"),
                &claim,
                &evidence,
                Duration::from_secs(5),
            ) {
                Ok(Verdict::Refuted { counterexample }) => counterexample.detail,
                Ok(Verdict::Held { .. }) => "held".to_owned(),
                other => format!("{other:?}"),
            }
        };
        // The layout that is right, and one that names nothing that was seen.
        let right = vec![field("hp", 0, 4, None), field("armor", 4, 4, float)];
        assert_eq!(detail(right), "held");
        assert_eq!(detail(vec![field("health", 4, 4, None)]), "held");
        // hp placed where the armor is, and where the signed number is.
        assert_eq!(
            detail(vec![field("hp", 4, 4, None)]),
            "field `hp` at +0x4 reads 1101660160, but 73 was seen when the capture was taken"
        );
        let signed = Some(FieldKind::Int { min: -5, max: 5 });
        assert_eq!(
            detail(vec![field("hp", 8, 4, signed)]),
            "field `hp` at +0x8 reads -1, but 73 was seen when the capture was taken"
        );
        assert_eq!(
            detail(vec![field("ammo", 0, 3, None)]),
            "field `ammo` is 3 bytes, which reads as no number; 12 was seen when the capture was taken"
        );
        Ok(())
    }

    #[test]
    fn other_snapshot_claims_read_the_bytes_of_a_live_capture() -> Result<(), CheckError> {
        let (stored, memory) = live_capture()?;
        let format = ClaimKind::Format(ledger_core::Format {
            type_name: "Player".into(),
            spec: serde_json::json!({"seq": [{"id": "hp", "type": "u4le", "valid": 73}]}),
            exact: false,
        });
        let check = |bytes: &[u8]| {
            let evidence = [(EvidenceId::of(bytes), EvidenceKind::LiveSnapshot, bytes)];
            check_claim(
                &ClaimId::of(b"f"),
                &format,
                &evidence,
                Duration::from_secs(5),
            )
        };
        assert!(matches!(check(&stored)?, Verdict::Held { .. }));
        // The bytes without the line that says what they are do not count as a capture.
        assert!(matches!(check(&memory), Err(CheckError::Malformed(..))));
        Ok(())
    }

    fn format_detail(claim: &ledger_core::Format, bytes: &[u8]) -> String {
        match FormatChecker.check(claim, &[item(b"e", bytes)], soon()) {
            Ok(Verdict::Refuted { counterexample }) => counterexample.detail,
            Ok(Verdict::Held { .. }) => "held".to_owned(),
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn formats_are_read_to_the_first_disagreement() {
        let claim = |exact| ledger_core::Format {
            type_name: "TokenTable".into(),
            spec: serde_json::json!({
                "meta": {"endian": "le", "encoding": "ASCII"},
                "seq": [
                    {"id": "magic", "contents": "JSAV"},
                    {"id": "count", "type": "u2", "valid": {"max": 4}},
                    {"id": "records", "type": "record", "repeat": "expr", "repeat-expr": "count"},
                    {"id": "names", "type": "strz", "repeat": "expr", "repeat-expr": "count"}
                ],
                "types": {"record": {"seq": [
                    {"id": "kind", "type": "u1", "valid": {"any-of": [1, 2]}},
                    {"id": "len", "type": "u1"}
                ]}}
            }),
            exact,
        };
        let detail = format_detail;
        // The names start where the records end, which the count decides.
        let file = b"JSAV\x02\x00\x01\x05\x02\x03alpha\0map\0";
        assert_eq!(detail(&claim(true), file), "held");
        assert_eq!(
            detail(&claim(false), b"JSAW\x02\x00"),
            "at +0x0, `magic` is 4a534157, not 4a534156"
        );
        assert_eq!(
            detail(&claim(false), b"JSAV\x09\x00"),
            "at +0x4, `count` is 9, over the most allowed, 4"
        );
        assert_eq!(
            detail(&claim(false), b"JSAV\x02\x00\x01\x05\x07\x03alpha\0map\0"),
            "at +0x8, `records[1].kind` is 7, not one of 1, 2"
        );
        assert_eq!(
            detail(&claim(false), b"JSAV\x02\x00\x01\x05\x02\x03alpha\0map"),
            "at +0x10, `names[1]` has no NUL before the end"
        );
        assert_eq!(
            detail(&claim(false), b"JSAV\x02\x00\x01"),
            "at +0x7, `records[0].len` needs 1 bytes, 0 are left"
        );
        assert_eq!(detail(&claim(false), b"JSAV\x00\x00more"), "held");
        assert_eq!(
            detail(&claim(true), b"JSAV\x00\x00more"),
            "the top-level fields end at +0x6, the file at +0xa"
        );
    }

    #[test]
    fn a_check_survives_a_hostile_description_or_file() {
        let detail = format_detail;
        let file = b"JSAV\x02\x00\x01\x05\x02\x03alpha\0map\0";
        // What a hostile file or description could use to crash a check is refused instead.
        let hostile = |instances: serde_json::Value| ledger_core::Format {
            type_name: "TokenTable".into(),
            spec: serde_json::json!({
                "seq": [
                    {"id": "count", "type": "u1"},
                    {"id": "items", "type": "item", "repeat": "expr", "repeat-expr": "count"}
                ],
                "instances": instances,
                "types": {"item": {
                    "seq": [{"id": "next", "type": "u1"}],
                    "instances": {"depth": {
                        "value": "next == 255 ? 0 : _parent.items[next].depth + 1"
                    }}
                }}
            }),
            exact: false,
        };
        // Each item names the next one, so the first rests on all the others.
        let chain = |len: u8| {
            let mut file = vec![len];
            file.extend(1..len);
            file.push(255);
            file
        };
        let plain = hostile(serde_json::json!({}));
        assert_eq!(detail(&plain, &chain(50)), "held");
        assert_eq!(
            detail(&plain, &chain(100)),
            "`items[64].depth` rests on more than 64 other instances"
        );
        let least = "(0 - 170141183460469231731687303715884105727 - 1)";
        let overflow = hostile(serde_json::json!({
            "rem": {"value": format!("{least} % (0 - 1)")}
        }));
        assert_eq!(
            detail(&overflow, &chain(1)),
            "a number too large to compute with"
        );

        // A description that never moves forward is stopped, and the file then says nothing.
        let stuck = ledger_core::Format {
            type_name: "TokenTable".into(),
            spec: serde_json::json!({"seq": [
                {"id": "magic", "contents": "J"},
                {"id": "pad", "size": 0, "repeat": "eos"}
            ]}),
            exact: false,
        };
        assert!(
            detail(&stuck, file).starts_with("Ok(Inconclusive { reason: \"a file holds more than")
        );
        assert_eq!(detail(&stuck, b"J"), "held");
    }

    #[test]
    fn response_header_claims_hold_refute_and_keep_the_value_out() -> Result<(), CheckError> {
        let claim = |header: &str, value: serde_json::Value| ledger_core::ResponseHeader {
            endpoint: "POST /login".into(),
            status: 200,
            header: header.into(),
            value,
        };
        let mut capture = exchange("/login", ("a", "b"), "", 200, &serde_json::json!({}));
        if let Some(response) = &mut capture.response {
            let line = |name: &str, value: &str| Header {
                name: name.into(),
                value: value.into(),
            };
            response.headers = vec![
                line("Set-Cookie", "theme=dark"),
                line("set-cookie", "session=s3cret; HttpOnly"),
                line("Strict-Transport-Security", "max-age=63072000"),
            ];
        }
        let verdict =
            |claim| ResponseHeaderChecker.check(&claim, &[item(b"e", capture.clone())], soon());
        assert!(matches!(
            verdict(claim(
                "strict-transport-security",
                serde_json::json!({"pattern": "^max-age="})
            ))?,
            Verdict::Held { .. }
        ));
        // Two cookies are set; the claim holds if one of them matches.
        assert!(matches!(
            verdict(claim(
                "set-cookie",
                serde_json::json!({"pattern": "HttpOnly"})
            ))?,
            Verdict::Held { .. }
        ));
        let Verdict::Refuted { counterexample } = verdict(claim(
            "set-cookie",
            serde_json::json!({"pattern": "Secure"}),
        ))?
        else {
            return Err(CheckError::InvalidClaim("expected a refutation".into()));
        };
        assert!(
            !counterexample.detail.contains("s3cret"),
            "{}",
            counterexample.detail
        );
        assert!(
            matches!(verdict(claim("x-frame-options", serde_json::json!(true)))?, Verdict::Refuted { counterexample } if counterexample.detail.ends_with("missing"))
        );
        Ok(())
    }

    /// A made-up save header: magic, version 113, a size, a float time, a map name,
    /// padding and a pointer.
    fn save_header(size: u32, time: f32, map: [u8; 8]) -> Vec<u8> {
        let mut bytes = b"JSAV".to_vec();
        bytes.extend(113u32.to_le_bytes());
        bytes.extend(size.to_le_bytes());
        bytes.extend(time.to_le_bytes());
        bytes.extend(map);
        bytes.extend([0; 4]);
        bytes.extend(0x0804_9000_u32.to_le_bytes());
        bytes
    }

    /// Seeded errors for layouts: one field of the true claim moved or retyped at a time.
    #[test]
    fn seeded_wrong_layouts_are_refuted() -> Result<(), CheckError> {
        let headers = [
            save_header(8544, 12.5, *b"c1a0\0\0\0\0"),
            save_header(512, 903.0, *b"c2a4e\0zz"),
        ];
        let field = |name: &str, offset, len, is| FieldLayout {
            name: name.into(),
            offset,
            len,
            is: Some(is),
        };
        let truth = vec![
            field("magic", 0, 4, FieldKind::Bytes("4a534156".into())),
            field("version", 4, 4, FieldKind::Uint { min: 113, max: 113 }),
            field(
                "size",
                8,
                4,
                FieldKind::Int {
                    min: 1,
                    max: 1 << 20,
                },
            ),
            field(
                "time",
                12,
                4,
                FieldKind::Float {
                    min: 0,
                    max: 100_000,
                },
            ),
            field("map", 16, 8, FieldKind::Text { min: 3 }),
            field("pad", 24, 4, FieldKind::Zero),
            field(
                "next",
                28,
                4,
                FieldKind::Pointer {
                    min: 0x0804_8000,
                    max: 0x0805_0000,
                },
            ),
        ];
        let layout = |fields: Vec<FieldLayout>| {
            ClaimKind::MemoryLayout(MemoryLayout {
                type_name: "SaveHeader".into(),
                size: 32,
                fields,
            })
        };
        // Each wrong claim changes one field of the true one.
        let wrong = |at: usize, offset, is| {
            let mut fields = truth.clone();
            fields[at].offset = offset;
            fields[at].is = Some(is);
            layout(fields)
        };
        let seeded = [
            wrong(0, 0, FieldKind::Bytes("56415356".into())),
            wrong(1, 4, FieldKind::Uint { min: 112, max: 112 }),
            wrong(1, 8, FieldKind::Uint { min: 113, max: 113 }),
            wrong(2, 8, FieldKind::Int { min: 1, max: 1000 }),
            wrong(2, 8, FieldKind::OneOf([8544].into())),
            wrong(
                3,
                8,
                FieldKind::Float {
                    min: 0,
                    max: 100_000,
                },
            ),
            wrong(4, 12, FieldKind::Text { min: 1 }),
            wrong(4, 16, FieldKind::Text { min: 6 }),
            wrong(5, 20, FieldKind::Zero),
            wrong(
                6,
                28,
                FieldKind::Pointer {
                    min: 0x4000_0000,
                    max: 0x5000_0000,
                },
            ),
            ClaimKind::MemoryLayout(MemoryLayout {
                type_name: "SaveHeader".into(),
                size: 33,
                fields: truth.clone(),
            }),
        ];
        let kind = EvidenceKind::MemorySnapshot;
        assert_eq!(refuted(&[layout(truth.clone())], kind, &headers)?, 0);
        assert_eq!(refuted(&seeded, kind, &headers)?, seeded.len());
        // A claim that only places fields asserts nothing a snapshot can contradict.
        let mut placed = truth.clone();
        for f in &mut placed {
            f.is = None;
        }
        placed[1].offset = 5;
        placed[1].len = 3;
        assert_eq!(refuted(&[layout(placed)], kind, &headers)?, 0);
        Ok(())
    }

    #[test]
    fn call_edges_replay_on_a_rizin_export() -> Result<(), Box<dyn std::error::Error>> {
        // What Rizin prints, one line per command, cut down to three functions. `main`
        // calls an import through its relocation, calls a function, jumps inside itself,
        // jumps into a piece of itself that Rizin split off as a function, and ends by
        // jumping to another import. The piece ends by jumping to the function `main` calls.
        let output = br#"{"bintype":"elf","arch":"x86"}
            {"md5":"b6","sha256":"31"}
            [{"ordinal":1,"name":"setlocale"},{"ordinal":2,"name":"free"},{"name":"exit"}]
            [{"name":"setlocale","vaddr":40864},{"name":"free","vaddr":40568},
                {"name":"exit","vaddr":40900}]
            [{"offset":9344,"name":"main","size":262,"callrefs":[
                {"from":9350,"to":40864,"type":"CALL"},
                {"from":9360,"to":9616,"type":"CALL"},
                {"from":9370,"to":9400,"type":"CODE"},
                {"from":9380,"to":40900,"type":"CODE"},
                {"from":9390,"to":9408,"type":"CODE"}]},
            {"offset":9408,"name":"fcn.000024c0","callrefs":[
                {"from":9412,"to":9616,"type":"CODE"}]},
            {"offset":9616,"name":"fcn.00002590","callrefs":[]}]"#;
        let facts = rizin_facts("rizin 0.9.1", output)?;
        assert_eq!(facts.tool, format!("rizin 0.9.1 ({RIZIN_COMMANDS})"));
        // Only imports that are called are kept.
        assert_eq!(
            facts.imports.iter().collect::<Vec<_>>(),
            [
                (&40864, &"setlocale".to_owned()),
                (&40900, &"exit".to_owned())
            ]
        );
        let stored = serde_json::to_vec(&facts)?;
        // Output cut short, or of a file with no code, is refused, not stored as empty facts.
        assert!(rizin_facts("rizin", &output[..90]).is_err());
        assert!(rizin_facts("rizin", br#"{"bintype":"elf"} {"sha256":"31"} [] [] []"#).is_err());
        // Rizin finds "functions" in any bytes; a file of no known format is refused.
        let text = br#"{"bintype":null} {"sha256":"31"} [] [] [{"offset":0,"name":"fcn.0"}]"#;
        assert!(rizin_facts("rizin", text).is_err());
        let check = |caller, callee, kind| {
            let claim = ClaimKind::CallEdge(ledger_core::CallEdge {
                binary: "true".into(),
                caller,
                callee,
            });
            let evidence = (EvidenceId::of(&stored), kind, &stored[..]);
            check_claim(
                &ClaimId::of(b"c"),
                &claim,
                &[evidence],
                Duration::from_secs(5),
            )
        };
        let detail = |caller, callee| match check(caller, callee, EvidenceKind::BinaryFacts) {
            Ok(Verdict::Held { .. }) => Ok(String::from("held")),
            Ok(Verdict::Refuted { counterexample }) => Ok(counterexample.detail),
            Ok(Verdict::Inconclusive { reason }) => Ok(format!("inconclusive: {reason}")),
            Err(e) => Err(e.to_string()),
        };
        let named = |name: &str| FunctionRef::Name(name.into());
        let at = FunctionRef::Address;
        assert_eq!(detail(named("main"), named("setlocale"))?, "held");
        assert_eq!(detail(at(9344), at(9616))?, "held");
        assert_eq!(detail(at(9344), named("fcn.00002590"))?, "held");
        // A jump out to an import is a tail call. A jump inside the function is not a
        // call, and an import nothing calls is not a callee.
        assert_eq!(detail(named("main"), named("exit"))?, "held");
        assert_eq!(
            detail(named("main"), at(9400))?,
            "`main` at 0x2480 does not call the function at 0x24b8 directly; its 3 direct calls go to: fcn.00002590, setlocale, exit"
        );
        // A jump into a piece Rizin split off is not a call either; a jump to a
        // function something calls is a tail call.
        // A jump to a function nothing calls is a tail call or a jump inside one function
        // that Rizin split in two. The export cannot tell, so the answer is neither.
        assert_eq!(
            detail(named("main"), named("fcn.000024c0"))?,
            "inconclusive: `main` jumps to `fcn.000024c0`, which nothing calls: a tail call, or a jump inside one function that the analysis split in two. The export cannot tell which"
        );
        assert_eq!(detail(at(9408), named("fcn.00002590"))?, "held");
        assert_eq!(
            detail(named("main"), named("free"))?,
            "`free` is neither a recovered function nor an import that is called"
        );
        assert_eq!(
            detail(named("fcn.00002590"), named("main"))?,
            "`fcn.00002590` at 0x2590 does not call `main` directly; it makes no direct calls"
        );
        // A function the tool did not recover is not evidence against a call from it.
        assert!(matches!(
            check(at(9345), named("main"), EvidenceKind::BinaryFacts),
            Err(CheckError::NotApplicable(..))
        ));
        assert!(matches!(
            check(
                named("main"),
                named("setlocale"),
                EvidenceKind::MemorySnapshot
            ),
            Err(CheckError::WrongEvidence(EvidenceKind::MemorySnapshot))
        ));
        Ok(())
    }

    #[test]
    fn a_technology_claim_holds_within_what_the_rules_read_on_its_host()
    -> Result<(), Box<dyn std::error::Error>> {
        let technology = |versions: &[&str]| ledger_core::Technology {
            versions: versions.iter().map(|&v| v.to_owned()).collect(),
            categories: BTreeSet::from(["Web servers".to_owned()]),
            exchanges: BTreeSet::from([EvidenceId::of(b"page")]),
        };
        let facts = TechnologyFacts {
            tool: "fingerprint 1, wappalyzergo v0.3.11".into(),
            session: EvidenceId::of(b"session"),
            hosts: BTreeMap::from([
                (
                    "shop.example".to_owned(),
                    BTreeMap::from([
                        ("Cloudflare".to_owned(), technology(&[])),
                        ("Nginx".to_owned(), technology(&["1.25.3"])),
                    ]),
                ),
                ("api.shop.example".to_owned(), BTreeMap::new()),
            ]),
        };
        let stored = serde_json::to_vec(&facts)?;
        let check = |host: &str, technology: &str, version: Option<&str>| {
            let claim = ClaimKind::UsesTechnology(ledger_core::UsesTechnology {
                host: host.into(),
                technology: technology.into(),
                version: version.map(Into::into),
            });
            let evidence = (
                EvidenceId::of(&stored),
                EvidenceKind::TechnologyFacts,
                &stored[..],
            );
            let limit = Duration::from_secs(5);
            match check_claim(&ClaimId::of(b"c"), &claim, &[evidence], limit) {
                Ok(Verdict::Held { .. }) => String::from("held"),
                Ok(Verdict::Refuted { counterexample }) => counterexample.detail,
                Ok(Verdict::Inconclusive { reason }) => format!("inconclusive: {reason}"),
                Err(e @ CheckError::NotApplicable(..)) => format!("not applicable: {e}"),
                Err(e) => format!("error: {e}"),
            }
        };
        assert_eq!(check("shop.example", "Nginx", Some("1.25.3")), "held");
        assert_eq!(check("Shop.Example", "nginx", None), "held");
        assert_eq!(check("shop.example", "Cloudflare", None), "held");
        assert_eq!(
            check("shop.example", "Nginx", Some("1.24.0")),
            "the rules read Nginx on `shop.example` with version 1.25.3, not 1.24.0"
        );
        assert_eq!(
            check("shop.example", "Cloudflare", Some("2")),
            "the rules read Cloudflare on `shop.example` with no version, not 2"
        );
        assert_eq!(
            check("shop.example", "Express", None),
            "the rules read no Express on `shop.example`; they read: Cloudflare, Nginx 1.25.3"
        );
        // A host that answered with nothing the rules know is read, and refutes.
        assert_eq!(
            check("api.shop.example", "Express", None),
            "the rules read no Express on `api.shop.example`; they read: nothing they know"
        );
        // Facts from a session the host never answered in say nothing about it.
        assert!(check("cdn.example", "Nginx", None).starts_with("not applicable: "));
        let claim = ClaimKind::UsesTechnology(ledger_core::UsesTechnology {
            host: "shop.example".into(),
            technology: "Nginx".into(),
            version: None,
        });
        let facts_as_exchange = (
            EvidenceId::of(&stored),
            EvidenceKind::HttpExchange,
            &stored[..],
        );
        assert!(matches!(
            check_claim(
                &ClaimId::of(b"c"),
                &claim,
                &[facts_as_exchange],
                Duration::from_secs(5)
            ),
            Err(CheckError::WrongEvidence(EvidenceKind::HttpExchange))
        ));
        Ok(())
    }

    /// Facts of the tests' pricing module as wasm-tools reads it, with one more export
    /// whose name differs from `total` only by case.
    fn pricing_facts() -> ModuleFacts {
        use module_facts::{Export, Import, Item};
        let import = |name: &str, item, signature: &str| Import {
            module: "env".into(),
            name: name.into(),
            item,
            signature: signature.into(),
        };
        let export = |name: &str, item, signature: &str| Export {
            name: name.into(),
            item,
            signature: signature.into(),
        };
        ModuleFacts {
            tool: ledger_core::ToolRef {
                id: "wasm-tools".into(),
                version: "1.263.0".into(),
            },
            module: EvidenceId::of(b"pricing"),
            imports: vec![
                import("now", Item::Func, "() -> (f64)"),
                import("log", Item::Func, "(i32, i32) -> ()"),
                import("memory", Item::Memory, "1"),
            ],
            exports: vec![
                export("tax_rate", Item::Global, "f32"),
                export("total", Item::Func, "(i32, i32) -> (i32)"),
                export("Totals", Item::Func, "() -> ()"),
                export("discount", Item::Func, "(f64) -> (f64)"),
            ],
            memories: vec!["1".into()],
            custom: BTreeSet::from(["name".into()]),
        }
    }

    #[test]
    fn a_module_interface_claim_holds_on_what_the_tool_read_in_the_module_at_its_address()
    -> Result<(), Box<dyn std::error::Error>> {
        use module_facts::Item;
        let at = "https://shop.example/pricing.wasm";
        let capture = |bytes: &[u8]| {
            use base64::engine::general_purpose::STANDARD;
            let lines = [
                serde_json::json!({"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["shop.example"]}}),
                serde_json::json!({"module": {"address": format!("{at}?v=2"), "bytes": STANDARD.encode(bytes)}}),
            ];
            Session::from_capture(lines.map(|l| l.to_string()).join("\n").as_bytes())
        };
        let (session, other) = (capture(b"pricing")?.record, capture(b"other")?.record);
        let stored = serde_json::to_vec(&pricing_facts())?;
        let check = |claim: ModuleInterface, sessions: &[&[u8]]| {
            let mut evidence = vec![(
                EvidenceId::of(&stored),
                EvidenceKind::ModuleFacts,
                &stored[..],
            )];
            let sessions = sessions
                .iter()
                .map(|s| (EvidenceId::of(s), EvidenceKind::Session, *s));
            evidence.extend(sessions);
            let claim = ClaimKind::ModuleInterface(claim);
            match check_claim(
                &ClaimId::of(b"c"),
                &claim,
                &evidence,
                Duration::from_secs(5),
            ) {
                Ok(Verdict::Held { .. }) => String::from("held"),
                Ok(Verdict::Refuted { counterexample }) => counterexample.detail,
                Ok(Verdict::Inconclusive { reason }) => format!("inconclusive: {reason}"),
                Err(e @ CheckError::NotApplicable(..)) => format!("not applicable: {e}"),
                Err(e) => format!("error: {e}"),
            }
        };
        let claim =
            |from: Option<&str>, name: &str, item, signature: Option<&str>| ModuleInterface {
                module: at.into(),
                direction: if from.is_some() {
                    Way::Import
                } else {
                    Way::Export
                },
                from: from.map(Into::into),
                name: name.into(),
                item,
                signature: signature.map(Into::into),
            };
        let given = [&session[..]];
        for held in [
            claim(None, "total", Item::Func, Some("(i32, i32) -> (i32)")),
            claim(None, "total", Item::Func, Some("(i32,i32)->(i32)")),
            claim(None, "total", Item::Func, None),
            claim(None, "tax_rate", Item::Global, Some("f32")),
            claim(Some("env"), "now", Item::Func, Some("() -> (f64)")),
            claim(Some("env"), "memory", Item::Memory, None),
        ] {
            assert_eq!(check(held.clone(), &given), "held", "{held:?}");
        }
        let refuted = [
            claim(None, "totl", Item::Func, None),
            claim(None, "total", Item::Func, Some("(i32) -> (i32)")),
            claim(None, "total", Item::Global, None),
            claim(Some("env"), "fetch", Item::Func, None),
            claim(Some("js"), "now", Item::Func, None),
            claim(None, "now", Item::Func, None),
        ]
        .map(|c| check(c, &given));
        assert_eq!(
            refuted,
            [
                "the module exports no `totl`; nearest: `total`, a func `(i32, i32) -> (i32)`; `Totals`, a func `() -> ()`; `tax_rate`, a global `f32`",
                "the module exports `total`, a func `(i32, i32) -> (i32)`, not `(i32) -> (i32)`",
                "the module exports `total`, a func `(i32, i32) -> (i32)`, not a global",
                "the module imports no `fetch` from `env`; nearest: `memory` from `env`, a memory `1`; `now` from `env`, a func `() -> (f64)`; `log` from `env`, a func `(i32, i32) -> ()`",
                "the module imports no `now` from `js`; nearest: `now` from `env`, a func `() -> (f64)`; `log` from `env`, a func `(i32, i32) -> ()`; `memory` from `env`, a memory `1`",
                "the module exports no `now`; nearest: `total`, a func `(i32, i32) -> (i32)`; `Totals`, a func `() -> ()`; `tax_rate`, a global `f32`",
            ]
        );
        // Facts of another module than the one the session loaded from the address, or
        // with no session to say which module was there, are not about the claim.
        let total = || claim(None, "total", Item::Func, None);
        assert!(check(total(), &[&other[..]]).starts_with("not applicable: "));
        assert!(check(total(), &[]).starts_with("not applicable: "));
        assert_eq!(check(total(), &[&other[..], &session[..]]), "held");
        Ok(())
    }

    /// Facts of four calls in `the bundle`, the script a session loaded from
    /// `main.4f2a.js`.
    fn bundle_facts() -> Result<CodeFacts, String> {
        use ledger_core::code_facts::Call;
        use ledger_core::source_tree::ModulePath;
        let call = |line: u32, method: Option<&str>, template: &str| -> Result<Call, String> {
            Ok(Call {
                module: ModulePath::new("module-318.js")?,
                line: std::num::NonZeroU32::new(line).ok_or("line 0")?,
                column: std::num::NonZeroU32::MIN,
                rule: "fetch".into(),
                method: method.map(Into::into),
                address: format!("`{template}`"),
                template: Some(template.into()),
            })
        };
        let tool = ledger_core::ToolRef {
            id: "ast-grep".into(),
            version: "0.51.3, rules 0".into(),
        };
        let cart = "https://api.shop.example/v1/cart/{}";
        let avatar = "https://api.shop.example/v1/user/{}/avatar";
        let calls = vec![
            call(3, Some("GET"), cart)?,
            call(6, None, "https://api.shop.example/v1/orders")?,
            call(9, Some("GET"), "/v1/search/{}.json")?,
            call(12, Some("GET"), avatar)?,
        ];
        CodeFacts::new(
            tool,
            EvidenceId::of(b"tree"),
            EvidenceId::of(b"the bundle"),
            calls,
        )
    }

    /// A script whose two functions are a module each, with the call of the second on a
    /// line of its own that is in no module.
    const APP: &str =
        "function get(e){return fetch(\"/api/cart/\"+e)}function show(){get(1)}\nshow();";
    const APP_JS: &str = "https://shop.example/app.js";

    /// Calls in `app.js`, each `(line, column, function)`, innermost first.
    type Calls<'a> = &'a [(u32, u32, &'a str)];

    /// A capture file of GET requests, each sent by its calls, read as the ledger reads one.
    fn recorded(requests: &[(&str, Calls<'_>)]) -> Result<ledger_core::session::Captured, String> {
        let app = format!("{APP_JS}?v=1");
        let mut lines = vec![
            serde_json::json!({"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["shop.example"]}}),
        ];
        for (at, (url, stack)) in (0_u64..).zip(requests) {
            let stack: Vec<_> = (stack.iter())
                .map(|(line, column, function)| serde_json::json!({"script": app, "line": line, "column": column, "function": function}))
                .collect();
            lines.push(serde_json::json!({"exchange": {"at": at, "page": "https://shop.example/", "stack": stack, "exchange": {"request": {"method": "GET", "url": url}, "response": {"status": 200}}}}));
        }
        lines.push(serde_json::json!({"script": {"address": app, "source": APP}}));
        let file: Vec<String> = lines.iter().map(ToString::to_string).collect();
        Session::from_capture(file.join("\n").as_bytes())
    }

    /// The tree recovered from [`APP`]: each function a module.
    fn app_tree() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        use ledger_core::source_tree::{Module, ModulePath, Split};
        let module = |range: std::ops::Range<u64>| Module {
            source: EvidenceId::of(b"m"),
            ranges: vec![range],
        };
        let modules = BTreeMap::from([
            (ModulePath::new("src/cart.js")?, module(0..45)),
            (ModulePath::new("src/show.js")?, module(45..68)),
        ]);
        let tool = ledger_core::ToolRef {
            id: "wakaru".into(),
            version: "1.17.0".into(),
        };
        let script = EvidenceId::of(APP.as_bytes());
        let tree = SourceTree::new(tool, script, "webpack5".into(), Split::Structural, modules)?;
        Ok(serde_json::to_vec(&tree)?)
    }

    /// A session and its requests to the cart, then `extra`.
    fn given<'a>(captured: &'a ledger_core::session::Captured, extra: &[Raw<'a>]) -> Vec<Raw<'a>> {
        let record = &captured.record;
        let mut raw = vec![(EvidenceId::of(record), EvidenceKind::Session, &record[..])];
        let cart = (captured.exchanges.iter())
            .filter(|e| !String::from_utf8_lossy(e).contains("/api/other"));
        raw.extend(cart.map(|e| (EvidenceId::of(e), EvidenceKind::HttpExchange, &e[..])));
        raw.extend_from_slice(extra);
        raw
    }

    /// How a `sent_from` claim on the cart fares on `raw`, each capture and the script
    /// called by what `named` calls them.
    fn sent_from_outcome(
        (module, function, script): (Option<&str>, Option<&str>, &str),
        raw: &[Raw<'_>],
        named: &BTreeMap<EvidenceId, String>,
    ) -> String {
        let claim = ClaimKind::SentFrom(SentFrom {
            endpoint: "GET shop.example/api/cart/{id}".into(),
            script: script.into(),
            module: module.map(Into::into),
            function: function.map(Into::into),
        });
        let name = |id: &EvidenceId| named.get(id).cloned().unwrap_or_default();
        match check_claim(&ClaimId::of(b"c"), &claim, raw, Duration::from_secs(5)) {
            Ok(Verdict::Held { runs, .. }) => format!("held on {runs}"),
            Ok(Verdict::Refuted { counterexample: c }) => {
                format!("refuted by {}: {}", name(&c.evidence), c.detail)
            }
            Ok(Verdict::Inconclusive { reason }) => format!("inconclusive: {reason}"),
            Err(CheckError::ScriptMissing(id)) => format!("no source given of {}", name(&id)),
            Err(CheckError::TreeMissing(id)) => format!("no tree given of {}", name(&id)),
            Err(CheckError::NotApplicable(id, what)) => {
                format!("not applicable, {}: {what}", name(&id))
            }
            Err(e) => format!("error: {e}"),
        }
    }

    /// Each capture of `captured` by the path it asked for, each session as "the
    /// session", and the script as `app.js`.
    fn names(
        captured: &[&ledger_core::session::Captured],
    ) -> Result<BTreeMap<EvidenceId, String>, serde_json::Error> {
        let mut named = BTreeMap::from([(EvidenceId::of(APP.as_bytes()), "app.js".to_owned())]);
        for captured in captured {
            named.insert(EvidenceId::of(&captured.record), "the session".into());
            for bytes in &captured.exchanges {
                let exchange: HttpExchange = serde_json::from_slice(bytes)?;
                let (_, path) = ledger_core::url_host_and_path(&exchange.request.url);
                named.insert(EvidenceId::of(bytes), path.to_owned());
            }
        }
        Ok(named)
    }

    /// Two requests to the cart sent by `get`, called by `show`, called at the top level.
    const CART_CALLS: Calls<'static> = &[(1, 24, "get"), (1, 62, "show"), (2, 1, "")];

    #[test]
    fn a_sent_from_claim_holds_when_every_recorded_request_has_a_call_in_its_script()
    -> Result<(), Box<dyn std::error::Error>> {
        let shop = recorded(&[
            ("https://shop.example/api/cart/1?token=s3cret", CART_CALLS),
            ("https://shop.example/api/cart/2", CART_CALLS),
        ])?;
        let page = recorded(&[("https://shop.example/api/cart/3", &[])])?;
        let past = recorded(&[("https://shop.example/api/cart/4", &[(9, 1, "get")])])?;
        let tree = app_tree()?;
        let source: Raw<'_> = (
            EvidenceId::of(APP.as_bytes()),
            EvidenceKind::Artifact,
            APP.as_bytes(),
        );
        let recovered: Raw<'_> = (EvidenceId::of(&tree), EvidenceKind::SourceTree, &tree[..]);
        let both = [source.clone(), recovered.clone()];
        let named = names(&[&shop, &page, &past])?;
        let outcome = |claim, raw: &[Raw<'_>]| sent_from_outcome(claim, raw, &named);
        let all = given(&shop, &both);
        let (cart, at) = (Some("src/cart.js"), |f: &str| format!("`{f}` at {APP_JS}"));
        let innermost = |modules: [&str; 3]| {
            let [inner, middle, outer] = modules;
            format!(
                "refuted by /api/cart/2: no call on its stack is where the claim says; innermost: {}:1:24{inner}, {}:1:62{middle}, (top level) at {APP_JS}:2:1{outer} (2 of 2 captures disagree; this is the smallest)",
                at("get"),
                at("show")
            )
        };
        let placed = innermost([" in src/cart.js", " in src/show.js", " in no module"]);
        let found = [
            (outcome((None, None, APP_JS), &all), "held on 2".to_owned()),
            (outcome((cart, None, APP_JS), &all), "held on 2".to_owned()),
            // Any call on the stack counts, not only the innermost.
            (outcome((Some("src/show.js"), Some("show"), APP_JS), &all), "held on 2".to_owned()),
            (outcome((None, Some("get"), APP_JS), &all), "held on 2".to_owned()),
            (outcome((Some("src/money.js"), None, APP_JS), &all), placed.clone()),
            // The module and the function are of one call.
            (outcome((cart, Some("show"), APP_JS), &all), placed),
            (outcome((None, Some("o"), APP_JS), &all), innermost(["", "", ""])),
            (outcome((None, None, "https://shop.example/vendor.js"), &all), innermost(["", "", ""])),
            (
                outcome((cart, None, APP_JS), &given(&page, &both)),
                "refuted by /api/cart/3: the browser sent it for the page itself, as it sends the page, a tag in it or a redirect: no call is on its stack".to_owned(),
            ),
            (
                outcome((cart, None, APP_JS), &given(&past, &both)),
                format!("inconclusive: the call {}:9:1 could not be placed in a module: its line and column are not in the script", at("get")),
            ),
            (outcome((cart, None, APP_JS), &given(&shop, &[source])), "no tree given of app.js".to_owned()),
            (outcome((cart, None, APP_JS), &given(&shop, &[recovered])), "no source given of app.js".to_owned()),
        ];
        for (found, expected) in &found {
            assert_eq!(found, expected);
        }
        Ok(())
    }

    /// A capture through a proxy of GET requests: its session records no call stacks.
    fn proxied(urls: &[&str]) -> Result<ledger_core::session::Captured, String> {
        let mut lines = vec![
            serde_json::json!({"session": {"tool": {"id": "mitmproxy", "version": "12.3.1"}, "approved": ["shop.example"], "no_stacks": true}}),
        ];
        for (at, url) in (0_u64..).zip(urls) {
            lines.push(serde_json::json!({"exchange": {"at": at, "page": url, "exchange": {"request": {"method": "GET", "url": url}, "response": {"status": 200}}}}));
        }
        let file: Vec<String> = lines.iter().map(ToString::to_string).collect();
        Session::from_capture(file.join("\n").as_bytes())
    }

    #[test]
    fn a_session_that_records_no_stacks_says_nothing_about_a_sent_from_claim()
    -> Result<(), Box<dyn std::error::Error>> {
        let shop = recorded(&[("https://shop.example/api/cart/1", CART_CALLS)])?;
        let proxy = proxied(&["https://shop.example/api/cart/2"])?;
        let named = names(&[&shop, &proxy])?;
        let outcome = |raw: &[Raw<'_>]| sent_from_outcome((None, None, APP_JS), raw, &named);
        let mut both = given(&shop, &[]);
        both.extend(given(&proxy, &[]));
        // Neither held on nor a counterexample: the browser's request alone decides.
        assert_eq!(outcome(&both), "held on 1");
        assert_eq!(
            outcome(&given(&proxy, &[])),
            "inconclusive: the sessions of these captures record no call stacks, as a capture through a proxy does; only a browser capture shows what sent a request"
        );
        Ok(())
    }

    #[test]
    fn evidence_that_records_no_stack_cannot_check_a_sent_from_claim()
    -> Result<(), Box<dyn std::error::Error>> {
        let shop = recorded(&[
            ("https://shop.example/api/cart/1", CART_CALLS),
            ("https://shop.example/api/other", &[]),
        ])?;
        let named = names(&[&shop])?;
        let outcome = |raw: &[Raw<'_>]| sent_from_outcome((None, None, APP_JS), raw, &named);
        let all = given(&shop, &[]);
        let other = (shop.exchanges.iter())
            .find(|e| String::from_utf8_lossy(e).contains("/api/other"))
            .ok_or("no other")?;
        let mut outside = all.clone();
        outside.push((
            EvidenceId::of(other),
            EvidenceKind::HttpExchange,
            &other[..],
        ));
        let secret = [
            all[0].clone(),
            (EvidenceId::of(b"k"), EvidenceKind::Secret, &b"k"[..]),
        ];
        let refused = [&outside[..], &all[1..], &all[..1], &secret].map(outcome);
        assert_eq!(
            refused,
            [
                "not applicable, /api/other: `GET https://shop.example/api/other`",
                "not applicable, /api/cart/1: a capture that no session given with it recorded",
                "not applicable, the session: a session that recorded none of the captures given with it",
                "error: Secret evidence cannot check this claim kind",
            ]
        );
        Ok(())
    }

    #[test]
    fn a_names_endpoint_claim_holds_on_the_calls_the_search_found_in_its_script()
    -> Result<(), Box<dyn std::error::Error>> {
        let main = "https://shop.example/static/js/main.4f2a.js";
        let capture = |source: &str| {
            let lines = [
                serde_json::json!({"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["shop.example"]}}),
                serde_json::json!({"script": {"address": format!("{main}?v=s3cret"), "source": source}}),
            ];
            Session::from_capture(lines.map(|l| l.to_string()).join("\n").as_bytes())
        };
        let (session, other) = (
            capture("the bundle")?.record,
            capture("another bundle")?.record,
        );
        let facts = bundle_facts()?;
        let stored = serde_json::to_vec(&facts)?;
        let check = |endpoint: &str, sessions: &[&[u8]]| {
            let claim = ClaimKind::NamesEndpoint(NamesEndpoint {
                script: main.into(),
                endpoint: endpoint.into(),
            });
            let mut evidence = vec![(
                EvidenceId::of(&stored),
                EvidenceKind::CodeFacts,
                &stored[..],
            )];
            evidence.extend(
                sessions
                    .iter()
                    .map(|s| (EvidenceId::of(s), EvidenceKind::Session, *s)),
            );
            let limit = Duration::from_secs(5);
            match check_claim(&ClaimId::of(b"c"), &claim, &evidence, limit) {
                Ok(Verdict::Held { .. }) => String::from("held"),
                Ok(Verdict::Refuted { counterexample }) => counterexample.detail,
                Ok(Verdict::Inconclusive { reason }) => format!("inconclusive: {reason}"),
                Err(e @ CheckError::NotApplicable(..)) => format!("not applicable: {e}"),
                Err(e) => format!("error: {e}"),
            }
        };
        let given = [&session[..]];
        for held in [
            "GET api.shop.example/v1/cart/{id}",
            "GET API.shop.example/v1/cart/me",
            "api.shop.example/v1/cart/{id}",
            "/v1/cart/{id}",
            "api.shop.example/v1/orders",
            "GET /v1/search/{query}",
            "/v1/search/shoes.json",
        ] {
            assert_eq!(check(held, &given), "held", "{held}");
        }
        assert_eq!(
            check("GET api.shop.example/v1/users/{id}", &given),
            "the code names no call to `GET api.shop.example/v1/users/{id}`; nearest: `GET api.shop.example/v1/cart/{}` at module-318.js:3:1, `api.shop.example/v1/orders` at module-318.js:6:1, `GET api.shop.example/v1/user/{}/avatar` at module-318.js:12:1"
        );
        // A method the code states otherwise is no match; one it does not state is unknown.
        assert!(
            check("DELETE api.shop.example/v1/cart/{id}", &given)
                .starts_with("the code names no call to `DELETE ")
        );
        assert_eq!(
            check("POST api.shop.example/v1/orders", &given),
            "inconclusive: the code names `api.shop.example/v1/orders` at module-318.js:6:1, which states no method: claim it without one"
        );
        assert_eq!(
            check("GET shop.example/v1/search/{q}", &given),
            "inconclusive: the code names `GET /v1/search/{}.json` at module-318.js:9:1, which states no host: claim it without one"
        );
        // Facts of another script than the one the session loaded from the address, or
        // with no session to say which script was there, are not about the claim.
        let elsewhere = |sessions: &[&[u8]]| check("GET api.shop.example/v1/cart/{id}", sessions);
        assert!(elsewhere(&[&other[..]]).starts_with("not applicable: "));
        assert!(elsewhere(&[]).starts_with("not applicable: "));
        assert_eq!(elsewhere(&[&other[..], &session[..]]), "held");
        Ok(())
    }

    /// A login, a token used, the token rotated, the new one used, and the old one used
    /// once more, as a capture file. Each exchange is a method, a path, the request's
    /// `Authorization` and the response's JSON body.
    fn login_session() -> Result<ledger_core::session::Captured, String> {
        let token = |t: &str| format!("Bearer tok-{t}");
        let sent: [(&str, &str, Option<String>, &str); 6] = [
            ("GET", "/v1/me", None, "{}"),
            (
                "POST",
                "/v1/login",
                None,
                r#"{"token": "tok-aaaaaaaaaaaa", "short": "abc"}"#,
            ),
            ("GET", "/v1/me", Some(token("aaaaaaaaaaaa")), "{}"),
            (
                "POST",
                "/v1/token",
                Some(token("aaaaaaaaaaaa")),
                r#"{"token": "tok-cccccccccccc"}"#,
            ),
            ("GET", "/v1/me", Some(token("cccccccccccc")), "{}"),
            ("GET", "/v1/orders", Some(token("aaaaaaaaaaaa")), "{}"),
        ];
        let mut lines = vec![
            serde_json::json!({"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["api.shop.example"]}}),
        ];
        for (at, (method, path, authorization, body)) in sent.into_iter().enumerate() {
            let headers: Vec<_> = (authorization.iter())
                .map(|value| serde_json::json!({"name": "authorization", "value": value}))
                .collect();
            let url = format!("https://api.shop.example{path}");
            lines.push(serde_json::json!({"exchange": {"at": at * 10, "page": "https://shop.example/", "exchange": {
                "request": {"method": method, "url": url, "headers": headers},
                "response": {"status": 200, "body": {"text": body}},
            }}}));
        }
        Session::from_capture(
            lines
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
                .as_bytes(),
        )
    }

    /// The captures of [`login_session`], each as evidence.
    fn stored_exchanges(captured: &ledger_core::session::Captured) -> Vec<Raw<'_>> {
        (captured.exchanges.iter())
            .map(|bytes| {
                (
                    EvidenceId::of(bytes),
                    EvidenceKind::HttpExchange,
                    &bytes[..],
                )
            })
            .collect()
    }

    /// A claim that requests to `endpoint` send at `place` what `source` gave at
    /// `source_place`, checked on every capture of the session it is about and the
    /// session, as `all_captures` gives them; the verdict as a line.
    fn flow_verdict(
        captured: &ledger_core::session::Captured,
        (endpoint, place): (&str, &str),
        (source, source_place): (&str, &str),
    ) -> String {
        let claim = ClaimKind::FlowsFrom(FlowsFrom {
            endpoint: endpoint.into(),
            place: place.into(),
            source: source.into(),
            source_place: source_place.into(),
        });
        let exchanges = stored_exchanges(captured);
        let about =
            |(_, _, bytes): &&Raw<'_>| http_exchange(bytes).is_ok_and(|e| is_about(&claim, &e));
        let mut evidence: Vec<Raw<'_>> = exchanges.iter().filter(about).cloned().collect();
        let record = &captured.record;
        evidence.push((EvidenceId::of(record), EvidenceKind::Session, &record[..]));
        match check_claim(
            &ClaimId::of(b"c"),
            &claim,
            &evidence,
            Duration::from_secs(5),
        ) {
            Ok(Verdict::Held { runs, skipped }) => {
                format!(
                    "held on {runs}, skipped {}",
                    skipped.map_or(0, NonZeroU64::get)
                )
            }
            Ok(Verdict::Refuted { counterexample: c }) => {
                let at = exchanges.iter().position(|(id, _, _)| *id == c.evidence);
                format!("refuted by exchange {at:?}: {}", c.detail)
            }
            Ok(Verdict::Inconclusive { reason }) => format!("inconclusive: {reason}"),
            Err(e) => format!("error: {e}"),
        }
    }

    #[test]
    fn a_flow_claim_follows_each_session_in_the_order_it_sent() -> Result<(), String> {
        let captured = login_session()?;
        let exchanges = stored_exchanges(&captured);
        let short = |at: usize| exchanges[at].0.as_str()[..12].to_owned();
        let check = |endpoint, source, place| {
            flow_verdict(
                &captured,
                (endpoint, "header:Authorization"),
                (source, place),
            )
        };
        let (me, any) = ("GET /v1/me", "POST /v1/{action}");
        assert_eq!(
            check(me, any, "body:/token"),
            "held on 2, skipped 1",
            "the first request sends no token, and the rotated token is followed"
        );
        assert_eq!(
            check("POST /v1/token", any, "body:/token"),
            "held on 1, skipped 0",
            "a request sends what came before it, not what its own response gives"
        );
        assert_eq!(
            check(me, "POST /v1/login", "body:/token"),
            format!(
                "refuted by exchange Some(4): it sends 23 bytes at `header:Authorization`, which do not hold the 16 bytes the newest earlier `POST /v1/login` response, evidence {}, gave at `body:/token`",
                short(1)
            )
        );
        assert_eq!(
            check("GET /v1/orders", any, "body:/token"),
            format!(
                "refuted by exchange Some(5): it sends 23 bytes at `header:Authorization`, which do not hold the 16 bytes the newest earlier `POST /v1/{{action}}` response, evidence {}, gave at `body:/token`; they hold what an older one gave, evidence {}, so the value was replaced",
                short(3),
                short(1)
            )
        );
        assert_eq!(
            check(me, "POST /v1/login", "body:/short"),
            format!(
                "refuted by exchange Some(2): the newest earlier `POST /v1/login` response, evidence {}, gave 3 bytes at `body:/short`: under 8 bytes, a value matches by chance (2 of 2 requests disagree; this is the first)",
                short(1)
            )
        );
        assert_eq!(
            check(me, "POST /v1/logout", "body:/token"),
            "refuted by exchange Some(2): it sends 23 bytes at `header:Authorization`, and no earlier `POST /v1/logout` response in its session gave a value at `body:/token` (2 of 2 requests disagree; this is the first)"
        );
        Ok(())
    }

    #[test]
    fn a_flow_claim_needs_a_request_with_a_value_and_its_session() -> Result<(), String> {
        let captured = login_session()?;
        let (me, any) = ("GET /v1/me", "POST /v1/{action}");
        assert_eq!(
            flow_verdict(&captured, (me, "cookie:sid"), (any, "body:/token")),
            "inconclusive: none of the 3 requests given about `GET /v1/me` sends a value at `cookie:sid`"
        );
        assert_eq!(
            flow_verdict(
                &captured,
                ("GET /v1/cart", "header:Authorization"),
                (any, "body:/token")
            ),
            format!(
                "error: evidence {} is a session in which no request given is about `GET /v1/cart`, which the claim says nothing about",
                EvidenceId::of(&captured.record)
            )
        );
        // No capture outside the claim gets in, nor one that no session given names.
        let exchanges = stored_exchanges(&captured);
        let record = (
            EvidenceId::of(&captured.record),
            EvidenceKind::Session,
            &captured.record[..],
        );
        let given = |evidence: &[Raw<'_>]| {
            let claim = ClaimKind::FlowsFrom(FlowsFrom {
                endpoint: me.into(),
                place: "header:Authorization".into(),
                source: any.into(),
                source_place: "body:/token".into(),
            });
            check_claim(&ClaimId::of(b"c"), &claim, evidence, Duration::from_secs(5))
        };
        let outside = given(&[exchanges[5].clone(), record.clone()]);
        assert!(
            matches!(&outside, Err(CheckError::NotApplicable(id, _)) if *id == exchanges[5].0),
            "{outside:?}"
        );
        let alone = given(&exchanges[2..3]);
        assert!(
            matches!(&alone, Err(CheckError::NotApplicable(id, _)) if *id == exchanges[2].0),
            "{alone:?}"
        );
        // Out of time is never held.
        let me = ClaimKind::FlowsFrom(FlowsFrom {
            endpoint: me.into(),
            place: "header:Authorization".into(),
            source: any.into(),
            source_place: "body:/token".into(),
        });
        let all = [&exchanges[..5], &[record]].concat();
        let late = check_claim(&ClaimId::of(b"c"), &me, &all, Duration::ZERO);
        assert!(matches!(late, Ok(Verdict::Inconclusive { .. })), "{late:?}");
        Ok(())
    }

    #[test]
    fn limits_never_yield_held() -> Result<(), CheckError> {
        let claim = ClaimKind::MemoryLayout(MemoryLayout {
            type_name: "Player".into(),
            size: 8,
            fields: vec![],
        });
        let id = ClaimId::of(b"c");
        let snapshot = (
            EvidenceId::of(b"s"),
            EvidenceKind::MemorySnapshot,
            &[0u8; 8][..],
        );
        let out_of_time =
            check_claim(&id, &claim, std::slice::from_ref(&snapshot), Duration::ZERO)?;
        assert!(matches!(out_of_time, Verdict::Inconclusive { .. }));

        let schema = ClaimKind::ResponseSchema(ResponseSchema {
            endpoint: "POST /p".into(),
            status: 200,
            schema: serde_json::json!({}),
        });
        let huge = vec![b' '; MAX_PARSED_EVIDENCE + 1];
        let oversized = (EvidenceId::of(b"h"), EvidenceKind::HttpExchange, &huge[..]);
        let limit = Duration::from_secs(5);
        assert!(matches!(
            check_claim(&id, &schema, &[oversized], limit),
            Err(CheckError::TooLarge(..))
        ));
        let garbage = (
            EvidenceId::of(b"g"),
            EvidenceKind::HttpExchange,
            &b"\xff{["[..],
        );
        assert!(matches!(
            check_claim(&id, &schema, &[garbage], limit),
            Err(CheckError::Malformed(..))
        ));
        assert!(matches!(
            check_claim(&id, &schema, &[snapshot], limit),
            Err(CheckError::WrongEvidence(EvidenceKind::MemorySnapshot))
        ));
        Ok(())
    }

    #[test]
    fn memory_layout_refutes_short_snapshot() -> Result<(), CheckError> {
        let claim = MemoryLayout {
            type_name: "Player".into(),
            size: 8,
            fields: vec![FieldLayout {
                name: "hp".into(),
                offset: 0,
                len: 4,
                is: None,
            }],
        };
        let v = MemoryLayoutChecker.check(
            &claim,
            &[item(b"a", plain(&[0; 8])), item(b"b", plain(&[0; 4]))],
            soon(),
        )?;
        assert!(
            matches!(v, Verdict::Refuted { counterexample } if counterexample.evidence == EvidenceId::of(b"b"))
        );
        Ok(())
    }

    #[test]
    fn signature_replay_holds_for_rfc4231_case_2() -> Result<(), CheckError> {
        let claim = RequestSignature {
            endpoint: "POST /x".into(),
            header: "X-Sig".into(),
            algorithm: SigAlgorithm::HmacSha256,
            encoding: SigEncoding::Hex,
            key: EvidenceId::of(b"Jefe"),
            signed: vec![],
        };
        let sig = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        let body = "what do ya want for nothing?";
        let req = exchange("/x", ("X-Sig", sig), body, 200, &serde_json::json!({}));
        assert_eq!(
            SignatureChecker { key: b"Jefe" }.check(&claim, &[item(b"r", req)], soon())?,
            Verdict::Held {
                runs: NonZeroU64::MIN,
                skipped: None,
            }
        );
        Ok(())
    }

    #[test]
    fn schema_refutes_wrong_type() -> Result<(), CheckError> {
        let claim = ResponseSchema {
            endpoint: "POST /p".into(),
            status: 200,
            schema: serde_json::json!({"type": "object", "properties": {"level": {"type": "integer"}}}),
        };
        let ok = exchange("/p", ("a", "b"), "", 200, &serde_json::json!({"level": 3}));
        let bad = exchange(
            "/p",
            ("a", "b"),
            "",
            200,
            &serde_json::json!({"level": "3"}),
        );
        let v = SchemaChecker.check(&claim, &[item(b"ok", ok), item(b"bad", bad)], soon())?;
        assert!(
            matches!(v, Verdict::Refuted { counterexample } if counterexample.detail.contains("/level"))
        );
        Ok(())
    }
    /// A socket with these messages, each 10 ms after the one before.
    fn socket(address: &str, messages: Vec<(Direction, Body)>) -> Result<Socket, CheckError> {
        let address = ledger_core::session::Address::new(address);
        let page = ledger_core::session::Address::new("https://chat.example/");
        let (Ok(address), Ok(page)) = (address, page) else {
            return Err(CheckError::InvalidClaim("an address is empty".into()));
        };
        let messages = (messages.into_iter().zip(0..))
            .map(|((direction, payload), n)| Message {
                at: n * 10,
                direction,
                payload,
            })
            .collect();
        Ok(Socket {
            address,
            page,
            at: 40,
            messages,
            dropped: 0,
        })
    }

    fn message_claim(endpoint: &str, direction: Direction, schema: serde_json::Value) -> ClaimKind {
        ClaimKind::MessageSchema(MessageSchema {
            endpoint: endpoint.into(),
            direction,
            schema,
        })
    }

    #[test]
    fn a_body_field_inside_objects_picks_messages_as_it_picks_request_bodies()
    -> Result<(), CheckError> {
        let texts = [
            r#"{"type": "event", "data": {"kind": "trade", "price": 1}}"#,
            r#"{"type": "event", "data": {"kind": "quote"}}"#,
            r#"{"type": "event", "data": "trade"}"#,
            r#"{"data.kind": "trade"}"#,
        ];
        let messages = texts.map(|t| (Direction::Received, Body::Text(t.into())));
        let feed = socket("wss://chat.example/socket", messages.into())?;
        let stored =
            serde_json::to_vec(&feed).map_err(|e| CheckError::InvalidClaim(e.to_string()))?;
        let evidence = [(EvidenceId::of(&stored), EvidenceKind::Socket, &stored[..])];
        let trades = message_claim(
            "WS chat.example/socket body.data.kind=trade",
            Direction::Received,
            serde_json::json!({"properties": {"data": {"type": "object", "required": ["price"]}}}),
        );
        let verdict = check_claim(
            &ClaimId::of(b"c"),
            &trades,
            &evidence,
            Duration::from_secs(5),
        );
        assert!(
            matches!(verdict, Ok(Verdict::Held { runs, .. }) if runs.get() == 1),
            "{verdict:?}"
        );
        // The same scope picks the same JSON sent as a request body, and no other.
        let endpoint = Endpoint::parse("POST /socket body.data.kind=trade")
            .map_err(|e| CheckError::InvalidClaim(e.into()))?;
        let picked: Vec<bool> = (texts.iter())
            .map(|t| {
                endpoint.matches(&exchange(
                    "/socket",
                    ("a", "b"),
                    t,
                    200,
                    &serde_json::json!({}),
                ))
            })
            .collect();
        assert_eq!(picked, [true, false, false, false]);
        Ok(())
    }

    #[test]
    fn a_message_claim_holds_on_the_messages_it_keeps_and_names_the_first_that_fails()
    -> Result<(), CheckError> {
        use Direction::{Received, Sent};
        let text = |direction, t: &str| (direction, Body::Text(t.into()));
        let chat = socket(
            "wss://chat.example/socket?token=s3cret",
            vec![
                text(Sent, r#"{"type": "subscribe", "channel": "prices"}"#),
                (Sent, Body::Base64("AQID".into())),
                text(Sent, r#"{"type": "ping"}"#),
                text(Received, r#"{"type": "price", "price": 101.5}"#),
                text(Received, r#"{"type": "price", "price": "s3cret"}"#),
                text(Received, "s3cret, not JSON"),
            ],
        )?;
        let stored =
            serde_json::to_vec(&chat).map_err(|e| CheckError::InvalidClaim(e.to_string()))?;
        let id = EvidenceId::of(&stored);
        let evidence = [(id.clone(), EvidenceKind::Socket, &stored[..])];
        let check = |claim: &ClaimKind| {
            check_claim(&ClaimId::of(b"c"), claim, &evidence, Duration::from_secs(5))
        };
        let held = |claim| match check(&claim) {
            Ok(Verdict::Held { runs, .. }) => Ok(runs.get()),
            other => Err(format!("{other:?}")),
        };
        let refuted = |claim| match check(&claim) {
            Ok(Verdict::Refuted { counterexample }) => {
                Ok((counterexample.evidence, counterexample.detail))
            }
            other => Err(format!("{other:?}")),
        };
        let typed = serde_json::json!({"type": "object", "required": ["type"]});
        let channel = serde_json::json!({"required": ["channel"]});
        let price = serde_json::json!({"properties": {"price": {"type": "number"}}});
        let at = "WS chat.example/socket";
        // The two sent text messages; the binary one is not read.
        assert_eq!(held(message_claim(at, Sent, typed)), Ok(2));
        // Only a subscribe message names a channel.
        let subscribe = format!("{at} body.type=subscribe");
        assert_eq!(
            held(message_claim(&subscribe, Sent, channel.clone())),
            Ok(1)
        );
        assert_eq!(
            refuted(message_claim(at, Sent, channel)),
            Ok((id.clone(), "message 3 of 6 on the socket, at 20 ms: fails `required` at the top level (schema /required)".into()))
        );
        // The payload is not quoted, nor is the query string.
        let prices = format!("{at} body.type=price");
        let (_, detail) = refuted(message_claim(&prices, Received, price.clone()))
            .map_err(CheckError::InvalidClaim)?;
        assert_eq!(
            detail,
            "message 5 of 6 on the socket, at 40 ms: fails `type` at /price (schema /properties/price/type)"
        );
        // Without a scope, a text message that is not JSON is about the claim, and fails.
        let (_, detail) =
            refuted(message_claim(at, Received, price)).map_err(CheckError::InvalidClaim)?;
        assert!(
            detail.starts_with("message 5 of 6")
                && detail.ends_with("(2 of 3 messages disagree; this is the first)"),
            "{detail}"
        );
        assert!(!detail.contains("s3cret"), "{detail}");
        // A socket at another address, or with no message the claim keeps, is no evidence for it.
        let ping = serde_json::json!({"required": ["type"]});
        for (endpoint, direction) in [
            ("WS chat.example/other", Sent),
            ("WS chat.example/socket body.type=hello", Sent),
            (at, Received),
        ] {
            let claim = message_claim(endpoint, direction, ping.clone());
            let about = socket_is_about(&claim, &chat);
            let not_evidence = matches!(check(&claim), Err(CheckError::NotApplicable(..)));
            assert_eq!(
                (about, not_evidence),
                (endpoint == at, endpoint != at),
                "{endpoint}"
            );
        }
        let other = message_claim("WS chat.example/other", Sent, ping);
        let why = check(&other)
            .err()
            .map_or_else(String::new, |e| e.to_string());
        assert!(
            why.contains("a socket at `wss://chat.example/socket`") && !why.contains("s3cret"),
            "{why}"
        );
        Ok(())
    }
}
