//! What holds in a ledger, written as an `OpenAPI` 3.1 document. Every statement
//! carries, as `x-ledger`, the claim it rests on and the captures it held on. A claim
//! that does not hold, or that `OpenAPI` cannot state with the scope the claim has, is
//! left out and counted in the document's description.

use std::collections::{BTreeMap, BTreeSet};

use ledger_checkers::endpoint_of;
use ledger_core::{ClaimId, ClaimKind, Endpoint, Ledger, Status, Verdict};
use serde_json::{Value, json};

/// Why a claim about web traffic is left out, in the order the description lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Left {
    Refuted,
    Withdrawn,
    OnHold,
    Undecided,
    Query,
    MediaType,
    Body,
    Signature,
    Code,
    Method,
    Template,
    Host,
    Graphql,
}

impl Left {
    const fn why(self) -> &'static str {
        match self {
            Self::Refuted => "it is refuted",
            Self::Withdrawn => "it is withdrawn",
            Self::OnHold => "it is on hold, waiting on a premise",
            Self::Undecided => "no check decided it, so it is only the agent's reading",
            Self::Query => {
                "its endpoint has query conditions, and OpenAPI cannot make a statement depend on the query string"
            }
            Self::MediaType => {
                "its endpoint names a media type, and OpenAPI keys only a response body by media type"
            }
            Self::Body => {
                "its endpoint names a body field, and OpenAPI can make only a request body depend on one"
            }
            Self::Signature => "a request signature is nothing OpenAPI states",
            Self::Code => "which code sends the requests is nothing OpenAPI states",
            Self::Method => "OpenAPI 3.1 has no operation for its method",
            Self::Template => "its path is no OpenAPI path template",
            Self::Host => {
                "an endpoint on another host has the same path and method, and OpenAPI keeps one operation for both"
            }
            Self::Graphql => "a GraphQL operation's document is nothing OpenAPI states",
        }
    }
}

/// The document, and what it holds.
pub struct Export {
    pub document: Value,
    pub operations: usize,
    pub statements: usize,
    pub left_out: usize,
}

/// One held claim, placed: the operation it belongs to and what it says there.
struct Placed {
    method: String,
    host: Option<String>,
    path: String,
    statement: Statement,
    mark: Value,
}

enum Statement {
    /// The operation answers only with these.
    Statuses(BTreeSet<u16>),
    ResponseBody {
        status: u16,
        media: String,
        schema: Value,
    },
    ResponseHeader {
        status: u16,
        header: String,
        schema: Value,
    },
    RequestHeader {
        header: String,
        schema: Value,
    },
    /// `required` when no body field narrows which requests it is about.
    RequestBody {
        schema: Value,
        required: bool,
    },
}

#[derive(Default)]
struct Response {
    content: BTreeMap<String, Vec<Value>>,
    headers: BTreeMap<String, Vec<Value>>,
}

#[derive(Default)]
struct Operation {
    host: Option<String>,
    statuses: Vec<(BTreeSet<u16>, Value)>,
    responses: BTreeMap<u16, Response>,
    headers: BTreeMap<String, Vec<Value>>,
    body: Vec<Value>,
    body_required: bool,
}

/// The most captures a held verdict that counts replayed the claim on.
fn held_on(ledger: &Ledger, id: &ClaimId) -> u64 {
    let runs = ledger.current_verdicts(id).filter(|(_, counts)| *counts);
    let runs = runs.filter_map(|(verdict, _)| match verdict {
        Verdict::Held { runs, .. } => Some(runs.get()),
        _ => None,
    });
    runs.max().unwrap_or_default()
}

/// A schema as one statement: wrapped, so that its mark sits beside it whatever it is.
fn member(schema: &Value, mark: &Value) -> Value {
    json!({"allOf": [schema], "x-ledger": mark})
}

/// Where a held claim goes in the document, or why it cannot go in.
fn place(kind: &ClaimKind, mark: Value) -> Result<Placed, Left> {
    if let ClaimKind::GraphqlOperation(_) = kind {
        return Err(Left::Graphql);
    }
    let written = endpoint_of(kind).ok_or(Left::Template)?;
    let endpoint = Endpoint::parse(written).map_err(|_| Left::Template)?;
    let (method, host, path, conditions) = endpoint.parts();
    if !conditions.is_empty() {
        return Err(Left::Query);
    }
    let method = method.to_ascii_lowercase();
    let known = [
        "get", "put", "post", "delete", "options", "head", "patch", "trace",
    ];
    if !known.contains(&method.as_str()) {
        return Err(Left::Method);
    }
    let whole = |s: &str| {
        s.starts_with('{') && s.ends_with('}') && s[1..s.len() - 1].find(['{', '}']).is_none()
    };
    if path.split('/').any(|s| s.contains(['{', '}']) && !whole(s)) {
        return Err(Left::Template);
    }
    let (media, fields) = (endpoint.media(), endpoint.body_fields());
    if media.is_some() && !matches!(kind, ClaimKind::ResponseSchema(_)) {
        return Err(Left::MediaType);
    }
    if !fields.is_empty() && !matches!(kind, ClaimKind::RequestBodySchema(_)) {
        return Err(Left::Body);
    }
    let statement = match kind {
        ClaimKind::StatusSet(c) => Statement::Statuses(c.statuses.clone()),
        ClaimKind::ResponseSchema(c) => Statement::ResponseBody {
            status: c.status,
            media: media.unwrap_or("application/json").to_ascii_lowercase(),
            schema: member(&c.schema, &mark),
        },
        ClaimKind::ResponseHeader(c) => Statement::ResponseHeader {
            status: c.status,
            header: c.header.to_ascii_lowercase(),
            schema: member(&c.value, &mark),
        },
        ClaimKind::RequestHeader(c) => Statement::RequestHeader {
            header: c.header.to_ascii_lowercase(),
            schema: member(&c.value, &mark),
        },
        ClaimKind::RequestBodySchema(c) if fields.is_empty() => Statement::RequestBody {
            schema: member(&c.schema, &mark),
            required: true,
        },
        // A JSON Schema `if` says which bodies the claim is about and nothing of the others.
        ClaimKind::RequestBodySchema(c) => {
            let mut only = json!({"type": "object", "required": [], "properties": {}});
            for (path, value) in &fields {
                holding(&mut only, path, value);
            }
            Statement::RequestBody {
                schema: json!({"if": only, "then": c.schema, "x-ledger": mark}),
                required: false,
            }
        }
        ClaimKind::RequestSignature(_) => return Err(Left::Signature),
        ClaimKind::SentFrom(_) => return Err(Left::Code),
        _ => return Err(Left::Template),
    };
    Ok(Placed {
        method,
        host: host.map(str::to_ascii_lowercase),
        path: path.to_owned(),
        statement,
        mark,
    })
}

/// Adds to an object schema that the string `value` is at `path`, each name inside the
/// object the one before it holds.
fn holding(schema: &mut Value, path: &[String], value: &str) {
    let Some((name, inner)) = path.split_first() else {
        return;
    };
    if let Some(required) = schema["required"].as_array_mut()
        && !required.contains(&json!(name))
    {
        required.push(json!(name));
    }
    let field = &mut schema["properties"][name];
    if inner.is_empty() {
        field["const"] = json!(value);
        return;
    }
    if field.get("properties").is_none() {
        field["type"] = json!("object");
        field["required"] = json!([]);
        field["properties"] = json!({});
    }
    holding(field, inner, value);
}

/// A path's segments with every placeholder as `{}`: two paths of one shape are one
/// `OpenAPI` path, whatever their placeholders are called.
fn shape(path: &str) -> String {
    let segments = path
        .split('/')
        .map(|s| if s.starts_with('{') { "{}" } else { s });
    segments.collect::<Vec<_>>().join("/")
}

/// The path as `OpenAPI` writes it, and its parameters: each placeholder named once,
/// `param2` for one with no name and `id_2` for a name used twice.
fn named(path: &str) -> (String, Vec<String>) {
    let mut names = Vec::new();
    let segments = path.split('/').map(|segment| {
        let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
            return segment.to_owned();
        };
        let at = names.len() + 1;
        let name = match name {
            "" => format!("param{at}"),
            name if names.iter().any(|n| n == name) => format!("{name}_{at}"),
            name => name.to_owned(),
        };
        names.push(name.clone());
        format!("{{{name}}}")
    });
    (segments.collect::<Vec<_>>().join("/"), names)
}

/// One schema from several statements about the same thing: each holds, so all do.
fn combined(members: &[Value]) -> Value {
    match members {
        [one] => one.clone(),
        many => json!({"allOf": many}),
    }
}

/// The `OpenAPI` Responses Object of one operation, or `None` if nothing is said of them.
fn responses(op: &Operation) -> Option<Value> {
    let only = op.statuses.iter().map(|(statuses, _)| statuses.clone());
    let only = only.reduce(|a, b| a.intersection(&b).copied().collect());
    let listed: BTreeSet<u16> = only
        .into_iter()
        .flatten()
        .chain(op.responses.keys().copied())
        .collect();
    if listed.is_empty() && op.statuses.is_empty() {
        return None;
    }
    let mut out = serde_json::Map::new();
    for status in listed {
        let mut response = json!({"description": format!("{status} response")});
        if let Some(seen) = op.responses.get(&status) {
            let content: serde_json::Map<String, Value> = (seen.content.iter())
                .map(|(media, schemas)| (media.clone(), json!({"schema": combined(schemas)})))
                .collect();
            let headers: serde_json::Map<String, Value> = (seen.headers.iter())
                .map(|(name, schemas)| {
                    (
                        name.clone(),
                        json!({"required": true, "schema": combined(schemas)}),
                    )
                })
                .collect();
            if !content.is_empty() {
                response["content"] = Value::Object(content);
            }
            if !headers.is_empty() {
                response["headers"] = Value::Object(headers);
            }
        }
        out.insert(status.to_string(), response);
    }
    if !op.statuses.is_empty() {
        let marks: Vec<&Value> = op.statuses.iter().map(|(_, mark)| mark).collect();
        out.insert("x-ledger".into(), json!(marks));
    }
    Some(Value::Object(out))
}

/// The `OpenAPI` Operation Object.
fn operation(op: &Operation) -> Value {
    let mut out = json!({});
    if let Some(host) = &op.host {
        // A claim names the host and not the scheme, which the person can pick here.
        out["servers"] = json!([{
            "url": format!("{{scheme}}://{host}"),
            "variables": {"scheme": {"default": "https", "enum": ["https", "http"]}},
        }]);
    }
    let headers: Vec<Value> = (op.headers.iter())
        .map(|(name, schemas)| json!({"name": name, "in": "header", "required": true, "schema": combined(schemas)}))
        .collect();
    if !headers.is_empty() {
        out["parameters"] = json!(headers);
    }
    if !op.body.is_empty() {
        out["requestBody"] = json!({
            "required": op.body_required,
            "content": {"application/json": {"schema": combined(&op.body)}},
        });
    }
    if let Some(responses) = responses(op) {
        out["responses"] = responses;
    }
    out
}

/// Adds one placed statement to its operation.
fn add(op: &mut Operation, statement: Statement, mark: Value) {
    match statement {
        Statement::Statuses(statuses) => op.statuses.push((statuses, mark)),
        Statement::ResponseBody {
            status,
            media,
            schema,
        } => {
            op.responses
                .entry(status)
                .or_default()
                .content
                .entry(media)
                .or_default()
                .push(schema);
        }
        Statement::ResponseHeader {
            status,
            header,
            schema,
        } => {
            op.responses
                .entry(status)
                .or_default()
                .headers
                .entry(header)
                .or_default()
                .push(schema);
        }
        Statement::RequestHeader { header, schema } => {
            op.headers.entry(header).or_default().push(schema);
        }
        Statement::RequestBody { schema, required } => {
            op.body.push(schema);
            op.body_required |= required;
        }
    }
}

/// What the document leaves out, counted by reason, in one sentence each.
fn left_out(total: usize, reasons: &BTreeMap<Left, usize>) -> String {
    if reasons.is_empty() {
        return format!("None of the {total} claims about web traffic is left out.");
    }
    let each: Vec<String> = reasons
        .iter()
        .map(|(left, n)| format!("{n} because {}", left.why()))
        .collect();
    let out: usize = reasons.values().sum();
    format!(
        "Of the {total} claims about web traffic, {out} are left out: {}.",
        each.join("; ")
    )
}

/// The `OpenAPI` document of what holds in `ledger`, as of event `seq`. The same ledger
/// gives the same document: claims go in by id, and every map is sorted.
#[must_use]
pub fn export(ledger: &Ledger, seq: i64) -> Export {
    let mut reasons: BTreeMap<Left, usize> = BTreeMap::new();
    let mut placed = Vec::new();
    let mut total = 0;
    let mut web: Vec<(&ClaimId, &ledger_core::Claim, Status)> =
        (ledger.claims().zip(ledger.statuses()))
            .filter(|((_, claim), _)| endpoint_of(&claim.kind).is_some())
            .map(|((id, claim), (_, status))| (id, claim, status))
            .collect();
    web.sort_by_key(|(id, _, _)| *id);
    for (id, claim, status) in web {
        total += 1;
        let why = match status {
            Status::Held => None,
            Status::Refuted => Some(Left::Refuted),
            Status::Retracted => Some(Left::Withdrawn),
            Status::Blocked => Some(Left::OnHold),
            Status::Unchecked | Status::Inconclusive => Some(Left::Undecided),
        };
        let mark = json!({
            "claim": id.as_str(),
            "held": match held_on(ledger, id) {
                1 => "held on 1 capture".to_owned(),
                n => format!("held on {n} captures"),
            },
            "says": claim.sentence(),
        });
        match why.map_or_else(|| place(&claim.kind, mark), Err) {
            Ok(statement) => placed.push(statement),
            Err(why) => *reasons.entry(why).or_default() += 1,
        }
    }
    // One OpenAPI path per shape, written as the first endpoint of that shape writes it.
    placed.sort_by(|a, b| (&a.path, &a.host).cmp(&(&b.path, &b.host)));
    let mut paths: BTreeMap<String, String> = BTreeMap::new();
    for p in &placed {
        paths
            .entry(shape(&p.path))
            .or_insert_with(|| p.path.clone());
    }
    let mut items: BTreeMap<String, (Vec<String>, BTreeMap<String, Operation>)> = BTreeMap::new();
    let mut statements = 0;
    for p in placed {
        let (path, names) = named(&paths[&shape(&p.path)]);
        let item = items
            .entry(path)
            .or_insert_with(|| (names, BTreeMap::new()));
        let op = item.1.entry(p.method).or_insert_with(|| Operation {
            host: p.host.clone(),
            ..Operation::default()
        });
        if op.host != p.host {
            *reasons.entry(Left::Host).or_default() += 1;
            continue;
        }
        statements += 1;
        add(op, p.statement, p.mark);
    }
    let operations = items.values().map(|(_, ops)| ops.len()).sum();
    let paths: serde_json::Map<String, Value> = (items.iter())
        .map(|(path, (names, ops))| {
            let mut item: serde_json::Map<String, Value> =
                ops.iter().map(|(method, op)| (method.clone(), operation(op))).collect();
            let params: Vec<Value> = (names.iter())
                .map(|name| json!({"name": name, "in": "path", "required": true, "schema": {"type": "string"}}))
                .collect();
            if !params.is_empty() {
                item.insert("parameters".into(), json!(params));
            }
            (path.clone(), Value::Object(item))
        })
        .collect();
    let left = reasons.values().sum();
    let description = format!(
        "What held when this ledger replayed its claims on saved captures, as of event {seq}. \
         Held is not proof: each statement held on the captures its `x-ledger` counts, and a request no capture shows can differ. \
         A schema claim that names no media type is shown under application/json, because its check reads the body as JSON. \
         A claim names a host and not the scheme, so each server's scheme is a variable. {}",
        left_out(total, &reasons)
    );
    Export {
        document: json!({
            "openapi": "3.1.0",
            "info": {"title": "API mapped from captured traffic", "version": format!("ledger event {seq}"), "description": description},
            "paths": paths,
        }),
        operations,
        statements,
        left_out: left,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ledger_core::{
        Claim, Counterexample, Event, EvidenceId, EvidenceKind, RequestBodySchema, RequestHeader,
        RequestSignature, ResponseHeader, ResponseSchema, SentFrom, SigAlgorithm, SigEncoding,
        StatusSet, admit,
    };
    use std::num::NonZeroU64;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// How a claim of the test ledger ends up.
    #[derive(Clone, Copy)]
    enum Fate {
        Held(u64),
        Refuted,
        Withdrawn,
        Unchecked,
        /// Held itself, resting on the claim filed just before it.
        OnHold,
    }

    fn statuses(endpoint: &str, statuses: &[u16]) -> ClaimKind {
        ClaimKind::StatusSet(StatusSet {
            endpoint: endpoint.into(),
            statuses: statuses.iter().copied().collect(),
        })
    }

    fn response(endpoint: &str, status: u16, schema: Value) -> ClaimKind {
        ClaimKind::ResponseSchema(ResponseSchema {
            endpoint: endpoint.into(),
            status,
            schema,
        })
    }

    fn body(endpoint: &str, schema: Value) -> ClaimKind {
        ClaimKind::RequestBodySchema(RequestBodySchema {
            endpoint: endpoint.into(),
            schema,
        })
    }

    fn sent(endpoint: &str, header: &str, value: Value) -> ClaimKind {
        ClaimKind::RequestHeader(RequestHeader {
            endpoint: endpoint.into(),
            header: header.into(),
            value,
        })
    }

    /// A small API: users, a GraphQL address and site pages, with a claim of each fate
    /// and each reason to be left out.
    fn claims() -> Vec<(ClaimKind, Fate)> {
        let users = "GET api.shop.example/v1/users/{id}";
        let graphql = "POST api.shop.example/graphql";
        vec![
            (statuses(users, &[200, 404]), Fate::Held(3)),
            (
                response(users, 200, json!({"required": ["id"]})),
                Fate::Held(2),
            ),
            (
                response(
                    "GET api.shop.example/v1/users/{user} type=application/json",
                    200,
                    json!({"properties": {"name": {"type": "string"}}}),
                ),
                Fate::Held(2),
            ),
            (
                ClaimKind::ResponseHeader(ResponseHeader {
                    endpoint: users.into(),
                    status: 200,
                    header: "X-Frame-Options".into(),
                    value: json!({"const": "DENY"}),
                }),
                Fate::Held(2),
            ),
            (
                sent(graphql, "x-client", json!({"const": "web"})),
                Fate::Held(3),
            ),
            (
                body(graphql, json!({"required": ["operationName"]})),
                Fate::Held(3),
            ),
            (
                body(
                    "POST api.shop.example/graphql body.operationName=GetCart",
                    json!({"required": ["variables"]}),
                ),
                Fate::Held(2),
            ),
            (
                statuses("GET /repos/{owner}/{owner}", &[200]),
                Fate::Held(1),
            ),
            (
                statuses("GET shop.example/{page} type=text/html", &[200, 404]),
                Fate::Held(4),
            ),
            (
                response(
                    "POST api.shop.example/graphql body.operationName=GetCart",
                    200,
                    json!({"required": ["data"]}),
                ),
                Fate::Held(2),
            ),
            (statuses("GET /v1/forecast?current", &[200]), Fate::Held(1)),
            (
                statuses("GET other.example/v1/users/{id}", &[200]),
                Fate::Held(1),
            ),
            (statuses("PROPFIND /dav", &[207]), Fate::Held(1)),
            (
                ClaimKind::RequestSignature(RequestSignature {
                    endpoint: graphql.into(),
                    header: "x-sig".into(),
                    algorithm: SigAlgorithm::HmacSha256,
                    encoding: SigEncoding::Hex,
                    key: EvidenceId::of(b"key"),
                    signed: Vec::new(),
                }),
                Fate::Held(3),
            ),
            (
                ClaimKind::SentFrom(SentFrom {
                    endpoint: users.into(),
                    script: "https://shop.example/static/js/main.js".into(),
                    module: Some("module-318.js".into()),
                    function: None,
                }),
                Fate::Held(3),
            ),
            (statuses(users, &[200]), Fate::Refuted),
            (
                response(users, 404, json!({"required": ["error"]})),
                Fate::OnHold,
            ),
            (sent(users, "authorization", json!(true)), Fate::Withdrawn),
            (sent(graphql, "cookie", json!(true)), Fate::Unchecked),
        ]
    }

    /// The claims filed in this order, each given its fate.
    fn ledger(claims: &[(ClaimKind, Fate)]) -> Result<Ledger, Box<dyn std::error::Error>> {
        let mut ledger = Ledger::default();
        let capture = EvidenceId::of(b"capture");
        ledger.apply(Event::EvidenceAdded {
            id: capture.clone(),
            kind: EvidenceKind::HttpExchange,
        })?;
        let mut last = None;
        for (kind, fate) in claims {
            let premises = match fate {
                Fate::OnHold => last.iter().cloned().collect(),
                _ => BTreeSet::default(),
            };
            let claim = Claim {
                kind: kind.clone(),
                premises,
            };
            let id = claim.id()?;
            ledger.apply(Event::Proposed {
                claim: admit(claim)?,
            })?;
            let verdict = match fate {
                Fate::Held(runs) => Some(Verdict::Held {
                    runs: NonZeroU64::new(*runs).ok_or("runs")?,
                    skipped: None,
                }),
                Fate::OnHold => Some(Verdict::Held {
                    runs: NonZeroU64::MIN,
                    skipped: None,
                }),
                Fate::Refuted => Some(Verdict::Refuted {
                    counterexample: Counterexample {
                        evidence: capture.clone(),
                        detail: "answered 404".into(),
                    },
                }),
                Fate::Withdrawn | Fate::Unchecked => None,
            };
            if let Some(verdict) = verdict {
                ledger.apply(Event::Checked {
                    claim: id.clone(),
                    evidence: [capture.clone()].into(),
                    verdict,
                    checker: None,
                })?;
            }
            if let Fate::Withdrawn = fate {
                ledger.apply(Event::Retracted {
                    claim: id.clone(),
                    reason: "a second look".into(),
                })?;
            }
            last = Some(id);
        }
        Ok(ledger)
    }

    #[test]
    fn what_holds_is_written_with_what_it_held_on_and_the_rest_is_counted() -> TestResult {
        let claims = claims();
        let ledger = ledger(&claims)?;
        let export = export(&ledger, 42);
        let text = serde_json::to_string_pretty(&export.document)?;
        insta::assert_snapshot!("openapi", text);
        assert_eq!(
            (export.operations, export.statements, export.left_out),
            (3, 8, 11)
        );
        // A claim that does not hold is never a statement: its id is nowhere in the document.
        let ids: Vec<ClaimId> = ledger.claims().map(|(id, _)| id.clone()).collect();
        for (id, (_, fate)) in ids.iter().zip(&claims) {
            if !matches!(fate, Fate::Held(_)) {
                assert!(
                    !text.contains(id.as_str()),
                    "{id} does not hold and is written"
                );
            }
        }
        let written = ids.iter().filter(|id| text.contains(id.as_str())).count();
        assert_eq!(written, export.statements);
        Ok(())
    }

    #[test]
    fn a_body_field_inside_objects_is_a_condition_inside_objects() -> TestResult {
        let persisted = "POST api.shop.example/graphql body.operationName=GetCart body.extensions.persistedQuery.sha256Hash=ab12 body.extensions.persistedQuery.version%2Ex=1";
        let claims = [(
            body(persisted, json!({"required": ["variables"]})),
            Fate::Held(1),
        )];
        let export = export(&ledger(&claims)?, 1);
        let schema = &export.document["paths"]["/graphql"]["post"]["requestBody"]["content"]["application/json"]
            ["schema"];
        let only = &schema["if"];
        let query = json!({
            "type": "object",
            "required": ["persistedQuery"],
            "properties": {"persistedQuery": {
                "type": "object",
                "required": ["sha256Hash", "version.x"],
                "properties": {"sha256Hash": {"const": "ab12"}, "version.x": {"const": "1"}},
            }},
        });
        let want = json!({
            "type": "object",
            "required": ["operationName", "extensions"],
            "properties": {"operationName": {"const": "GetCart"}, "extensions": query},
        });
        assert_eq!(*only, want, "{schema}");
        Ok(())
    }

    #[test]
    fn a_graphql_operation_is_left_out_and_counted() -> TestResult {
        let operation = ClaimKind::GraphqlOperation(ledger_core::GraphqlOperation {
            endpoint: "POST api.shop.example/graphql".into(),
            operation: "GetCart".into(),
            operation_type: ledger_core::OperationType::Query,
            fields: ["cart".to_owned()].into(),
        });
        let export = export(&ledger(&[(operation, Fate::Held(2))])?, 1);
        assert_eq!((export.statements, export.left_out), (0, 1));
        let description = export.document["info"]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(
            description
                .contains("1 because a GraphQL operation's document is nothing OpenAPI states"),
            "{description}"
        );
        Ok(())
    }

    #[test]
    fn the_same_claims_give_the_same_bytes_in_any_order() -> TestResult {
        let claims = claims();
        let once = serde_json::to_string_pretty(&export(&ledger(&claims)?, 7).document)?;
        let again = serde_json::to_string_pretty(&export(&ledger(&claims)?, 7).document)?;
        assert_eq!(once, again);
        // The claim on hold rests on the one before it, so that pair keeps its order.
        let (first, rest) = claims.split_at(14);
        let (pair, last) = rest.split_at(2);
        let order: Vec<_> = (last.iter().rev())
            .chain(pair)
            .chain(first.iter().rev())
            .cloned()
            .collect();
        let other = serde_json::to_string_pretty(&export(&ledger(&order)?, 7).document)?;
        assert_eq!(once, other);
        Ok(())
    }
}
