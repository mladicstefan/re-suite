//! Captured traffic as an agent maps an API from it: what the store's index holds of
//! each exchange, and the exchanges grouped by method, host, path template and the
//! operation they name.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::{
    Endpoint, Header, HttpExchange, HttpRequest, HttpResponse, Scope, json_fields, media_type,
    percent_decode, query_pairs, raw_query, url_host_and_path,
};

/// The longest operation name the index keeps. GraphQL names and JSON-RPC methods
/// are short; a longer value is no name.
pub const MAX_OPERATION: usize = 128;

/// How [`operation`] begins what it writes for a GraphQL operation: named in a JSON
/// body, named in a GET's query string, or a persisted query known by its hash.
const GRAPHQL: [&str; 3] = [
    "body.operationName=",
    "?operationName=",
    "body.extensions.persistedQuery.sha256Hash=",
];

/// What the store's index holds of a captured exchange: enough to group it, and to
/// say whether a claim is about it unless the claim's endpoint reads the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indexed {
    pub method: String,
    pub url: String,
    /// `None` if the request was never answered.
    pub status: Option<u16>,
    /// The response's media type, as [`media_type`] reads it.
    pub media_type: Option<String>,
    /// The operation the request names, as [`operation`] writes it.
    pub operation: Option<String>,
}

impl Indexed {
    #[must_use]
    pub fn of(exchange: &HttpExchange) -> Self {
        Self {
            method: exchange.request.method.clone(),
            url: exchange.request.url.clone(),
            status: exchange.response.as_ref().map(|r| r.status),
            media_type: exchange.response.as_ref().and_then(media_type),
            operation: operation(&exchange.request),
        }
    }

    /// The exchange as far as the index holds it: the request line, the status, and
    /// the media type as the response's `Content-Type`.
    #[must_use]
    pub fn exchange(&self) -> HttpExchange {
        let content_type = self.media_type.iter().map(|value| Header {
            name: "content-type".into(),
            value: value.clone(),
        });
        HttpExchange {
            request: HttpRequest {
                method: self.method.clone(),
                url: self.url.clone(),
                headers: Vec::new(),
                body: None,
            },
            response: self.status.map(|status| HttpResponse {
                status,
                headers: content_type.collect(),
                body: None,
            }),
        }
    }

    /// Whether the request names the GraphQL operation `name`, a GraphQL name, which
    /// [`operation`] writes as it is.
    #[must_use]
    pub fn names(&self, name: &str) -> bool {
        self.operation.as_deref().is_some_and(|written| {
            let named = written.strip_prefix(GRAPHQL[0]);
            named.or_else(|| written.strip_prefix(GRAPHQL[1])) == Some(name)
        })
    }

    /// The capture as `endpoint` needs it to say whether the capture belongs to it:
    /// what the index holds, or what `read` gives when the endpoint reads the body.
    /// `None` when the request line, or the operation the index holds, already rules
    /// the capture out.
    ///
    /// # Errors
    /// `read` fails.
    pub fn for_endpoint<E>(
        &self,
        endpoint: &Endpoint<'_>,
        read: impl FnOnce() -> Result<HttpExchange, E>,
    ) -> Result<Option<HttpExchange>, E> {
        if !endpoint.matches_line(&self.method, &self.url) {
            return Ok(None);
        }
        if endpoint.reads_body() {
            // The index holds the field a request names its operation by: a capture
            // that holds another value there cannot meet a condition on that field.
            let held = self.operation.as_deref().and_then(Scope::read);
            if let Some(Scope::Body(path, held)) = held {
                let fields = endpoint.body_fields();
                if (fields.iter()).any(|(name, value)| *name == path && *value != held) {
                    return Ok(None);
                }
            }
            return read().map(Some);
        }
        Ok(Some(self.exchange()))
    }
}

/// The operation a request names, written as an endpoint selects it. For a JSON object
/// body: its top-level string `operationName` (GraphQL), else its `method` (JSON-RPC),
/// else the hash a persisted query sends in place of its document, as
/// `body.operationName=GetCart`, `body.method=eth_call` or
/// `body.extensions.persistedQuery.sha256Hash=…`. For a request without one: the
/// `operationName` of its query string (GraphQL sent by GET), as
/// `?operationName=Search`. `None` for any other request, and for a value that is
/// empty or longer than [`MAX_OPERATION`].
#[must_use]
pub fn operation(request: &HttpRequest) -> Option<String> {
    let written = |form: &str, value: Option<&str>| {
        let value = value.filter(|v| !v.is_empty() && v.chars().count() <= MAX_OPERATION)?;
        Some(format!("{form}{}", escaped(value)))
    };
    let Some(fields) = json_fields(request) else {
        return written(GRAPHQL[1], graphql(request).0.as_deref());
    };
    let hash = (fields.get("extensions"))
        .and_then(|extensions| extensions.get("persistedQuery")?.get("sha256Hash"));
    [
        (GRAPHQL[0], fields.get("operationName")),
        ("body.method=", fields.get("method")),
        (GRAPHQL[2], hash),
    ]
    .into_iter()
    .find_map(|(form, value)| written(form, value.and_then(serde_json::Value::as_str)))
}

/// What a GraphQL request sends, as GraphQL over HTTP sends it: the operation it names
/// in `operationName` and its document in `query`, from a JSON object body, or for a
/// request without one from its query string, where the document is form-encoded.
/// Each is `None` where the request sends no string. A persisted query sends no
/// document.
#[must_use]
pub fn graphql(request: &HttpRequest) -> (Option<String>, Option<String>) {
    if let Some(fields) = json_fields(request) {
        let text = |name: &str| fields.get(name)?.as_str().map(str::to_owned);
        return (text("operationName"), text("query"));
    }
    // The name is decoded as a query condition decodes it, so the index's row selects it.
    let named = (query_pairs(&request.url).into_iter())
        .find_map(|(name, value)| (name == "operationName").then_some(value));
    let document = raw_query(&request.url)
        .find(|(name, _)| percent_decode(name) == "query")
        .map(|(_, value)| percent_decode(&value.replace('+', " ")));
    (named, document)
}

/// A value as an endpoint's condition or scope writes it: a space, `#`, `?` or `&` would
/// end the endpoint or its condition, and a line break the row it is shown on, so they
/// and `%` are percent-encoded.
fn escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if c.is_control() || " #%&?".contains(c) {
            let mut bytes = [0; 4];
            for byte in c.encode_utf8(&mut bytes).bytes() {
                let _ = write!(out, "%{byte:02X}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a path segment is plainly an identifier: digits (`42`), a UUID
/// (`8-4-4-4-12` hex digits), or 16 or more hex digits with a digit among them (an
/// object id or a hash). Anything else, such as `me`, `v2` or `logo.png`, is a name.
fn is_identifier(segment: &str) -> bool {
    let hex = |part: &str| part.bytes().all(|b| b.is_ascii_hexdigit());
    let digits = !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit());
    let uuid = segment.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && segment.split('-').all(hex);
    let long_hex =
        segment.len() >= 16 && hex(segment) && segment.bytes().any(|b| b.is_ascii_digit());
    digits || uuid || long_hex
}

/// A captured path as an endpoint template: each segment that [`is_identifier`]
/// becomes a placeholder, `{id}` for the first and `{id2}`, `{id3}` after it, so that
/// a template names each placeholder once.
#[must_use]
pub fn template(path: &str) -> String {
    let mut placed = 0;
    let segments = path.split('/').map(|segment| {
        if !is_identifier(segment) {
            return segment.to_owned();
        }
        placed += 1;
        if placed == 1 {
            "{id}".to_owned()
        } else {
            format!("{{id{placed}}}")
        }
    });
    segments.collect::<Vec<_>>().join("/")
}

/// A captured request line as an endpoint writes it: the method in upper case, the host
/// in lower case, and the path's [`template`], without the query.
#[must_use]
pub fn endpoint(method: &str, url: &str) -> String {
    let (host, path) = url_host_and_path(url);
    format!(
        "{} {}{}",
        method.to_ascii_uppercase(),
        host.to_ascii_lowercase(),
        template(path)
    )
}

/// The captures of one method, host, path template and operation, and what was seen
/// of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// As an endpoint is written: `GET api.shop.example/v1/users/{id}`, without a host
    /// for captures that name none, and with the operation they name, if any:
    /// `POST api.shop.example/graphql body.operationName=GetCart`.
    pub endpoint: String,
    /// Where each capture of the group is in the list grouped, in its order.
    pub captures: Vec<usize>,
    pub statuses: BTreeSet<Option<u16>>,
    pub media_types: BTreeSet<String>,
    /// Whether the operation its captures name is a GraphQL operation.
    pub graphql: bool,
}

/// The captures grouped by method, host, path [`template`] and [`operation`], in the
/// order of their endpoints. The method is written in upper case and the host in lower
/// case, as an endpoint compares them in any case. The captures of an address that
/// name no operation are the group of the address alone.
#[must_use]
pub fn group(captured: &[Indexed]) -> Vec<Group> {
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for (at, seen) in captured.iter().enumerate() {
        // A query condition follows the path; a body condition follows a space.
        let operation = match seen.operation.as_deref() {
            Some(condition) if condition.starts_with('?') => condition.to_owned(),
            Some(scope) => format!(" {scope}"),
            None => String::new(),
        };
        let endpoint = format!("{}{operation}", endpoint(&seen.method, &seen.url));
        let graphql = (seen.operation.as_deref())
            .is_some_and(|written| GRAPHQL.iter().any(|form| written.starts_with(form)));
        let group = groups.entry(endpoint.clone()).or_insert_with(|| Group {
            endpoint,
            captures: Vec::new(),
            statuses: BTreeSet::new(),
            media_types: BTreeSet::new(),
            graphql,
        });
        group.captures.push(at);
        group.statuses.insert(seen.status);
        group.media_types.extend(seen.media_type.clone());
    }
    groups.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Body;
    use pretty_assertions::assert_eq;

    #[test]
    fn identifiers_in_a_path_become_placeholders() {
        for (path, want) in [
            ("/v1/users/42", "/v1/users/{id}"),
            ("/v1/users/42/orders/7", "/v1/users/{id}/orders/{id2}"),
            (
                "/orders/3f2b8c1e-9d4a-4b6e-8f00-1a2b3c4d5e6f",
                "/orders/{id}",
            ),
            ("/objects/507f1f77bcf86cd799439011", "/objects/{id}"),
            (
                "/blobs/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                "/blobs/{id}",
            ),
            // Names stay: words, versions, files, short hex, hex words with no digit.
            ("/v2/users/me", "/v2/users/me"),
            ("/static/logo.png", "/static/logo.png"),
            ("/colors/ff00aa", "/colors/ff00aa"),
            ("/feed/deadbeefcafebabe", "/feed/deadbeefcafebabe"),
            ("/users/42abc", "/users/42abc"),
            ("/3f2b8c1e-9d4a-4b6e-8f00", "/3f2b8c1e-9d4a-4b6e-8f00"),
            ("/", "/"),
            ("//x", "//x"),
        ] {
            assert_eq!(template(path), want, "{path}");
        }
    }

    fn seen(method: &str, url: &str, status: Option<u16>, media: Option<&str>) -> Indexed {
        Indexed {
            method: method.into(),
            url: url.into(),
            status,
            media_type: media.map(Into::into),
            operation: None,
        }
    }

    #[test]
    fn captures_group_by_method_host_template_and_operation() {
        let json = Some("application/json");
        let address = "https://api.shop.example/graphql";
        let mut graphql = seen("POST", address, Some(200), json);
        graphql.operation = Some("body.operationName=GetCart".into());
        let mut add = graphql.clone();
        add.operation = Some("body.operationName=AddItem".into());
        let mut search = seen(
            "GET",
            &format!("{address}?operationName=Search"),
            Some(200),
            json,
        );
        search.operation = Some("?operationName=Search".into());
        let mut persisted = seen("POST", address, Some(200), json);
        persisted.operation = Some("body.extensions.persistedQuery.sha256Hash=ab12".into());
        let captured = [
            seen(
                "GET",
                "https://API.shop.example/v1/users/42?x=1",
                Some(200),
                json,
            ),
            seen(
                "get",
                "https://api.shop.example/v1/users/7",
                Some(404),
                json,
            ),
            seen(
                "GET",
                "https://api.shop.example/v1/users/me",
                Some(200),
                json,
            ),
            seen("GET", "/v1/users/9", None, None),
            graphql.clone(),
            add,
            graphql,
            seen("POST", address, Some(400), json),
            search,
            seen("GET", address, Some(200), Some("text/html")),
            persisted,
        ];
        let groups = group(&captured);
        let shown: Vec<(&str, &[usize])> = (groups.iter())
            .map(|g| (g.endpoint.as_str(), g.captures.as_slice()))
            .collect();
        assert_eq!(
            shown,
            [
                ("GET /v1/users/{id}", &[3][..]),
                ("GET api.shop.example/graphql", &[9]),
                ("GET api.shop.example/graphql?operationName=Search", &[8]),
                ("GET api.shop.example/v1/users/me", &[2]),
                ("GET api.shop.example/v1/users/{id}", &[0, 1]),
                // What names no operation is the address alone.
                ("POST api.shop.example/graphql", &[7]),
                (
                    "POST api.shop.example/graphql body.extensions.persistedQuery.sha256Hash=ab12",
                    &[10]
                ),
                (
                    "POST api.shop.example/graphql body.operationName=AddItem",
                    &[5]
                ),
                (
                    "POST api.shop.example/graphql body.operationName=GetCart",
                    &[4, 6]
                ),
            ]
        );
        assert_eq!(groups[4].statuses, BTreeSet::from([Some(200), Some(404)]));
        assert_eq!(groups[0].statuses, BTreeSet::from([None]));
        assert_eq!(
            groups[4].media_types,
            BTreeSet::from(["application/json".to_owned()])
        );
        assert!(groups[0].media_types.is_empty());
        let graphql: Vec<bool> = groups.iter().map(|g| g.graphql).collect();
        assert_eq!(
            graphql,
            [false, false, true, false, false, false, true, true, true]
        );
        // Every endpoint a group shows parses, so an agent can file a claim on it as shown.
        assert!(groups.iter().all(|g| Endpoint::parse(&g.endpoint).is_ok()));
    }

    #[test]
    fn the_operation_is_what_graphql_or_json_rpc_names() {
        let request = |url: &str, body: Option<Body>| HttpRequest {
            method: "POST".into(),
            url: url.into(),
            headers: Vec::new(),
            body,
        };
        let text = |text: &str| Some(Body::Text(text.into()));
        let named = |body| operation(&request("/rpc", body));
        assert_eq!(
            named(text(
                r#"{"operationName": "GetCart", "query": "query GetCart { x }"}"#
            )),
            Some("body.operationName=GetCart".into())
        );
        assert_eq!(
            named(text(
                r#"{"jsonrpc": "2.0", "method": "eth call#1", "id": 1}"#
            )),
            Some("body.method=eth%20call%231".into())
        );
        // An operation name wins over a method, and only a short string counts.
        assert_eq!(
            named(text(r#"{"method": "m", "operationName": "Op"}"#)),
            Some("body.operationName=Op".into())
        );
        // A persisted query that names no operation is known by its hash.
        let persisted =
            r#"{"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "ab12"}}}"#;
        assert_eq!(
            named(text(persisted)),
            Some("body.extensions.persistedQuery.sha256Hash=ab12".into())
        );
        // GraphQL sent by GET names its operation in the query string.
        let get = |url: &str| operation(&request(url, None));
        assert_eq!(
            get("/graphql?query=query%20Search%20%7B%20s%20%7D&operationName=Search"),
            Some("?operationName=Search".into())
        );
        assert_eq!(
            get("/q?operationName=a%26b%3Fc%0A"),
            Some("?operationName=a%26b%3Fc%0A".into())
        );
        for body in [
            text(r#"{"operationName": null, "query": "{ x }"}"#),
            text(r#"[{"method": "eth_call"}]"#),
            text(r#"{"params": {"method": "eth_call"}}"#),
            text(&format!(
                r#"{{"method": "{}"}}"#,
                "m".repeat(MAX_OPERATION + 1)
            )),
            text("method=eth_call"),
            Some(Body::Base64("e30=".into())),
            None,
        ] {
            assert_eq!(named(body.clone()), None, "{body:?}");
        }
        // A JSON body says what the request sends; its query string does not.
        assert_eq!(operation(&request("/q?operationName=Q", text("{}"))), None);
        assert_eq!(get("/q?query=%7B%20x%20%7D&operationName="), None);
        // What the index shows parses back as the endpoint that picks the request.
        for (url, body) in [
            ("/rpc", text(r#"{"method": "get all"}"#)),
            ("/q", text(persisted)),
            ("/q?operationName=a%26b%3Fc%23%20d", None),
        ] {
            let shown = operation(&request(url, body.clone())).unwrap_or_default();
            let path = url.split('?').next().unwrap_or_default();
            let endpoint = match shown.strip_prefix('?') {
                Some(condition) => format!("POST {path}?{condition}"),
                None => format!("POST {path} {shown}"),
            };
            let exchange = HttpExchange {
                request: request(url, body),
                response: None,
            };
            assert!(
                Endpoint::parse(&endpoint).is_ok_and(|e| e.matches(&exchange)),
                "{endpoint}"
            );
        }
    }

    #[test]
    fn a_graphql_request_sends_its_document_in_the_body_or_the_query_string() {
        let request = |url: &str, body: Option<&str>| HttpRequest {
            method: if body.is_some() { "POST" } else { "GET" }.into(),
            url: url.into(),
            headers: Vec::new(),
            body: body.map(|text| Body::Text(text.into())),
        };
        let sent = |url, body| graphql(&request(url, body));
        let owned = |name: &str, document: &str| (Some(name.into()), Some(document.into()));
        assert_eq!(
            sent(
                "/graphql",
                Some(r#"{"operationName": "GetCart", "query": "query GetCart { cart }"}"#)
            ),
            owned("GetCart", "query GetCart { cart }")
        );
        // A form-encoded `+` is a space; `%2B` is a plus.
        assert_eq!(
            sent(
                "/graphql?query=query+Search%28%24q%3A+String%29+%7B+s%28q%3A%22a%2Bb%22%29+%7D&operationName=Search",
                None
            ),
            owned("Search", r#"query Search($q: String) { s(q:"a+b") }"#)
        );
        // A persisted query sends no document, and `null` names no operation.
        let persisted =
            r#"{"operationName": null, "extensions": {"persistedQuery": {"sha256Hash": "ab"}}}"#;
        assert_eq!(sent("/graphql", Some(persisted)), (None, None));
        // A JSON body is what the request sends, whatever its query string holds.
        assert_eq!(
            sent("/graphql?operationName=Q&query=%7Bx%7D", Some("{}")),
            (None, None)
        );
    }

    #[test]
    fn an_endpoint_that_reads_the_body_reads_the_capture() -> Result<(), &'static str> {
        let indexed = Indexed {
            method: "POST".into(),
            url: "https://api.shop.example/graphql".into(),
            status: Some(200),
            media_type: Some("application/json".into()),
            operation: Some("body.operationName=GetCart".into()),
        };
        let stored = || -> Result<HttpExchange, ()> {
            Ok(HttpExchange {
                request: HttpRequest {
                    body: Some(Body::Text(r#"{"operationName": "GetCart"}"#.into())),
                    ..indexed.exchange().request
                },
                ..indexed.exchange()
            })
        };
        let never = || -> Result<HttpExchange, ()> { Err(()) };
        let typed = Endpoint::parse("POST /graphql type=application/json")?;
        let given = indexed.for_endpoint(&typed, never).map_err(|()| "read")?;
        assert!(given.is_some_and(|e| typed.matches(&e)));
        let cart = Endpoint::parse("POST /graphql body.operationName=GetCart")?;
        let given = indexed.for_endpoint(&cart, stored).map_err(|()| "read")?;
        assert!(given.is_some_and(|e| cart.matches(&e)));
        // The request line rules a capture out before anything is read.
        let other = Endpoint::parse("POST /other body.operationName=GetCart")?;
        assert_eq!(indexed.for_endpoint(&other, never), Ok(None));
        // So does another value where the index holds the operation's name.
        let add = Endpoint::parse("POST /graphql body.operationName=AddItem")?;
        assert_eq!(indexed.for_endpoint(&add, never), Ok(None));
        // A condition on another field still reads the capture.
        let client = Endpoint::parse("POST /graphql body.client=web")?;
        assert_eq!(indexed.for_endpoint(&client, never), Err(()));
        Ok(())
    }
}
