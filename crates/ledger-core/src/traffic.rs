//! Captured traffic as an agent maps an API from it: what the store's index holds of
//! each exchange, and the exchanges grouped by method, host and path template.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Body, Endpoint, Header, HttpExchange, HttpRequest, HttpResponse, media_type, url_host_and_path,
};

/// The longest operation name the index keeps. GraphQL names and JSON-RPC methods
/// are short; a longer value is no name.
pub const MAX_OPERATION: usize = 128;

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
    /// The operation the request body names, as [`operation`] reads it.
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

    /// The capture as `endpoint` needs it to say whether the capture belongs to it:
    /// what the index holds, or what `read` gives when the endpoint reads the body.
    /// `None` when the request line already rules the capture out.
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
            return read().map(Some);
        }
        Ok(Some(self.exchange()))
    }
}

/// The operation a request body names, written as an endpoint's scope writes it
/// without `body.`: the top-level string `operationName` of a JSON object body
/// (GraphQL), else its `method` (JSON-RPC). `operationName=GetCart`. `None` for
/// any other body, and for a value longer than [`MAX_OPERATION`].
#[must_use]
pub fn operation(request: &HttpRequest) -> Option<String> {
    let Some(Body::Text(text)) = &request.body else {
        return None;
    };
    let fields: serde_json::Map<String, serde_json::Value> = serde_json::from_str(text).ok()?;
    ["operationName", "method"].into_iter().find_map(|name| {
        let value = fields.get(name)?.as_str()?;
        // A space or a `#` would end the endpoint, so they are written escaped.
        let escaped = (value.replace('%', "%25").replace(' ', "%20")).replace('#', "%23");
        (!value.is_empty() && value.chars().count() <= MAX_OPERATION)
            .then(|| format!("{name}={escaped}"))
    })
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

/// The captures of one method, host and path template, and what was seen of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// As an endpoint is written: `GET api.shop.example/v1/users/{id}`, without a host
    /// for captures that name none.
    pub endpoint: String,
    /// Where each capture of the group is in the list grouped, in its order.
    pub captures: Vec<usize>,
    pub statuses: BTreeSet<Option<u16>>,
    pub media_types: BTreeSet<String>,
    pub operations: BTreeSet<String>,
}

/// The captures grouped by method, host and path [`template`], in the order of their
/// endpoints. The method is written in upper case and the host in lower case, as an
/// endpoint compares them in any case.
#[must_use]
pub fn group(captured: &[Indexed]) -> Vec<Group> {
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for (at, seen) in captured.iter().enumerate() {
        let endpoint = endpoint(&seen.method, &seen.url);
        let group = groups.entry(endpoint.clone()).or_insert_with(|| Group {
            endpoint,
            captures: Vec::new(),
            statuses: BTreeSet::new(),
            media_types: BTreeSet::new(),
            operations: BTreeSet::new(),
        });
        group.captures.push(at);
        group.statuses.insert(seen.status);
        group.media_types.extend(seen.media_type.clone());
        group.operations.extend(seen.operation.clone());
    }
    groups.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn captures_group_by_method_host_and_template() {
        let json = Some("application/json");
        let mut graphql = seen("POST", "https://api.shop.example/graphql", Some(200), json);
        graphql.operation = Some("operationName=GetCart".into());
        let mut add = graphql.clone();
        add.operation = Some("operationName=AddItem".into());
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
        ];
        let groups = group(&captured);
        let shown: Vec<(&str, &[usize])> = (groups.iter())
            .map(|g| (g.endpoint.as_str(), g.captures.as_slice()))
            .collect();
        assert_eq!(
            shown,
            [
                ("GET /v1/users/{id}", &[3][..]),
                ("GET api.shop.example/v1/users/me", &[2]),
                ("GET api.shop.example/v1/users/{id}", &[0, 1]),
                ("POST api.shop.example/graphql", &[4, 5, 6]),
            ]
        );
        assert_eq!(groups[2].statuses, BTreeSet::from([Some(200), Some(404)]));
        assert_eq!(groups[0].statuses, BTreeSet::from([None]));
        assert_eq!(
            groups[2].media_types,
            BTreeSet::from(["application/json".to_owned()])
        );
        assert!(groups[0].media_types.is_empty());
        let operations: Vec<&str> = groups[3].operations.iter().map(String::as_str).collect();
        assert_eq!(
            operations,
            ["operationName=AddItem", "operationName=GetCart"]
        );
        // Every endpoint a group shows parses, so an agent can file a claim on it as shown.
        assert!(groups.iter().all(|g| Endpoint::parse(&g.endpoint).is_ok()));
    }

    #[test]
    fn the_operation_is_what_graphql_or_json_rpc_names() {
        let request = |body: Option<Body>| HttpRequest {
            method: "POST".into(),
            url: "/rpc".into(),
            headers: Vec::new(),
            body,
        };
        let text = |text: &str| Some(Body::Text(text.into()));
        let named = |body| operation(&request(body));
        assert_eq!(
            named(text(
                r#"{"operationName": "GetCart", "query": "query GetCart { x }"}"#
            )),
            Some("operationName=GetCart".into())
        );
        assert_eq!(
            named(text(
                r#"{"jsonrpc": "2.0", "method": "eth call#1", "id": 1}"#
            )),
            Some("method=eth%20call%231".into())
        );
        // An operation name wins over a method, and only a short top-level string counts.
        assert_eq!(
            named(text(r#"{"method": "m", "operationName": "Op"}"#)),
            Some("operationName=Op".into())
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
        // What the index shows parses back as the endpoint's scope that picks it.
        let shown = named(text(r#"{"method": "get all"}"#)).unwrap_or_default();
        let endpoint = format!("POST /rpc body.{shown}");
        let exchange = HttpExchange {
            request: request(text(r#"{"method": "get all"}"#)),
            response: None,
        };
        assert!(
            Endpoint::parse(&endpoint).is_ok_and(|e| e.matches(&exchange)),
            "{endpoint}"
        );
    }

    #[test]
    fn an_endpoint_that_reads_the_body_reads_the_capture() -> Result<(), &'static str> {
        let indexed = Indexed {
            method: "POST".into(),
            url: "https://api.shop.example/graphql".into(),
            status: Some(200),
            media_type: Some("application/json".into()),
            operation: Some("operationName=GetCart".into()),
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
        Ok(())
    }
}
