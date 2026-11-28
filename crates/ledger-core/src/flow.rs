//! Where a value a request sends came from earlier in its session. A place is written
//! `kind:name`: in a request `header:Authorization`, `cookie:sid`, `query:token` or
//! `body:/a/b`, a JSON pointer into a JSON body; in a response `header:X-Csrf`,
//! `set-cookie:sid` or `body:/data/token`. No value under [`MIN_VALUE`] bytes is matched.

use std::borrow::Borrow;
use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::{Body, Header, HttpExchange, HttpRequest, HttpResponse, percent_decode};

/// The shortest value a flow counts: shorter ones match by chance.
pub const MIN_VALUE: usize = 8;

const IN_REQUEST: &str = "a place in a request is written `header:Name`, `cookie:name`, `query:name` or `body:/json/pointer`";
const IN_RESPONSE: &str =
    "a place in a response is written `header:Name`, `set-cookie:name` or `body:/json/pointer`";

/// Where a value sits in a request or a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place<'a> {
    /// The first header line of this name, in any case.
    Header(&'a str),
    /// A cookie a request sends, by its exact name.
    Cookie(&'a str),
    /// A cookie a response sets, by its exact name: the last line that sets it, up to its first `;`.
    SetCookie(&'a str),
    /// A query parameter; names and values are compared decoded.
    Query(&'a str),
    /// A string at a JSON pointer into a body captured as JSON text.
    Body(&'a str),
}

impl<'a> Place<'a> {
    fn read(text: &'a str) -> Option<Self> {
        let (kind, name) = text.split_once(':')?;
        let plain =
            !name.is_empty() && !name.contains(|c: char| c.is_whitespace() || c.is_control());
        let cookie = plain && !name.contains([';', '=', ',']);
        match kind {
            "header" if plain => Some(Self::Header(name)),
            "cookie" if cookie => Some(Self::Cookie(name)),
            "set-cookie" if cookie => Some(Self::SetCookie(name)),
            "query" if plain && !name.contains(['&', '=', '#']) => Some(Self::Query(name)),
            "body" if name.starts_with('/') && !name.contains(char::is_control) => {
                Some(Self::Body(name))
            }
            _ => None,
        }
    }

    /// A place in a request.
    ///
    /// # Errors
    /// The text is not one, with the forms one takes.
    pub fn request(text: &'a str) -> Result<Self, &'static str> {
        match Self::read(text) {
            Some(Self::SetCookie(_)) | None => Err(IN_REQUEST),
            Some(place) => Ok(place),
        }
    }

    /// A place in a response.
    ///
    /// # Errors
    /// The text is not one, with the forms one takes.
    pub fn response(text: &'a str) -> Result<Self, &'static str> {
        match Self::read(text) {
            Some(place @ (Self::Header(_) | Self::SetCookie(_) | Self::Body(_))) => Ok(place),
            _ => Err(IN_RESPONSE),
        }
    }

    /// The value `request` has here, unless it has none or an empty one.
    #[must_use]
    pub fn in_request(&self, request: &HttpRequest) -> Option<String> {
        let value = match *self {
            Self::Header(name) => first(&request.headers, name),
            Self::Cookie(name) => cookies(&request.headers)
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_owned()),
            Self::Query(name) => {
                let name = percent_decode(name);
                query(&request.url)
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| v)
            }
            Self::Body(pointer) => json(request.body.as_ref())?
                .pointer(pointer)?
                .as_str()
                .map(str::to_owned),
            Self::SetCookie(_) => None,
        };
        value.filter(|v| !v.is_empty())
    }

    /// The value `response` has here, unless it has none or an empty one.
    #[must_use]
    pub fn in_response(&self, response: &HttpResponse) -> Option<String> {
        let value = match *self {
            Self::Header(name) => first(&response.headers, name),
            Self::SetCookie(name) => set_cookies(&response.headers)
                .filter(|(n, _)| *n == name)
                .last()
                .map(|(_, v)| v.to_owned()),
            Self::Body(pointer) => json(response.body.as_ref())?
                .pointer(pointer)?
                .as_str()
                .map(str::to_owned),
            Self::Cookie(_) | Self::Query(_) => None,
        };
        value.filter(|v| !v.is_empty())
    }
}

fn first(headers: &[Header], name: &str) -> Option<String> {
    let found = headers.iter().find(|h| h.name.eq_ignore_ascii_case(name));
    found.map(|h| h.value.clone())
}

/// The cookies the `Cookie` lines send, as `name=value` pairs.
fn cookies(headers: &[Header]) -> impl Iterator<Item = (&str, &str)> {
    let lines = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("cookie"));
    lines
        .flat_map(|h| h.value.split(';'))
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.trim(), value.trim()))
}

/// The cookies the `Set-Cookie` lines set, each its name and value without attributes.
fn set_cookies(headers: &[Header]) -> impl Iterator<Item = (&str, &str)> {
    let lines = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"));
    lines
        .filter_map(|h| h.value.split(';').next()?.split_once('='))
        .map(|(name, value)| (name.trim(), value.trim()))
}

/// A URL's query parameters, decoded.
fn query(url: &str) -> impl Iterator<Item = (String, String)> {
    let url = url.split('#').next().unwrap_or_default();
    let query = url.split_once('?').map_or("", |(_, q)| q);
    (query.split('&').filter(|p| !p.is_empty()))
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(name, value)| (percent_decode(name), percent_decode(value)))
}

/// A body captured as JSON text, parsed. A base64 body is not read.
fn json(body: Option<&Body>) -> Option<serde_json::Value> {
    match body {
        Some(Body::Text(text)) => serde_json::from_str(text).ok(),
        _ => None,
    }
}

/// Calls `found` with the JSON pointer and the text of every string of at least
/// [`MIN_VALUE`] bytes in `value`. Nesting is bounded by `serde_json`'s parser.
fn strings(value: &serde_json::Value, pointer: &mut String, found: &mut impl FnMut(&str, &str)) {
    let at = pointer.len();
    match value {
        serde_json::Value::String(text) if text.len() >= MIN_VALUE => found(pointer, text),
        serde_json::Value::Array(items) => {
            for (n, item) in items.iter().enumerate() {
                let _ = write!(pointer, "/{n}");
                strings(item, pointer, found);
                pointer.truncate(at);
            }
        }
        serde_json::Value::Object(fields) => {
            for (key, item) in fields {
                pointer.push('/');
                pointer.push_str(&key.replace('~', "~0").replace('/', "~1"));
                strings(item, pointer, found);
                pointer.truncate(at);
            }
        }
        _ => {}
    }
}

/// Places and values of at least [`MIN_VALUE`] bytes, each place once, the first kept.
#[derive(Default)]
struct Values {
    places: BTreeSet<String>,
    found: Vec<(String, String)>,
}

impl Values {
    fn add(&mut self, place: String, value: &str) {
        if value.len() >= MIN_VALUE && self.places.insert(place.clone()) {
            self.found.push((place, value.to_owned()));
        }
    }

    /// Every header but the pseudo-headers, which repeat the request line, and `cookie`
    /// or `set-cookie`, whose cookies are places of their own.
    fn headers(&mut self, headers: &[Header], cookie: &str) {
        let own = |h: &&Header| !h.name.starts_with(':') && !h.name.eq_ignore_ascii_case(cookie);
        for h in headers.iter().filter(own) {
            self.add(format!("header:{}", h.name), &h.value);
        }
    }

    fn body(&mut self, body: Option<&Body>) {
        if let Some(value) = json(body) {
            let mut pointer = String::new();
            strings(&value, &mut pointer, &mut |at, text| {
                self.add(format!("body:{at}"), text);
            });
        }
    }
}

/// Every place in `request` with a value of at least [`MIN_VALUE`] bytes, written as a
/// claim writes it, in order: headers, cookies, query parameters, strings of a JSON body.
#[must_use]
pub fn request_values(request: &HttpRequest) -> Vec<(String, String)> {
    let mut values = Values::default();
    values.headers(&request.headers, "cookie");
    for (name, value) in cookies(&request.headers) {
        values.add(format!("cookie:{name}"), value);
    }
    for (name, value) in query(&request.url) {
        values.add(format!("query:{name}"), &value);
    }
    values.body(request.body.as_ref());
    values.found
}

/// Every place in `response` with a value of at least [`MIN_VALUE`] bytes, as
/// [`request_values`] lists a request's.
#[must_use]
pub fn response_values(response: &HttpResponse) -> Vec<(String, String)> {
    let mut values = Values::default();
    values.headers(&response.headers, "set-cookie");
    for (name, value) in set_cookies(&response.headers) {
        values.add(format!("set-cookie:{name}"), value);
    }
    values.body(response.body.as_ref());
    values.found
}

/// Where a value was first seen before a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The exchange, by its position among those searched.
    pub at: usize,
    /// In its response; otherwise in its request.
    pub response: bool,
    pub place: String,
}

/// A value a request sends, known by its place and length only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub place: String,
    pub len: usize,
    pub seen: Option<Seen>,
}

/// For each place of `request` with a value of at least [`MIN_VALUE`] bytes, the first
/// place in `earlier`, searched in order and each request before its response, whose
/// value of at least that length the request's value holds. `earlier` is read only
/// until every value is found.
#[must_use]
pub fn origins(
    request: &HttpRequest,
    earlier: impl IntoIterator<Item = impl Borrow<HttpExchange>>,
) -> Vec<Origin> {
    let wanted = request_values(request);
    let mut seen: Vec<Option<Seen>> = vec![None; wanted.len()];
    let mut open = wanted.len();
    let mut earlier = earlier.into_iter().enumerate();
    // The next exchange is read only while a value is unseen.
    while open > 0 {
        let Some((at, exchange)) = earlier.next() else {
            break;
        };
        let exchange = exchange.borrow();
        let response = exchange.response.as_ref().map(response_values);
        let sides = [
            (false, request_values(&exchange.request)),
            (true, response.unwrap_or_default()),
        ];
        for (in_response, values) in sides {
            for (place, value) in &values {
                for ((_, sent), first) in wanted.iter().zip(&mut seen) {
                    if first.is_none() && sent.contains(value.as_str()) {
                        let place = place.clone();
                        *first = Some(Seen {
                            at,
                            response: in_response,
                            place,
                        });
                        open -= 1;
                    }
                }
            }
        }
    }
    (wanted.into_iter().zip(seen))
        .map(|((place, value), seen)| Origin {
            place,
            len: value.len(),
            seen,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn header(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.into(),
        }
    }

    fn request(url: &str, headers: Vec<Header>, body: Option<&str>) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            url: url.into(),
            headers,
            body: body.map(|b| Body::Text(b.into())),
        }
    }

    fn response(headers: Vec<Header>, body: &str) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers,
            body: Some(Body::Text(body.into())),
        }
    }

    #[test]
    fn a_place_reads_its_value_and_nothing_else() -> Result<(), &'static str> {
        let sent = request(
            "https://api.shop.example/v1/cart?token=a%2Fb&page=2#top",
            vec![
                header("authorization", "Bearer tok-1"),
                header("Authorization", "Bearer tok-2"),
                header("cookie", "theme=dark; sid=s-1"),
                header("Cookie", "csrf=c-1"),
                header("x-empty", ""),
            ],
            Some(r#"{"a": {"b/c": ["x", "tok-3"]}, "n": 5}"#),
        );
        let read = |place: &str| Ok::<_, &'static str>(Place::request(place)?.in_request(&sent));
        assert_eq!(read("header:Authorization")?, Some("Bearer tok-1".into()));
        assert_eq!(read("cookie:sid")?, Some("s-1".into()));
        assert_eq!(read("cookie:csrf")?, Some("c-1".into()));
        assert_eq!(read("query:token")?, Some("a/b".into()));
        assert_eq!(read("body:/a/b~1c/1")?, Some("tok-3".into()));
        for none in [
            "cookie:SID",
            "header:x-empty",
            "query:top",
            "body:/n",
            "body:/a/x",
        ] {
            assert_eq!(read(none)?, None, "{none}");
        }
        let answer = response(
            vec![
                header("Set-Cookie", "sid=old; Path=/"),
                header("set-cookie", "sid=new; HttpOnly"),
                header("X-Csrf", "c-2"),
            ],
            r#"{"data": {"token": "tok-4"}}"#,
        );
        let read =
            |place: &str| Ok::<_, &'static str>(Place::response(place)?.in_response(&answer));
        assert_eq!(read("set-cookie:sid")?, Some("new".into()));
        assert_eq!(read("header:x-csrf")?, Some("c-2".into()));
        assert_eq!(read("body:/data/token")?, Some("tok-4".into()));
        // A request has no Set-Cookie place, and a response no cookie or query place.
        for refused in [
            "set-cookie:sid",
            "header:",
            "header:a b",
            "body:token",
            "path:/",
            "token",
        ] {
            assert!(Place::request(refused).is_err(), "{refused}");
        }
        for refused in ["cookie:sid", "query:token", "body:", "set-cookie:a=b"] {
            assert!(Place::response(refused).is_err(), "{refused}");
        }
        Ok(())
    }

    #[test]
    fn a_request_value_is_traced_to_where_it_first_appeared() {
        let exchange = |request, response| HttpExchange {
            request,
            response: Some(response),
        };
        let agent = header("user-agent", "Mozilla/5.0 (X11)");
        let earlier = [
            exchange(
                request("https://shop.example/", vec![agent.clone()], None),
                response(
                    vec![header("set-cookie", "sid=sid-0123456789; Path=/")],
                    "<html>",
                ),
            ),
            exchange(
                request(
                    "https://api.shop.example/v1/login",
                    vec![agent.clone()],
                    None,
                ),
                response(vec![], r#"{"token": "tok-aaaaaaaa", "short": "abc"}"#),
            ),
            exchange(
                request(
                    "https://api.shop.example/v1/token",
                    vec![header("x-csrf", "csrf-0000000001")],
                    None,
                ),
                response(
                    vec![header("x-csrf", "csrf-0000000001")],
                    r#"{"a/b": ["tok-bbbbbbbb"]}"#,
                ),
            ),
        ];
        let sent = request(
            "https://api.shop.example/v1/me?page=10000000&n=1",
            vec![
                agent,
                header("authorization", "Bearer tok-bbbbbbbb"),
                header("cookie", "sid=sid-0123456789; abc=abc"),
                header(":path", "/v1/me?page=10000000"),
                header("x-short", "abc"),
                header("x-csrf", "csrf-0000000001"),
            ],
            Some(r#"{"note": "never seen before"}"#),
        );
        let seen = |at, response, place: &str| {
            let place = place.to_owned();
            Some(Seen {
                at,
                response,
                place,
            })
        };
        let row = |place: &str, len, seen| Origin {
            place: place.to_owned(),
            len,
            seen,
        };
        assert_eq!(
            origins(&sent, &earlier),
            [
                row("header:user-agent", 17, seen(0, false, "header:user-agent")),
                row("header:authorization", 19, seen(2, true, "body:/a~1b/0")),
                // Sent and answered in one exchange: its request came first.
                row("header:x-csrf", 15, seen(2, false, "header:x-csrf")),
                row("cookie:sid", 14, seen(0, true, "set-cookie:sid")),
                row("query:page", 8, None),
                row("body:/note", 17, None),
            ]
        );
        // Once every value is found, nothing more is read.
        let mut read = 0;
        let counted = earlier.iter().inspect(|_| read += 1);
        let only = request(
            "https://api.shop.example/v1/me",
            vec![header("cookie", "sid=sid-0123456789")],
            None,
        );
        assert!(origins(&only, counted).iter().all(|o| o.seen.is_some()));
        assert_eq!(read, 1);
    }
}
