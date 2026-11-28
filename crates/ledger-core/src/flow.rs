//! Where a value a request sends came from earlier in its session. A place is written
//! `kind:name`: in a request `header:Authorization`, `cookie:sid`, `query:token` or
//! `body:/a/b`, a JSON pointer into a JSON body; in a response `header:X-Csrf`,
//! `set-cookie:sid` or `body:/data/token`. No value under [`MIN_VALUE`] bytes is matched.

use crate::{Body, Header, HttpRequest, HttpResponse, percent_decode};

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
}
