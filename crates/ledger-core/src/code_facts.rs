//! The calls a pattern search found in recovered JavaScript that name an address, such
//! as `fetch` and `XMLHttpRequest`, and which of those addresses no captured request
//! shows.
//!
//! The search is a tool's; reading an address out of the code, as text, is done here:
//! [`template_of`]. A template stands for every address the code can build: [`HOLE`]
//! for each part it computes when it runs.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use crate::source_tree::ModulePath;
use crate::{EvidenceId, HttpRequest, ToolRef, url_host_and_path};

/// Stands for a part of an address the code computes when it runs: any run of
/// characters within one segment of a path, or within a host.
pub const HOLE: &str = "{}";

/// One call that names an address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Call {
    pub module: ModulePath,
    /// Where the call starts in the module, counted from 1. The column counts characters.
    pub line: NonZeroU32,
    pub column: NonZeroU32,
    /// The rule that matched, such as `fetch` or `xhr`.
    pub rule: String,
    /// The HTTP method, in capitals, when the call states it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// The address as the code writes it, cut at [`CodeFacts::ADDRESS`] bytes.
    pub address: String,
    /// The address with [`HOLE`] for each part the code computes, when it can be read as one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
}

impl Call {
    /// Where it is, as an editor names a place: `module-318.js:3:12`.
    #[must_use]
    pub fn at(&self) -> String {
        format!("{}:{}:{}", self.module.as_str(), self.line, self.column)
    }
}

/// Evidence format for `EvidenceKind::CodeFacts`: the calls one tool found in the
/// modules of one source tree. Only [`CodeFacts::new`] makes one, and reading one back
/// checks what it checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Parts")]
pub struct CodeFacts {
    tool: ToolRef,
    tree: EvidenceId,
    script: EvidenceId,
    found: u64,
    calls: Vec<Call>,
}

#[derive(Deserialize)]
struct Parts {
    tool: ToolRef,
    tree: EvidenceId,
    script: EvidenceId,
    found: u64,
    calls: Vec<Call>,
}

impl TryFrom<Parts> for CodeFacts {
    type Error = String;
    fn try_from(parts: Parts) -> Result<Self, String> {
        let Parts {
            tool,
            tree,
            script,
            found,
            calls,
        } = parts;
        if calls.len() > Self::MAX_CALLS || found < calls.len() as u64 {
            return Err(format!(
                "{} calls kept of {found} found, limit {}",
                calls.len(),
                Self::MAX_CALLS
            ));
        }
        if !calls.is_sorted() {
            return Err("the calls are not in order".into());
        }
        let long = |call: &Call| {
            call.rule.is_empty()
                || call.rule.len() > Self::RULE
                || call.address.len() > Self::ADDRESS + '…'.len_utf8()
                || call
                    .template
                    .as_ref()
                    .is_some_and(|t| t.len() > Self::ADDRESS)
                || call.method.as_ref().is_some_and(|m| !is_method(m))
        };
        if let Some(call) = calls.iter().find(|call| long(call)) {
            return Err(format!("the call at {} is out of bounds", call.at()));
        }
        Ok(Self {
            tool,
            tree,
            script,
            found,
            calls,
        })
    }
}

impl CodeFacts {
    /// The largest record read.
    pub const MAX: usize = 16 << 20;
    /// Most calls kept: enough to map a site's own code, not every call of a framework.
    pub const MAX_CALLS: usize = 1000;
    /// Longest address or template kept, in bytes.
    pub const ADDRESS: usize = 400;
    /// Longest rule id, in bytes.
    pub const RULE: usize = 64;

    /// The facts of `calls`, in order and within the limits: an address is cut at
    /// [`CodeFacts::ADDRESS`] bytes, a longer template is dropped, and past
    /// [`CodeFacts::MAX_CALLS`] the calls are counted, not kept.
    ///
    /// # Errors
    /// A call names no rule, a rule over [`CodeFacts::RULE`] bytes, or a method that is
    /// not one.
    pub fn new(
        tool: ToolRef,
        tree: EvidenceId,
        script: EvidenceId,
        mut calls: Vec<Call>,
    ) -> Result<Self, String> {
        for call in &mut calls {
            if let Some((at, _)) =
                (call.address.char_indices()).find(|(at, c)| at + c.len_utf8() > Self::ADDRESS)
            {
                call.address.truncate(at);
                call.address.push('…');
            }
            if call
                .template
                .as_ref()
                .is_some_and(|t| t.len() > Self::ADDRESS)
            {
                call.template = None;
            }
        }
        calls.sort();
        let found = calls.len() as u64;
        calls.truncate(Self::MAX_CALLS);
        Self::try_from(Parts {
            tool,
            tree,
            script,
            found,
            calls,
        })
    }

    /// A stored record.
    ///
    /// # Errors
    /// The bytes are over [`CodeFacts::MAX`] or are not a record.
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > Self::MAX {
            let size = bytes.len();
            return Err(format!("code facts are {size} bytes, limit {}", Self::MAX));
        }
        serde_json::from_slice(bytes).map_err(|why| format!("the code facts do not read: {why}"))
    }

    /// The tool, and the version it reported.
    #[must_use]
    pub const fn tool(&self) -> &ToolRef {
        &self.tool
    }

    /// The `source_tree` searched.
    #[must_use]
    pub const fn tree(&self) -> &EvidenceId {
        &self.tree
    }

    /// The script the tree was recovered from, as `artifact` evidence.
    #[must_use]
    pub const fn script(&self) -> &EvidenceId {
        &self.script
    }

    /// How many calls the search found; more than [`CodeFacts::calls`] holds when it
    /// found more than [`CodeFacts::MAX_CALLS`].
    #[must_use]
    pub const fn found(&self) -> u64 {
        self.found
    }

    /// The calls kept, by module, line and column.
    #[must_use]
    pub const fn calls(&self) -> &[Call] {
        self.calls.as_slice()
    }
}

/// Whether `text` is an HTTP method in capitals.
fn is_method(text: &str) -> bool {
    (1..=16).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_uppercase())
}

/// The method a call states, in capitals, if `text` is one.
#[must_use]
pub fn method(text: &str) -> Option<String> {
    let method = text.to_ascii_uppercase();
    is_method(&method).then_some(method)
}

/// What one token of JavaScript is. Only what reading an address needs is told apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A string literal, quotes included.
    Text,
    /// A template literal, backticks included.
    Template,
    Name,
    Punct(u8),
    /// A number or a regular expression.
    Other,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: Kind,
    start: usize,
    end: usize,
}

/// How deep templates may nest inside each other's `${}` before the text is not read.
const NESTING: usize = 16;

const fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// The next token at or after `at`, past spaces and comments, or `None` at the end.
/// `Err` when the text ends inside a token or nests too deep.
fn next(b: &[u8], mut at: usize, prev: Option<Kind>, depth: usize) -> Result<Option<Token>, ()> {
    loop {
        let Some(&c) = b.get(at) else { return Ok(None) };
        let following = b.get(at + 1).copied();
        let start = at;
        let (kind, end) = match (c, following) {
            (b' ' | b'\t' | b'\n' | b'\r', _) => {
                at += 1;
                continue;
            }
            (b'/', Some(b'/')) => {
                at = (b[at..].iter().position(|&c| c == b'\n')).map_or(b.len(), |n| at + n);
                continue;
            }
            (b'/', Some(b'*')) => {
                let close = b[at + 2..].windows(2).position(|w| w == b"*/").ok_or(())?;
                at += close + 4;
                continue;
            }
            (b'"' | b'\'', _) => (Kind::Text, quoted_end(b, at)?),
            (b'`', _) => (Kind::Template, template_end(b, at, depth)?),
            (b'/', _) if regex_may_start(prev) => (Kind::Other, regex_end(b, at)?),
            (c, _) if is_name(c) && !c.is_ascii_digit() => (Kind::Name, run(b, at, is_name)),
            (c, _) if c.is_ascii_digit() => (Kind::Other, run(b, at, |c| is_name(c) || c == b'.')),
            (c, _) => (Kind::Punct(c), at + 1),
        };
        return Ok(Some(Token { kind, start, end }));
    }
}

fn run(b: &[u8], at: usize, more: impl Fn(u8) -> bool) -> usize {
    (b[at..].iter().position(|&c| !more(c))).map_or(b.len(), |n| at + n)
}

/// A `/` starts a regular expression where a value is expected, not after one.
const fn regex_may_start(prev: Option<Kind>) -> bool {
    match prev {
        None => true,
        Some(Kind::Punct(p)) => !matches!(p, b')' | b']' | b'}'),
        Some(_) => false,
    }
}

/// Past the closing quote of the string literal at `at`.
fn quoted_end(b: &[u8], at: usize) -> Result<usize, ()> {
    let quote = b[at];
    let mut i = at + 1;
    while let Some(&c) = b.get(i) {
        match c {
            b'\\' => i += 2,
            b'\n' | b'\r' => return Err(()),
            c if c == quote => return Ok(i + 1),
            _ => i += 1,
        }
    }
    Err(())
}

/// Past the closing backtick of the template literal at `at`.
fn template_end(b: &[u8], at: usize, depth: usize) -> Result<usize, ()> {
    let mut i = at + 1;
    while let Some(&c) = b.get(i) {
        match c {
            b'\\' => i += 2,
            b'`' => return Ok(i + 1),
            b'$' if b.get(i + 1) == Some(&b'{') => i = code_end(b, i + 2, depth + 1)? + 1,
            _ => i += 1,
        }
    }
    Err(())
}

/// Where the `}` is that closes the code of a substitution starting at `at`.
fn code_end(b: &[u8], mut at: usize, depth: usize) -> Result<usize, ()> {
    if depth > NESTING {
        return Err(());
    }
    let (mut open, mut prev) = (0_usize, None);
    while let Some(token) = next(b, at, prev, depth)? {
        match token.kind {
            Kind::Punct(b'{') => open += 1,
            Kind::Punct(b'}') if open == 0 => return Ok(token.start),
            Kind::Punct(b'}') => open -= 1,
            _ => {}
        }
        (at, prev) = (token.end, Some(token.kind));
    }
    Err(())
}

/// Past the closing `/` and the flags of the regular expression at `at`.
fn regex_end(b: &[u8], at: usize) -> Result<usize, ()> {
    let (mut i, mut class) = (at + 1, false);
    while let Some(&c) = b.get(i) {
        match c {
            b'\\' => i += 1,
            b'\n' | b'\r' => return Err(()),
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => return Ok(run(b, i + 1, is_name)),
            _ => {}
        }
        i += 1;
    }
    Err(())
}

/// Every token of `text`, or `None` when it does not lex as JavaScript.
fn tokens(text: &str) -> Option<Vec<Token>> {
    let b = text.as_bytes();
    let (mut out, mut at) = (Vec::new(), 0);
    while let Some(token) = next(b, at, out.last().map(|t: &Token| t.kind), 0).ok()? {
        at = token.end;
        out.push(token);
    }
    Some(out)
}

/// The value of a literal's body: its escapes decoded, as JavaScript decodes them.
fn cooked(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let code = |chars: &mut std::str::Chars, n: usize| {
            let hex: String = chars.by_ref().take(n).collect();
            u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
        };
        let decoded = match chars.next() {
            Some('n') => Some('\n'),
            Some('r') => Some('\r'),
            Some('t') => Some('\t'),
            Some('b') => Some('\u{8}'),
            Some('f') => Some('\u{c}'),
            Some('v') => Some('\u{b}'),
            Some('0') => Some('\0'),
            Some('x') => Some(code(&mut chars, 2).unwrap_or('\u{fffd}')),
            Some('u') if chars.as_str().starts_with('{') => {
                let close = chars.as_str().find('}').unwrap_or(0);
                let hex = chars.as_str().get(1..close).unwrap_or_default();
                let decoded = u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
                chars.nth(close);
                Some(decoded.unwrap_or('\u{fffd}'))
            }
            Some('u') => Some(code(&mut chars, 4).unwrap_or('\u{fffd}')),
            // A line ended by a backslash goes on with the next one.
            Some('\r') => {
                if chars.as_str().starts_with('\n') {
                    chars.next();
                }
                None
            }
            Some('\n' | '\u{2028}' | '\u{2029}') | None => None,
            Some(other) => Some(other),
        };
        out.extend(decoded);
    }
    out
}

/// A piece of an address: text the code writes, or a part it computes.
enum Part {
    Text(String),
    Hole,
}

/// What `name` adds to an address: the text of the `const` it names, or a hole.
fn named(name: &str, consts: &BTreeMap<&str, &str>) -> Part {
    consts
        .get(name)
        .map_or(Part::Hole, |text| Part::Text((*text).to_owned()))
}

/// The pieces of the template literal `text`, backticks included.
fn template_parts(text: &str, consts: &BTreeMap<&str, &str>) -> Option<Vec<Part>> {
    let b = text.as_bytes();
    let (mut parts, mut from, mut i) = (Vec::new(), 1, 1);
    let end = b.len().checked_sub(1)?;
    while i < end {
        match b[i] {
            b'\\' => i += 2,
            b'$' if b.get(i + 1) == Some(&b'{') => {
                parts.push(Part::Text(cooked(text.get(from..i)?)));
                let close = code_end(b, i + 2, 1).ok()?;
                let code = text.get(i + 2..close)?.trim();
                let plain = tokens(code).is_some_and(|t| {
                    matches!(
                        t[..],
                        [Token {
                            kind: Kind::Name,
                            ..
                        }]
                    )
                });
                parts.push(if plain {
                    named(code, consts)
                } else {
                    Part::Hole
                });
                (from, i) = (close + 1, close + 1);
            }
            _ => i += 1,
        }
    }
    parts.push(Part::Text(cooked(text.get(from..end)?)));
    Some(parts)
}

/// The text a string literal or a template literal with nothing computed in it stands
/// for; `None` for any other expression.
#[must_use]
pub fn literal(text: &str) -> Option<String> {
    let found = tokens(text)?;
    match found[..] {
        [
            Token {
                kind: Kind::Text,
                start,
                end,
            },
        ] => Some(cooked(text.get(start + 1..end - 1)?)),
        [
            Token {
                kind: Kind::Template,
                start,
                end,
            },
        ] => {
            let parts = template_parts(text.get(start..end)?, &BTreeMap::new())?;
            let mut out = String::new();
            for part in parts {
                match part {
                    Part::Text(piece) => out.push_str(&piece),
                    Part::Hole => return None,
                }
            }
            Some(out)
        }
        _ => None,
    }
}

/// Splits `tokens` at the commas, or the plus signs, that are outside every bracket.
/// `None` when the brackets do not balance.
fn split_at(tokens: &[Token], at: u8) -> Option<Vec<&[Token]>> {
    let (mut pieces, mut depth, mut from) = (Vec::new(), 0_usize, 0);
    for (i, token) in tokens.iter().enumerate() {
        match token.kind {
            Kind::Punct(b'(' | b'[' | b'{') => depth += 1,
            Kind::Punct(b')' | b']' | b'}') => depth = depth.checked_sub(1)?,
            Kind::Punct(p) if p == at && depth == 0 => {
                pieces.push(&tokens[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    (depth == 0).then(|| {
        pieces.push(&tokens[from..]);
        pieces
    })
}

/// An address as a template, when the code writes it as one: a string literal as it
/// is, a template literal with [`HOLE`] for each `${...}`, and a `+` of those and of
/// anything else, each other operand a hole. A name in `consts` reads as its text: a
/// `const` at the top of the module that nothing else in it binds. `None` for anything
/// that does not start with text the code writes, such as a bare name or a call: such
/// an address says nothing about where it goes.
#[must_use]
pub fn template_of(address: &str, consts: &BTreeMap<&str, &str>) -> Option<String> {
    let found = tokens(address)?;
    let operands = split_at(&found, b'+')?;
    // Anything that binds looser than `+` outside brackets, such as `a || "/x"` or
    // `c ? "/a" : "/b"`, is not one address.
    let loose = |token: &&Token| match token.kind {
        Kind::Punct(p) => !matches!(p, b'+' | b'.' | b'(' | b')' | b'[' | b']' | b'{' | b'}'),
        _ => false,
    };
    let mut parts = Vec::new();
    for operand in &operands {
        let mut depth = 0_usize;
        for token in *operand {
            match token.kind {
                Kind::Punct(b'(' | b'[' | b'{') => depth += 1,
                Kind::Punct(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                _ if depth == 0 && loose(&token) => {
                    // Optional chaining, `a?.b`, is a member access.
                    let chained = token.kind == Kind::Punct(b'?')
                        && address.as_bytes().get(token.end) == Some(&b'.');
                    if !chained {
                        return None;
                    }
                }
                _ => {}
            }
        }
        match operand[..] {
            [] => return None,
            [
                Token {
                    kind: Kind::Text,
                    start,
                    end,
                },
            ] => {
                parts.push(Part::Text(cooked(address.get(start + 1..end - 1)?)));
            }
            [
                Token {
                    kind: Kind::Template,
                    start,
                    end,
                },
            ] => {
                parts.extend(template_parts(address.get(start..end)?, consts)?);
            }
            [
                Token {
                    kind: Kind::Name,
                    start,
                    end,
                },
            ] => parts.push(named(address.get(start..end)?, consts)),
            _ => parts.push(Part::Hole),
        }
    }
    let mut out = String::new();
    for part in parts {
        match part {
            Part::Text(text) => out.push_str(&text),
            Part::Hole if !out.ends_with(HOLE) => out.push_str(HOLE),
            Part::Hole => {}
        }
    }
    (!out.is_empty() && !out.starts_with(HOLE)).then_some(out)
}

/// The entries of an object literal, each key with the text of its value, in order.
/// `None` when `text` is not an object literal, or has an entry whose key the code
/// computes (`[key]: value` or `...spread`), which could be any key.
#[must_use]
pub fn entries(text: &str) -> Option<Vec<(String, &str)>> {
    let found = tokens(text)?;
    let (first, inside) = found.split_first()?;
    let (last, inside) = inside.split_last()?;
    if first.kind != Kind::Punct(b'{') || last.kind != Kind::Punct(b'}') {
        return None;
    }
    let mut out = Vec::new();
    for entry in split_at(inside, b',')? {
        let key = |token: &Token| match token.kind {
            Kind::Name => text.get(token.start..token.end).map(str::to_owned),
            Kind::Text => text.get(token.start + 1..token.end - 1).map(cooked),
            _ => None,
        };
        match entry {
            [
                Token {
                    kind: Kind::Punct(b'.' | b'['),
                    ..
                },
                ..,
            ] => return None,
            [only] => out.push((key(only)?, text.get(only.start..only.end)?)),
            [
                name,
                Token {
                    kind: Kind::Punct(b':'),
                    ..
                },
                value @ ..,
            ] => {
                let (Some(start), Some(end)) = (value.first(), value.last()) else {
                    return None;
                };
                if let Some(key) = key(name) {
                    out.push((key, text.get(start.start..end.end)?));
                }
            }
            // Nothing, or a method, a getter or a setter: none of them names an address.
            _ => {}
        }
    }
    Some(out)
}

/// An address the code names, read against the address of the script it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named<'f> {
    pub method: Option<&'f str>,
    /// The host as the address writes it. `None` for a path the code writes without
    /// one, such as `/v1/cart`: it goes to the host of the page, which the code does
    /// not name.
    pub host: Option<String>,
    /// The path, with no query string or fragment.
    pub path: String,
    /// The calls that name it, in the order of the facts.
    pub calls: Vec<&'f Call>,
}

impl Named<'_> {
    /// As an endpoint is written: `GET api.shop.example/v1/cart/{}`, or `/v1/cart/{}`
    /// when the code states neither a method nor a host.
    #[must_use]
    pub fn shown(&self) -> String {
        let method = self.method.map_or_else(String::new, |m| format!("{m} "));
        format!(
            "{method}{}{}",
            self.host.as_deref().unwrap_or_default(),
            self.path
        )
    }

    /// Whether a captured request is one this address stands for.
    #[must_use]
    pub fn captured_by(&self, request: &HttpRequest) -> bool {
        let (host, path) = url_host_and_path(&request.url);
        self.method
            .is_none_or(|m| m.eq_ignore_ascii_case(&request.method))
            && self
                .host
                .as_deref()
                .is_none_or(|h| fits(&h.to_ascii_lowercase(), &host.to_ascii_lowercase()))
            && same_shape(&self.path, path, fits)
    }

    /// Text the code writes in its path, not counting holes: more is more specific.
    fn written(&self) -> usize {
        self.path.len() - self.path.matches(HOLE).count() * HOLE.len()
    }
}

/// Whether `text` is one of the strings `pattern` stands for, each [`HOLE`] in it any
/// run of characters.
#[must_use]
pub fn fits(pattern: &str, text: &str) -> bool {
    let mut pieces = pattern.split(HOLE);
    let first = pieces.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let pieces: Vec<&str> = pieces.collect();
    let Some((last, middle)) = pieces.split_last() else {
        return rest.is_empty();
    };
    for piece in middle {
        match rest.find(piece) {
            Some(at) => rest = &rest[at + piece.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Whether two paths have as many segments, each pair agreeing as `segment` says.
#[must_use]
pub fn same_shape(code: &str, other: &str, segment: impl Fn(&str, &str) -> bool) -> bool {
    code.split('/').count() == other.split('/').count()
        && code
            .split('/')
            .zip(other.split('/'))
            .all(|(a, b)| segment(a, b))
}

/// Where `template` goes from the script at `script`: its host if it writes one, and
/// its path. A path that starts with `/` keeps no host; any other relative address is
/// resolved against the script's own address. `None` for an address that goes nowhere
/// on the network, such as `data:` or `blob:`.
fn placed(template: &str, script: &str) -> Option<(Option<String>, String)> {
    let path_only = |path: &str| {
        let path = path.split(['?', '#']).next().unwrap_or_default();
        if path.is_empty() {
            "/".to_owned()
        } else {
            path.to_owned()
        }
    };
    let scheme = template
        .split_once(':')
        .map(|(scheme, rest)| (scheme, rest.starts_with("//")));
    let named_scheme = scheme.filter(|(s, _)| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    });
    let absolute = match (template.strip_prefix("//"), named_scheme) {
        (Some(rest), _) => Some(rest),
        (None, Some((_, true))) => template.split_once("://").map(|(_, rest)| rest),
        (None, Some((_, false))) => return None,
        (None, None) => None,
    };
    if let Some(rest) = absolute {
        let (host, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        return (!host.is_empty()).then(|| (Some(host.to_owned()), path_only(path)));
    }
    if template.starts_with('/') {
        return Some((None, path_only(template)));
    }
    let (host, path) = url_host_and_path(script);
    let directory = &path[..path.rfind('/').map_or(0, |at| at + 1)];
    let mut segments: Vec<&str> = Vec::new();
    let joined = format!("{directory}{}", path_only(template).trim_start_matches('/'));
    for segment in joined.split('/').skip(1) {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    let host = (!host.is_empty()).then(|| host.to_owned());
    Some((host, format!("/{}", segments.join("/"))))
}

/// The addresses the calls in `facts` name, read against the address of their
/// script, one per method, host and path. A call whose address is no template names
/// none.
#[must_use]
pub fn named_in<'f>(facts: &'f CodeFacts, script: &str) -> Vec<Named<'f>> {
    type Place<'f> = (Option<&'f str>, Option<String>, String);
    let mut by: BTreeMap<Place<'f>, Vec<&Call>> = BTreeMap::new();
    for call in facts.calls() {
        let placed = call.template.as_deref().and_then(|t| placed(t, script));
        if let Some((host, path)) = placed {
            let method = call.method.as_deref();
            by.entry((method, host, path)).or_default().push(call);
        }
    }
    (by.into_iter())
        .map(|((method, host, path), calls)| Named {
            method,
            host,
            path,
            calls,
        })
        .collect()
}

/// The addresses the code in `facts` names that none of `requests` shows, most
/// specific first: the most text written in the path, then those with a host, then
/// those with a method. A captured request shows an address when its path fits the
/// template, its host does when the code names one, and its method does when the code
/// states one. `script` is the script's own address, which a relative address is read
/// against.
#[must_use]
pub fn uncaptured<'f>(
    facts: &'f CodeFacts,
    script: &str,
    requests: &[&HttpRequest],
) -> Vec<Named<'f>> {
    let mut left: Vec<Named<'f>> = (named_in(facts, script).into_iter())
        .filter(|named| !requests.iter().any(|r| named.captured_by(r)))
        .collect();
    left.sort_by_key(|n| {
        let shown = n.shown();
        (
            std::cmp::Reverse(n.written()),
            n.host.is_none(),
            n.method.is_none(),
            shown,
        )
    });
    left
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(address: &str) -> Option<String> {
        template_of(
            address,
            &BTreeMap::from([("n", "https://api.shop.example/v1")]),
        )
    }

    #[test]
    fn an_address_reads_as_a_template_when_the_code_writes_where_it_goes() {
        let read = [
            // Literals as they are, with their escapes decoded.
            r#""/v1/cart""#,
            r"'\/v1/cart\x2Fme'",
            "`https://api.shop.example/v1/cart`",
            // Each computed part is a hole, and holes side by side are one.
            "`/v1/cart/${e}`",
            "`/v1/${a}${b}/items?page=${p}`",
            r#""/v1/cart/" + e + "/items""#,
            r#""/v1/cart/" + e.id + "/" + f(x, "y") + (a || "")"#,
            r#""/v1/" + `${e}/` + 'x'"#,
            // A top-level `const` reads as its text.
            "`${n}/cart/${e}`",
            r#"n + "/cart/" + e"#,
            "n",
            "`${ n }`",
            // Text inside a computed part is not read; a brace in it does not end it.
            r#"`/v1/${{a: "}"}[k]}/x`"#,
            "\"/a\" /* the cart */ + e",
        ];
        let not_read = [
            // A bare name or a call says nothing about where the address goes.
            "e",
            "url.href",
            "f(\"/v1/cart\")",
            "new URL(\"/v1\", base)",
            "`${e}/cart`",
            "e + \"/cart\"",
            "`${n.x}/cart`",
            // Not one address.
            r#"a ? "/v1/a" : "/v1/b""#,
            r#"e || "/v1/cart""#,
            r#""/v1" - 1"#,
            // Not JavaScript that ends.
            "\"/v1/cart",
            "`/v1/${e`",
            "(\"/v1\"",
            "",
            "\"\"",
        ];
        let got: Vec<(&str, Option<String>)> = (read.iter().chain(&not_read))
            .map(|a| (*a, template(a)))
            .collect();
        let want: Vec<(&str, Option<String>)> = [
            Some("/v1/cart"),
            Some("/v1/cart/me"),
            Some("https://api.shop.example/v1/cart"),
            Some("/v1/cart/{}"),
            Some("/v1/{}/items?page={}"),
            Some("/v1/cart/{}/items"),
            Some("/v1/cart/{}/{}"),
            Some("/v1/{}/x"),
            Some("https://api.shop.example/v1/cart/{}"),
            Some("https://api.shop.example/v1/cart/{}"),
            Some("https://api.shop.example/v1"),
            Some("https://api.shop.example/v1"),
            Some("/v1/{}/x"),
            Some("/a{}"),
        ]
        .into_iter()
        .chain(not_read.iter().map(|_| None))
        .zip(read.iter().chain(&not_read))
        .map(|(t, a)| (*a, t.map(str::to_owned)))
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn an_object_literal_gives_its_entries_unless_a_key_is_computed() {
        let read = |text| {
            entries(text).map(|e| {
                e.into_iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            read(
                r#"{ method: "POST", "url": `/v1/${a}`, body, headers: {a: [1, 2]}, f() { return 1 } }"#
            ),
            Some(vec![
                r#"method="POST""#.to_owned(),
                "url=`/v1/${a}`".to_owned(),
                "body=body".to_owned(),
                "headers={a: [1, 2]}".to_owned(),
            ])
        );
        assert_eq!(read("{}"), Some(vec![]));
        assert_eq!(read("{ ...o, method: \"GET\" }"), None);
        assert_eq!(read("{ [k]: \"GET\" }"), None);
        assert_eq!(read("o"), None);
        assert_eq!(read("{ a: 1 } + b"), None);
        assert_eq!(literal("'PUT'").as_deref(), Some("PUT"));
        assert_eq!(literal("`PUT`").as_deref(), Some("PUT"));
        assert_eq!(literal("`${m}`"), None);
        assert_eq!(literal("m"), None);
    }

    fn call(line: u32, method: Option<&str>, template: &str) -> Result<Call, String> {
        Ok(Call {
            module: ModulePath::new("src/api.js")?,
            line: NonZeroU32::new(line).ok_or("line 0")?,
            column: NonZeroU32::MIN,
            rule: "fetch".into(),
            method: method.map(Into::into),
            address: format!("`{template}`"),
            template: Some(template.into()),
        })
    }

    fn facts(calls: Vec<Call>) -> Result<CodeFacts, String> {
        let tool = ToolRef {
            id: "ast-grep".into(),
            version: "0.51.3, rules 0".into(),
        };
        let (tree, script) = (EvidenceId::of(b"tree"), EvidenceId::of(b"script"));
        CodeFacts::new(tool, tree, script, calls)
    }

    fn get(method: &str, url: &str) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
        }
    }

    #[test]
    fn the_addresses_no_capture_shows_are_the_ones_no_request_fits() -> Result<(), String> {
        let script = "https://shop.example/static/js/main.4f2a.js";
        let facts = facts(vec![
            call(1, Some("GET"), "https://api.shop.example/v1/cart/{}")?,
            call(2, Some("POST"), "https://api.shop.example/v1/cart/{}")?,
            call(3, None, "https://API.shop.example/v1/orders?page={}")?,
            call(4, Some("GET"), "/v1/search/{}.json")?,
            call(5, Some("GET"), "cart/{}/total")?,
            call(6, None, "../img/{}")?,
            call(7, None, "data:text/plain,{}")?,
            call(8, Some("GET"), "https://api.shop.example/v1/cart/{}")?,
        ])?;
        let captured = [
            get("GET", "https://api.shop.example/v1/cart/me"),
            get("get", "https://api.shop.example/v1/orders?page=2"),
            get("GET", "https://cdn.shop.example/v1/search/shoes.json?x=1"),
        ];
        let requests: Vec<&HttpRequest> = captured.iter().collect();
        let left: Vec<(String, Vec<u32>)> = (uncaptured(&facts, script, &requests).iter())
            .map(|n| (n.shown(), n.calls.iter().map(|c| c.line.get()).collect()))
            .collect();
        // The cart's GET, the orders (any method), and the search (no host, so any
        // host) are captured. The cart's POST is not: a method mismatch. A relative
        // path is read against the script's own address. `data:` goes nowhere.
        assert_eq!(
            left,
            [
                (
                    "GET shop.example/static/js/cart/{}/total".to_owned(),
                    vec![5]
                ),
                ("shop.example/static/img/{}".to_owned(), vec![6]),
                ("POST api.shop.example/v1/cart/{}".to_owned(), vec![2]),
            ]
        );
        let all: Vec<String> = named_in(&facts, script).iter().map(Named::shown).collect();
        assert_eq!(all.len(), 6, "{all:?}");
        Ok(())
    }

    #[test]
    fn facts_keep_their_calls_in_order_within_the_limits() -> Result<(), String> {
        let long = format!("/v1/{}", "a".repeat(CodeFacts::ADDRESS));
        let mut calls: Vec<Call> = (1..=u32::try_from(CodeFacts::MAX_CALLS + 1)
            .map_err(|e| e.to_string())?)
            .rev()
            .map(|line| call(line, None, "/v1/x"))
            .collect::<Result<_, _>>()?;
        calls[0].address.clone_from(&long);
        calls[0].template = Some(long.clone());
        let facts = facts(calls)?;
        assert_eq!(facts.found(), CodeFacts::MAX_CALLS as u64 + 1);
        assert_eq!(facts.calls().len(), CodeFacts::MAX_CALLS);
        assert!(facts.calls().iter().map(|c| c.line.get()).eq(1..=1000));
        let bytes = serde_json::to_vec(&facts).map_err(|e| e.to_string())?;
        assert_eq!(CodeFacts::read(&bytes)?, facts);
        // The last line held the long address; it was cut, then counted, not kept.
        let short = self::facts(vec![
            call(1, None, "/v1/x")?,
            Call {
                address: long.clone(),
                template: Some(long),
                ..call(2, None, "/x")?
            },
        ])?;
        let cut = &short.calls()[1];
        assert_eq!(
            (cut.address.len(), &cut.template),
            (CodeFacts::ADDRESS + '…'.len_utf8(), &None)
        );
        let stored = String::from_utf8(serde_json::to_vec(&short).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        assert!(CodeFacts::read(stored.replace("\"line\":1", "\"line\":3").as_bytes()).is_err());
        assert!(CodeFacts::read(stored.replace("\"found\":2", "\"found\":1").as_bytes()).is_err());
        assert!(CodeFacts::read(&vec![b' '; CodeFacts::MAX + 1]).is_err());
        Ok(())
    }

    proptest::proptest! {
        #[test]
        fn reading_any_text_as_an_address_never_panics(text in "\\PC{0,40}", code in "[`'\"${}()/\\\\+a-z.:?*\n ]{0,40}") {
            let consts = BTreeMap::from([("a", "/x")]);
            for text in [&text, &code] {
                let _ = template_of(text, &consts);
                let _ = entries(text);
                let _ = literal(text);
            }
        }
    }
}
