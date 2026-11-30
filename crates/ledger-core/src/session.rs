//! A browser session as the ledger keeps it: every exchange in the order its request
//! was sent, the calls that sent it, and the scripts and WebAssembly modules the pages
//! parsed.
//!
//! A capture tool hands a session over as a capture file of JSON lines: a `session`
//! line first, then one line per exchange, script, socket and module, each with the
//! exchange, the script's source, the socket or the module's bytes written out. [`Session::from_capture`] reads that file into
//! the record and the evidence the record names by id.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use base64::Engine as _;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::source_tree::ModulePath;
use crate::{Body, EvidenceId, EvidenceKind, HttpExchange, SourceTree, ToolRef, url_host_and_path};

/// An address as the browser reported it, such as a URL. Never empty.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Address(String);

impl Address {
    /// # Errors
    /// The text is empty.
    pub fn new(text: impl Into<String>) -> Result<Self, &'static str> {
        let text = text.into();
        if text.is_empty() {
            Err("an address is empty")
        } else {
            Ok(Self(text))
        }
    }

    #[must_use]
    pub const fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for Address {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(text)
    }
}

/// One call on the stack that sent a request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Frame {
    /// The script's address. A script written inside a page has the page's address.
    pub script: Address,
    /// Where the call is in the file at `script`, counted from 1 as an editor does.
    pub line: NonZeroU32,
    pub column: NonZeroU32,
    /// The function the call is in; empty for code outside any function.
    #[serde(default)]
    pub function: String,
}

impl Frame {
    /// The byte of `source` the call is at, counted from 0: what a source tree is
    /// looked up by. Lines end where JavaScript ends them, at `\n`, `\r\n`, `\r`,
    /// U+2028 and U+2029, and a column counts UTF-16 code units, as the browser does.
    /// `None` past the end of its line, or inside a character.
    #[must_use]
    pub fn offset_in(&self, source: &str) -> Option<usize> {
        let ends = |c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}');
        let mut start = 0;
        for _ in 1..self.line.get() {
            let at = start + source[start..].find(ends)?;
            let crlf = source[at..].starts_with("\r\n");
            start = at
                + if crlf {
                    2
                } else {
                    source[at..].chars().next()?.len_utf8()
                };
        }
        let mut column = 1;
        for (at, c) in source[start..].char_indices() {
            if column == self.column.get() {
                return Some(start + at);
            }
            if ends(c) {
                return None;
            }
            column += u32::try_from(c.len_utf16()).ok()?;
        }
        (column == self.column.get()).then_some(source.len())
    }
}

/// Where one call on a recorded stack is in the code recovered from its script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place<'a> {
    /// The session holds no script from the call's address.
    NoScript,
    /// The call's address is a page's, so its script was written inside the page, or is
    /// a worker's: the browser counts an inline script's lines and columns in the page,
    /// and the session keeps no record of where in the page the script starts.
    InPage,
    /// It holds this many, as a page's inline scripts all have the page's address, so
    /// which one the call is in is not known.
    Several(usize),
    /// The call's script, whose source is not at hand.
    NoSource(&'a EvidenceId),
    /// The call's line and column are not in the script's source.
    OffSource(&'a EvidenceId),
    /// The call is at this byte of the script, and no tree recovered from it is at hand.
    NoTree(&'a EvidenceId, usize),
    /// The tree's modules leave this byte out, as a bundler's runtime is left out.
    NoModule(&'a EvidenceId, usize),
    /// The module that this byte of the script went into.
    Module(&'a EvidenceId, usize, &'a ModulePath),
}

/// The most calls of a stack a browser capture keeps, innermost first, the calls that
/// scheduled them included. A session written another way may hold longer stacks.
pub const MAX_STACK: usize = 32;

/// One request the session sent: in a [`Session`] the exchange is the id of its
/// `http_exchange` evidence, in a capture file the exchange itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent<E = EvidenceId> {
    pub exchange: E,
    /// Milliseconds from the session's first request to this one.
    pub at: u64,
    /// The page it was sent for. A worker's requests name the worker's script.
    pub page: Address,
    /// The calls that sent it, innermost first and outermost last. Empty when the
    /// browser sent it for the page itself: the page, a tag in it, a redirect. Always
    /// empty in a session whose tool records no stacks ([`Header::no_stacks`]), and
    /// there it says nothing.
    #[serde(default)]
    pub stack: Vec<Frame>,
}

/// Where a script says its source map is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceMap {
    /// Inside the script's own source, as a `data:` address.
    Inline,
    /// At this address, as the script writes it; a relative one is relative to the script's.
    At(String),
}

/// One script a page parsed: in a [`Session`] its source is the id of its `artifact`
/// evidence, in a capture file the source text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Script<S = EvidenceId> {
    pub address: Address,
    pub source: S,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_map: Option<SourceMap>,
}

/// One WebAssembly module a page compiled, or one a proxy saw served as
/// `application/wasm`: in a [`Session`] its bytes are the id of their `artifact`
/// evidence, in a capture file the bytes in base64.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Module<B = EvidenceId> {
    /// Where the page fetched it from, or the browser's `wasm://` name for one it
    /// compiled from bytes it held.
    pub address: Address,
    pub bytes: B,
}

/// Which way a message on a socket went: sent by the page, or received from the server.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Sent,
    Received,
}

/// One message on a socket: a text message as it is, a binary one as base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    /// Milliseconds from the moment the socket started to open.
    pub at: u64,
    pub direction: Direction,
    pub payload: Body,
}

/// Evidence format for `EvidenceKind::Socket`: one WebSocket a page opened, and its
/// messages in the order they went. Reading one checks its limits and that order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SocketParts")]
pub struct Socket {
    /// The address it was opened at, such as `wss://chat.example/socket`.
    pub address: Address,
    /// The page that opened it. A worker's socket names the worker's script.
    pub page: Address,
    /// Milliseconds from the session's first request to the moment it started to open.
    pub at: u64,
    pub messages: Vec<Message>,
    /// Messages the capture did not keep, being past a limit.
    #[serde(default)]
    pub dropped: u64,
}

#[derive(Deserialize)]
struct SocketParts {
    address: Address,
    page: Address,
    at: u64,
    messages: Vec<Message>,
    #[serde(default)]
    dropped: u64,
}

impl TryFrom<SocketParts> for Socket {
    type Error = String;
    fn try_from(parts: SocketParts) -> Result<Self, String> {
        let SocketParts {
            address,
            page,
            at,
            messages,
            dropped,
        } = parts;
        if messages.len() > Self::MAX_MESSAGES {
            let count = messages.len();
            return Err(format!(
                "a socket holds {count} messages, limit {}",
                Self::MAX_MESSAGES
            ));
        }
        let stored = |m: &Message| match &m.payload {
            Body::Text(text) | Body::Base64(text) => text.len(),
        };
        if let Some(n) = (messages.iter()).position(|m| stored(m) > Self::MAX_MESSAGE) {
            return Err(format!(
                "message {} is over {} bytes",
                n + 1,
                Self::MAX_MESSAGE
            ));
        }
        if !messages.is_sorted_by_key(|m| m.at) {
            return Err("the messages are not in the order they went".into());
        }
        Ok(Self {
            address,
            page,
            at,
            messages,
            dropped,
        })
    }
}

/// One way of a socket at a glance: how many messages are text and how many binary,
/// and for the text ones that are a JSON object, the values each top-level string
/// field takes, while they are few and shaped like names.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Tally {
    pub text: usize,
    pub binary: usize,
    /// Text messages that are not a JSON object.
    pub other: usize,
    /// By field, the count of each value it takes; `None` once it takes more than
    /// [`Tally::FEW`] values or one not shaped like a name, which may be an id or a token.
    pub fields: BTreeMap<String, Option<BTreeMap<String, usize>>>,
}

impl Tally {
    /// The most values a field takes and still has them listed.
    pub const FEW: usize = 8;
    /// The most fields kept; a message can have any number.
    pub const MAX_FIELDS: usize = 32;
    /// The longest value shown.
    const LONGEST: usize = 32;
    /// Values this long or longer are not shown if they hold a digit.
    const ID_LIKE: usize = 8;

    /// Whether a value is shown: a short name such as `subscribe` or `chat.message`,
    /// not something with digits in it long enough to be an id or a token.
    fn shown(value: &str) -> bool {
        let named = value.starts_with(|c: char| c.is_ascii_alphabetic())
            && value.len() <= Self::LONGEST
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:/-".contains(&b));
        named && (value.len() < Self::ID_LIKE || !value.bytes().any(|b| b.is_ascii_digit()))
    }

    fn add(&mut self, payload: &Body) {
        let Body::Text(text) = payload else {
            self.binary += 1;
            return;
        };
        self.text += 1;
        let Ok(fields) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(text)
        else {
            self.other += 1;
            return;
        };
        for (name, value) in fields {
            let Some(value) = value.as_str() else {
                continue;
            };
            if !self.fields.contains_key(&name) && self.fields.len() >= Self::MAX_FIELDS {
                continue;
            }
            let values = self
                .fields
                .entry(name)
                .or_insert_with(|| Some(BTreeMap::new()));
            if let Some(counts) = values {
                *counts.entry(value.to_owned()).or_default() += 1;
                if counts.len() > Self::FEW || !Self::shown(value) {
                    *values = None;
                }
            }
        }
    }
}

impl Socket {
    /// The messages one way, at a glance.
    #[must_use]
    pub fn tally(&self, direction: Direction) -> Tally {
        let mut tally = Tally::default();
        for message in self.messages.iter().filter(|m| m.direction == direction) {
            tally.add(&message.payload);
        }
        tally
    }

    /// The largest socket read, as stored.
    pub const MAX: usize = 16 << 20;
    /// The most messages one socket keeps.
    pub const MAX_MESSAGES: usize = 100_000;
    /// The largest message kept: its text, or its bytes in base64.
    pub const MAX_MESSAGE: usize = 1 << 20;

    /// A stored socket.
    ///
    /// # Errors
    /// The bytes are over [`Socket::MAX`] or are not a socket within its limits.
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > Self::MAX {
            let size = bytes.len();
            return Err(format!("a socket is {size} bytes, limit {}", Self::MAX));
        }
        serde_json::from_slice(bytes).map_err(|why| format!("the socket does not read: {why}"))
    }
}

/// What a session was captured with and what it was allowed to reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// The browser, and the version it reported.
    pub tool: ToolRef,
    /// The hosts the person approved, as an address writes them: `example.com`, or
    /// `127.0.0.1:8080` with a port. Requests went to these and no others.
    pub approved: BTreeSet<String>,
    /// Hosts the pages asked for that were not approved. Nothing was sent to them.
    #[serde(default)]
    pub blocked: BTreeSet<String>,
    /// The tool records no call stacks, as a proxy sees the traffic and not the code
    /// that sent it: no request of the session says what sent it. Left out when false,
    /// so a session from before reads as recording them and keeps its id.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_stacks: bool,
}

/// One line of a capture file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureLine {
    /// The first line, and only the first.
    Session(Header),
    Exchange(Sent<HttpExchange>),
    Script(Script<String>),
    Socket(Socket),
    Module(Module<String>),
}

/// Evidence format for `EvidenceKind::Session`. The exchanges, the scripts' sources and
/// the sockets are evidence of their own, named here by id. Only [`Session::from_capture`]
/// makes one, and reading one back checks what it checked: no host is both approved and
/// blocked, and the exchanges are in the order they were sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Parts")]
pub struct Session {
    #[serde(flatten)]
    header: Header,
    exchanges: Vec<Sent>,
    scripts: BTreeSet<Script>,
    /// Left out when empty, so a session from before sockets keeps its id.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    sockets: BTreeSet<EvidenceId>,
    /// Left out when empty, so a session from before modules keeps its id.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    modules: BTreeSet<Module>,
    /// The pages the exchanges were sent for, read from them, never stored.
    #[serde(skip)]
    pages: BTreeSet<Address>,
}

#[derive(Deserialize)]
struct Parts {
    #[serde(flatten)]
    header: Header,
    exchanges: Vec<Sent>,
    scripts: BTreeSet<Script>,
    #[serde(default)]
    sockets: BTreeSet<EvidenceId>,
    #[serde(default)]
    modules: BTreeSet<Module>,
}

impl TryFrom<Parts> for Session {
    type Error = String;
    fn try_from(parts: Parts) -> Result<Self, String> {
        let Parts {
            header,
            exchanges,
            scripts,
            sockets,
            modules,
        } = parts;
        if let Some(host) = header.approved.intersection(&header.blocked).next() {
            return Err(format!("{host} is both approved and blocked"));
        }
        if !exchanges.is_sorted_by_key(|sent| sent.at) {
            return Err("the exchanges are not in the order they were sent".into());
        }
        if header.no_stacks && exchanges.iter().any(|sent| !sent.stack.is_empty()) {
            return Err("a session whose tool records no call stacks holds one".into());
        }
        let pages = exchanges.iter().map(|sent| sent.page.clone()).collect();
        Ok(Self {
            header,
            exchanges,
            scripts,
            sockets,
            modules,
            pages,
        })
    }
}

/// A capture file, read: the record, and the bytes of each piece of evidence it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    pub session: Session,
    /// The record as `session` evidence.
    pub record: Vec<u8>,
    /// Each exchange as `http_exchange` evidence, in the file's order.
    pub exchanges: Vec<Vec<u8>>,
    /// Each script's source as `artifact` evidence, in the file's order.
    pub sources: Vec<Vec<u8>>,
    /// Each socket as `socket` evidence, in the file's order.
    pub sockets: Vec<Vec<u8>>,
    /// Each module's bytes as `artifact` evidence, in the file's order.
    pub modules: Vec<Vec<u8>>,
}

impl Session {
    /// The largest record read.
    pub const MAX: usize = 16 << 20;
    /// The largest capture file read: the record with every exchange and source in it.
    pub const MAX_CAPTURE: usize = 256 << 20;

    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Every exchange, in the order its request was sent.
    #[must_use]
    pub const fn exchanges(&self) -> &[Sent] {
        self.exchanges.as_slice()
    }

    /// Every script the pages parsed that has an address.
    #[must_use]
    pub const fn scripts(&self) -> &BTreeSet<Script> {
        &self.scripts
    }

    /// Every socket the pages opened on an approved host.
    #[must_use]
    pub const fn sockets(&self) -> &BTreeSet<EvidenceId> {
        &self.sockets
    }

    /// Every WebAssembly module the pages compiled.
    #[must_use]
    pub const fn modules(&self) -> &BTreeSet<Module> {
        &self.modules
    }

    /// The sources of the scripts parsed from `address`, each once, in id order.
    #[must_use]
    pub fn sources_at(&self, address: &Address) -> Vec<&EvidenceId> {
        let mut sources: Vec<&EvidenceId> = (self.scripts.iter())
            .filter(|script| script.address == *address)
            .map(|script| &script.source)
            .collect();
        sources.dedup();
        sources
    }

    /// Where the call `frame` of one of this session's requests is in the code
    /// recovered from its script: the script parsed from its address, the byte its
    /// line and column name in `source` of that script, and the module of `tree` of
    /// that script that the byte went into.
    #[must_use]
    pub fn place<'a>(
        &'a self,
        frame: &Frame,
        source: impl FnOnce(&EvidenceId) -> Option<&'a str>,
        tree: impl FnOnce(&EvidenceId) -> Option<&'a SourceTree>,
    ) -> Place<'a> {
        let sources = self.sources_at(&frame.script);
        if sources.is_empty() {
            return Place::NoScript;
        }
        if self.pages.contains(&frame.script) {
            return Place::InPage;
        }
        let script = match sources[..] {
            [script] => script,
            ref several => return Place::Several(several.len()),
        };
        let Some(text) = source(script) else {
            return Place::NoSource(script);
        };
        let Some(offset) = frame.offset_in(text) else {
            return Place::OffSource(script);
        };
        let Some(tree) = tree(script).filter(|tree| tree.script() == script) else {
            return Place::NoTree(script, offset);
        };
        match tree.module_at(u64::try_from(offset).unwrap_or(u64::MAX)) {
            Some((path, _)) => Place::Module(script, offset, path),
            None => Place::NoModule(script, offset),
        }
    }

    /// Every piece of evidence the record names, with the kind it is stored as: each
    /// exchange as `http_exchange`, each script's source and each module as `artifact`,
    /// each socket as `socket`.
    pub fn named(&self) -> impl Iterator<Item = (&EvidenceId, EvidenceKind)> {
        let exchanges =
            (self.exchanges.iter()).map(|sent| (&sent.exchange, EvidenceKind::HttpExchange));
        let sources = (self.scripts.iter()).map(|script| (&script.source, EvidenceKind::Artifact));
        let sockets = (self.sockets.iter()).map(|socket| (socket, EvidenceKind::Socket));
        let modules = (self.modules.iter()).map(|module| (&module.bytes, EvidenceKind::Artifact));
        exchanges.chain(sources).chain(sockets).chain(modules)
    }

    /// A stored record.
    ///
    /// # Errors
    /// The bytes are over [`Session::MAX`] or are not a record.
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > Self::MAX {
            let size = bytes.len();
            return Err(format!("a session is {size} bytes, limit {}", Self::MAX));
        }
        serde_json::from_slice(bytes).map_err(|why| format!("the session does not read: {why}"))
    }

    /// Reads a capture file. Exchanges are put in the order they were sent; a file
    /// with one line this does not read, or a request to a host nobody approved, is
    /// refused whole.
    ///
    /// # Errors
    /// What is wrong, with the line it is on.
    pub fn from_capture(bytes: &[u8]) -> Result<Captured, String> {
        if bytes.len() > Self::MAX_CAPTURE {
            let size = bytes.len();
            return Err(format!(
                "the file is {size} bytes, limit {}",
                Self::MAX_CAPTURE
            ));
        }
        let mut lines = capture_lines(bytes);
        let header = match lines.next() {
            Some((_, Ok(CaptureLine::Session(header)))) => header,
            Some((_, Err(why))) => {
                return Err(format!(
                    "a capture file starts with a `session` line; {why}"
                ));
            }
            _ => return Err("a capture file starts with a `session` line".into()),
        };
        let (mut exchanges, mut sent) = (Vec::new(), Vec::new());
        let (mut sources, mut scripts) = (Vec::new(), BTreeSet::new());
        let (mut sockets, mut socket_ids) = (Vec::new(), BTreeSet::new());
        let (mut compiled, mut modules) = (Vec::new(), BTreeSet::new());
        for (n, line) in lines {
            match line? {
                CaptureLine::Session(_) => {
                    return Err(format!("line {n}: a second `session` line"));
                }
                CaptureLine::Exchange(Sent {
                    exchange,
                    at,
                    page,
                    stack,
                }) => {
                    let (host, _) = url_host_and_path(&exchange.request.url);
                    if !approves(&header, host) {
                        return Err(format!(
                            "line {n}: a request to {host}, which was not approved"
                        ));
                    }
                    let bytes = serde_json::to_vec(&exchange).map_err(|why| why.to_string())?;
                    let exchange = EvidenceId::of(&bytes);
                    sent.push(Sent {
                        exchange,
                        at,
                        page,
                        stack,
                    });
                    exchanges.push(bytes);
                }
                CaptureLine::Script(Script {
                    address,
                    source,
                    source_map,
                }) => {
                    let source = source.into_bytes();
                    let id = EvidenceId::of(&source);
                    scripts.insert(Script {
                        address,
                        source: id,
                        source_map,
                    });
                    sources.push(source);
                }
                CaptureLine::Socket(socket) => {
                    let bytes =
                        stored(&header, &socket).map_err(|why| format!("line {n}: {why}"))?;
                    socket_ids.insert(EvidenceId::of(&bytes));
                    sockets.push(bytes);
                }
                CaptureLine::Module(module) => {
                    let (module, bytes) =
                        decoded(module).map_err(|why| format!("line {n}: {why}"))?;
                    modules.insert(module);
                    compiled.push(bytes);
                }
            }
        }
        sent.sort_by_key(|sent| sent.at);
        let session = Self::try_from(Parts {
            header,
            exchanges: sent,
            scripts,
            sockets: socket_ids,
            modules,
        })?;
        let record = serde_json::to_vec(&session).map_err(|why| why.to_string())?;
        if record.len() > Self::MAX {
            let size = record.len();
            return Err(format!("the session is {size} bytes, limit {}", Self::MAX));
        }
        Ok(Captured {
            session,
            record,
            exchanges,
            sources,
            sockets,
            modules: compiled,
        })
    }
}

/// Each line of a capture file that is not blank, read, with its number counted from 1.
fn capture_lines(bytes: &[u8]) -> impl Iterator<Item = (usize, Result<CaptureLine, String>)> {
    (bytes.split(|b| *b == b'\n').zip(1_usize..))
        .filter(|(line, _)| !line.trim_ascii().is_empty())
        .map(|(line, n)| {
            // Each line is read on its own, so serde's "line 1" would mislead.
            let read = serde_json::from_slice::<CaptureLine>(line).map_err(|why| {
                let text = why.to_string();
                let what = text
                    .rsplit_once(" at line ")
                    .map_or(&*text, |(what, _)| what);
                format!("line {n}, column {}: {what}", why.column())
            });
            (n, read)
        })
}

/// A module of a capture file as the session names it, and its bytes.
fn decoded(module: Module<String>) -> Result<(Module, Vec<u8>), String> {
    let bytes = (base64::engine::general_purpose::STANDARD.decode(module.bytes))
        .map_err(|why| format!("a module's bytes are not base64: {why}"))?;
    let named = Module {
        address: module.address,
        bytes: EvidenceId::of(&bytes),
    };
    Ok((named, bytes))
}

/// A socket of a capture file as it is stored: on an approved host, within [`Socket::MAX`].
fn stored(header: &Header, socket: &Socket) -> Result<Vec<u8>, String> {
    let (host, _) = url_host_and_path(socket.address.as_str());
    if !approves(header, host) {
        return Err(format!("a socket to {host}, which was not approved"));
    }
    let bytes = serde_json::to_vec(socket).map_err(|why| why.to_string())?;
    if bytes.len() > Socket::MAX {
        let size = bytes.len();
        return Err(format!("a socket of {size} bytes, limit {}", Socket::MAX));
    }
    Ok(bytes)
}

/// Whether the person approved `host`, as an address writes it.
fn approves(header: &Header, host: &str) -> bool {
    header.approved.iter().any(|a| a.eq_ignore_ascii_case(host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;
    use std::collections::BTreeMap;

    /// A session as a capture tool writes it: the script line comes after the request
    /// it sent, and the last two exchanges are written out of order.
    const CAPTURE: &str = r#"{"session": {"tool": {"id": "chromium", "version": "158.0"}, "approved": ["shop.example"], "blocked": ["tracker.example"]}}
{"exchange": {"at": 0, "page": "https://shop.example/", "exchange": {"request": {"method": "GET", "url": "https://shop.example/"}, "response": {"status": 200, "body": {"text": "<script src=/app.js></script>"}}}}}

{"exchange": {"at": 40, "page": "https://shop.example/", "stack": [{"script": "https://shop.example/app.js", "line": 2, "column": 3, "function": "load"}, {"script": "https://shop.example/app.js", "line": 4, "column": 1}], "exchange": {"request": {"method": "GET", "url": "https://shop.example/api/cart"}, "response": {"status": 200, "body": {"text": "{\"items\": []}"}}}}}
{"exchange": {"at": 31, "page": "https://shop.example/", "exchange": {"request": {"method": "GET", "url": "https://shop.example/app.js"}, "response": {"status": 200}}}}
{"script": {"address": "https://shop.example/app.js", "source": "function load() {\n  fetch('/api/cart');\n}\nload();", "source_map": {"at": "app.js.map"}}}
"#;

    #[test]
    fn a_capture_file_reads_into_the_record_and_its_evidence() -> Result<(), String> {
        let captured = Session::from_capture(CAPTURE.as_bytes())?;
        let session = &captured.session;
        let header = session.header();
        assert_eq!(
            (
                header.tool.version.as_str(),
                &header.approved,
                &header.blocked
            ),
            (
                "158.0",
                &BTreeSet::from(["shop.example".to_owned()]),
                &BTreeSet::from(["tracker.example".to_owned()])
            )
        );
        // Each exchange is named by the id of the bytes stored for it, in the order sent.
        let exchanges: Vec<HttpExchange> = (captured.exchanges.iter())
            .map(|bytes| serde_json::from_slice(bytes).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        let by_id = |id: &EvidenceId| {
            let at = captured
                .exchanges
                .iter()
                .position(|b| EvidenceId::of(b) == *id);
            at.map(|at| exchanges[at].request.url.as_str())
        };
        let sent: Vec<(u64, Option<&str>)> = (session.exchanges().iter())
            .map(|sent| (sent.at, by_id(&sent.exchange)))
            .collect();
        assert_eq!(
            sent,
            [
                (0, Some("https://shop.example/")),
                (31, Some("https://shop.example/app.js")),
                (40, Some("https://shop.example/api/cart")),
            ]
        );
        let stack = &session.exchanges()[2].stack;
        let calls: Vec<(&str, u32, u32, &str)> = (stack.iter())
            .map(|f| {
                (
                    f.script.as_str(),
                    f.line.get(),
                    f.column.get(),
                    &*f.function,
                )
            })
            .collect();
        let app = "https://shop.example/app.js";
        assert_eq!(calls, [(app, 2, 3, "load"), (app, 4, 1, "")]);
        // The script's source is evidence of its own, as the page parsed it.
        let source = b"function load() {\n  fetch('/api/cart');\n}\nload();".to_vec();
        let script = Script {
            address: Address::new(app)?,
            source: EvidenceId::of(&source),
            source_map: Some(SourceMap::At("app.js.map".into())),
        };
        assert_eq!(session.scripts(), &BTreeSet::from([script]));
        assert_eq!(captured.sources, [source]);
        assert_eq!(Session::read(&captured.record)?, captured.session);
        // A session with no module is the record it was before modules were kept.
        assert_eq!(
            EvidenceId::of(&captured.record).as_str(),
            "6304fc83e9de89a0be0e4dc750f8af9ade6d5682926bed24c24c1b613609f164"
        );
        Ok(())
    }

    /// A socket as the capture tool writes it.
    const SOCKET: &str = r#"{"socket": {"address": "wss://shop.example/socket", "page": "https://shop.example/", "at": 50, "messages": [{"at": 2, "direction": "sent", "payload": {"base64": "AQID"}}, {"at": 9, "direction": "received", "payload": {"text": "{\"type\": \"price\"}"}}], "dropped": 3}}"#;

    #[test]
    fn a_socket_is_evidence_of_its_own_with_its_messages() -> Result<(), String> {
        let file = format!("{CAPTURE}{SOCKET}\n");
        let captured = Session::from_capture(file.as_bytes())?;
        let [stored] = captured.sockets.as_slice() else {
            return Err(format!("{} sockets", captured.sockets.len()));
        };
        let id = EvidenceId::of(stored);
        assert_eq!(captured.session.sockets(), &BTreeSet::from([id.clone()]));
        assert!(
            captured
                .session
                .named()
                .any(|named| named == (&id, EvidenceKind::Socket))
        );
        let socket = Socket::read(stored)?;
        let messages: Vec<(u64, Direction, &Body)> = (socket.messages.iter())
            .map(|m| (m.at, m.direction, &m.payload))
            .collect();
        assert_eq!(
            messages,
            [
                (2, Direction::Sent, &Body::Base64("AQID".into())),
                (
                    9,
                    Direction::Received,
                    &Body::Text(r#"{"type": "price"}"#.into())
                ),
            ]
        );
        assert_eq!(
            (
                socket.address.as_str(),
                socket.page.as_str(),
                socket.at,
                socket.dropped
            ),
            ("wss://shop.example/socket", "https://shop.example/", 50, 3)
        );
        assert_eq!(Session::read(&captured.record)?, captured.session);
        Ok(())
    }

    #[test]
    fn a_session_from_before_sockets_reads_as_the_same_bytes() -> Result<(), String> {
        let before = r#"{"tool":{"id":"chromium","version":"158.0"},"approved":["shop.example"],"blocked":[],"exchanges":[{"exchange":"ab","at":0,"page":"https://shop.example/","stack":[]}],"scripts":[]}"#;
        let session = Session::read(before.as_bytes())?;
        // Nor any module: a session from before modules were kept is the same bytes too.
        assert!(session.sockets().is_empty() && session.modules().is_empty());
        let again = serde_json::to_string(&session).map_err(|e| e.to_string())?;
        assert_eq!(again, before);
        Ok(())
    }

    #[test]
    fn a_module_s_bytes_are_kept_once_as_evidence_the_session_names() -> Result<(), String> {
        // The first eight bytes of every module: the magic and version 1.
        let bytes = b"\0asm\x01\0\0\0";
        let module = |address: &str| {
            format!(r#"{{"module": {{"address": "{address}", "bytes": "AGFzbQEAAAA="}}}}"#)
        };
        let at = "https://shop.example/pricing.wasm";
        let file = format!(
            "{}\n{}\n{}\n{}\n",
            CAPTURE.trim_end(),
            module(at),
            module(at),
            module("wasm://wasm/1a2b3c4d")
        );
        let captured = Session::from_capture(file.as_bytes())?;
        let id = EvidenceId::of(bytes);
        let named = |address: &str| {
            Ok::<_, String>(Module {
                address: Address::new(address)?,
                bytes: id.clone(),
            })
        };
        let modules = BTreeSet::from([named(at)?, named("wasm://wasm/1a2b3c4d")?]);
        assert_eq!(captured.session.modules(), &modules);
        assert!(captured.modules.iter().all(|m| m == bytes));
        assert!(captured.session.scripts().iter().all(|s| s.source != id));
        let artifacts: Vec<&EvidenceId> = (captured.session.named())
            .filter(|(_, kind)| *kind == EvidenceKind::Artifact)
            .map(|(id, _)| id)
            .collect();
        assert!(artifacts.contains(&&id), "{artifacts:?}");
        assert_eq!(Session::read(&captured.record)?, captured.session);
        let broken = format!(
            "{}\n{}\n",
            CAPTURE.trim_end(),
            module(at).replace("AGFz", "*Fz")
        );
        let refused = Session::from_capture(broken.as_bytes()).err();
        assert!(
            refused
                .as_deref()
                .is_some_and(|why| why.starts_with("line 7: a module's bytes are not base64")),
            "{refused:?}"
        );
        Ok(())
    }

    #[test]
    fn a_session_says_whether_its_tool_records_call_stacks() -> Result<(), String> {
        // Written before the field: it records stacks, and its bytes, so its id, stay.
        let before = r#"{"tool":{"id":"chromium","version":"158.0"},"approved":["shop.example"],"blocked":[],"exchanges":[],"scripts":[]}"#;
        let session = Session::read(before.as_bytes())?;
        assert!(!session.header().no_stacks);
        assert_eq!(
            serde_json::to_string(&session).map_err(|e| e.to_string())?,
            before
        );
        let first = r#"{"session": {"tool": {"id": "mitmproxy", "version": "12.3.1"}, "approved": ["shop.example"], "no_stacks": true}}"#;
        let sent = |stack: &str| {
            format!(
                r#"{{"exchange": {{"at": 0, "page": "https://shop.example/", {stack}"exchange": {{"request": {{"method": "GET", "url": "https://shop.example/"}}}}}}}}"#
            )
        };
        let proxied = Session::from_capture(format!("{first}\n{}\n", sent("")).as_bytes())?;
        assert!(Session::read(&proxied.record)?.header().no_stacks);
        let call =
            r#""stack": [{"script": "https://shop.example/app.js", "line": 1, "column": 1}], "#;
        let refused = Session::from_capture(format!("{first}\n{}\n", sent(call)).as_bytes());
        assert_eq!(
            refused.err().as_deref(),
            Some("a session whose tool records no call stacks holds one")
        );
        Ok(())
    }

    #[test]
    fn a_tally_lists_the_values_of_fields_that_take_few() -> Result<(), String> {
        let message = |direction, payload: Body| Message {
            at: 0,
            direction,
            payload,
        };
        let text = |t: &str| message(Direction::Sent, Body::Text(t.into()));
        let mut messages = vec![
            text(r#"{"type": "subscribe", "channel": "prices", "token": "k3y9x8w7v6", "n": 1}"#),
            text(r#"{"type": "ping", "channel": "prices", "token": "k3y9x8w7v6"}"#),
            text(r#"{"type": "ping"}"#),
            text("not json"),
            text("[1, 2]"),
            message(Direction::Sent, Body::Base64("AQID".into())),
            message(
                Direction::Received,
                Body::Text(r#"{"type": "pong"}"#.into()),
            ),
        ];
        messages.extend((0..=Tally::FEW).map(|n| text(&format!(r#"{{"id": "a{n}"}}"#))));
        let socket = Socket {
            address: Address::new("wss://shop.example/socket")?,
            page: Address::new("https://shop.example/")?,
            at: 0,
            messages,
            dropped: 0,
        };
        let counts = |pairs: &[(&str, usize)]| {
            Some(pairs.iter().map(|(v, n)| ((*v).to_owned(), *n)).collect())
        };
        let sent = socket.tally(Direction::Sent);
        assert_eq!(
            (sent.text, sent.binary, sent.other),
            (5 + Tally::FEW + 1, 1, 2)
        );
        let fields: BTreeMap<&str, Option<BTreeMap<String, usize>>> = (sent.fields.iter())
            .map(|(name, values)| (name.as_str(), values.clone()))
            .collect();
        assert_eq!(
            fields,
            BTreeMap::from([
                ("channel", counts(&[("prices", 2)])),
                ("id", None),
                ("token", None),
                ("type", counts(&[("ping", 2), ("subscribe", 1)])),
            ])
        );
        let received = socket.tally(Direction::Received);
        assert_eq!(received.fields.get("type"), Some(&counts(&[("pong", 1)])));
        Ok(())
    }

    #[test]
    fn a_socket_past_its_limits_is_refused() {
        let socket = |messages: &str| {
            format!(
                r#"{{"address": "wss://shop.example/s", "page": "https://shop.example/", "at": 0, "messages": [{messages}]}}"#
            )
        };
        let message = |at: u64, text: &str| {
            format!(r#"{{"at": {at}, "direction": "sent", "payload": {{"text": "{text}"}}}}"#)
        };
        let many = vec![message(0, "x"); Socket::MAX_MESSAGES + 1].join(", ");
        let large = message(0, &"x".repeat(Socket::MAX_MESSAGE + 1));
        let shuffled = format!("{}, {}", message(9, "a"), message(1, "b"));
        let refused: Vec<bool> = [many, large, shuffled]
            .iter()
            .map(|messages| Socket::read(socket(messages).as_bytes()).is_err())
            .collect();
        assert_eq!(refused, [true, true, true]);
        assert!(Socket::read(socket(&message(0, "x")).as_bytes()).is_ok());
        assert!(Socket::read(&vec![b' '; Socket::MAX + 1]).is_err());
    }

    #[test]
    fn a_frame_names_the_byte_its_line_and_column_are_at() {
        // "€" is 3 bytes and one UTF-16 unit, "🛒" 4 bytes and two units.
        let source = "a\nb€c\r\nd🛒e\rf\u{2028}g";
        let at = |line: u32, column: u32| {
            let frame = Frame {
                script: Address::new("https://shop.example/app.js")?,
                line: NonZeroU32::new(line).ok_or("line 0")?,
                column: NonZeroU32::new(column).ok_or("column 0")?,
                function: String::new(),
            };
            Ok::<_, &'static str>(frame.offset_in(source))
        };
        let found = [
            (1, 1),
            (1, 2),
            (1, 3),
            (2, 1),
            (2, 3),
            (2, 4),
            (3, 2),
            (3, 3),
            (3, 4),
            (4, 1),
            (5, 1),
            (5, 2),
            (6, 1),
        ]
        .map(|(line, column)| at(line, column));
        let byte = |text: &str| source.find(text);
        assert_eq!(
            found,
            [
                Ok(Some(0)),
                Ok(byte("\nb")),
                Ok(None),
                Ok(byte("b")),
                Ok(byte("c")),
                Ok(byte("\r\n")),
                Ok(byte("🛒")),
                Ok(None),
                Ok(byte("e")),
                Ok(byte("f")),
                Ok(byte("g")),
                Ok(Some(source.len())),
                Ok(None),
            ]
        );
    }

    #[test]
    fn a_call_is_placed_in_the_module_its_byte_went_into() -> Result<(), String> {
        use crate::source_tree::{Module, Split};
        let app = "function load(){fetch('/api/cart')}\nload();";
        let script = |address: &str, source: &str| {
            format!(r#"{{"script": {{"address": "{address}", "source": "{source}"}}}}"#)
        };
        let first = CAPTURE.lines().next().unwrap_or_default();
        let file = [
            first.to_owned(),
            script("https://shop.example/app.js", &app.replace('\n', "\\n")),
            script("https://shop.example/", "fetch('/a')"),
            script("https://shop.example/", "fetch('/b')"),
            script("https://shop.example/x", "fetch('/x')"),
            script("https://shop.example/y.js", "fetch('/y')"),
            r#"{"exchange": {"at": 0, "page": "https://shop.example/x", "exchange": {"request": {"method": "GET", "url": "https://shop.example/x"}}}}"#.to_owned(),
        ]
        .join("\n");
        let session = Session::from_capture(file.as_bytes())?.session;
        let id = EvidenceId::of(app.as_bytes());
        // The function is one module; the call of it on the second line is in none.
        let module = Module {
            source: EvidenceId::of(b"a"),
            ranges: std::iter::once(0..35).collect(),
        };
        let modules = BTreeMap::from([(ModulePath::new("src/a.js")?, module)]);
        let tool = ToolRef {
            id: "wakaru".into(),
            version: "1.17.0".into(),
        };
        let tree = SourceTree::new(
            tool,
            id.clone(),
            "unknown".into(),
            Split::Structural,
            modules,
        )?;
        let other = SourceTree::new(
            tree.tool().clone(),
            EvidenceId::of(b"another script"),
            "unknown".into(),
            Split::Structural,
            tree.modules().clone(),
        )?;
        let frame = |address: &str, line: u32, column: u32| {
            Ok::<_, String>(Frame {
                script: Address::new(address)?,
                line: NonZeroU32::new(line).ok_or("line 0")?,
                column: NonZeroU32::new(column).ok_or("column 0")?,
                function: String::new(),
            })
        };
        let app_js = "https://shop.example/app.js";
        let placed = |frame: &Frame, source: bool, tree: Option<&SourceTree>| {
            let place = session.place(frame, |_| source.then_some(app), |_| tree);
            format!("{place:?}")
        };
        let found = [
            placed(
                &frame("https://shop.example/other.js", 1, 1)?,
                true,
                Some(&tree),
            ),
            placed(&frame("https://shop.example/", 1, 1)?, true, Some(&tree)),
            placed(&frame("https://shop.example/x", 1, 1)?, true, Some(&tree)),
            placed(
                &frame("https://shop.example/y.js", 1, 1)?,
                false,
                Some(&tree),
            ),
            placed(&frame(app_js, 1, 17)?, false, Some(&tree)),
            placed(&frame(app_js, 9, 1)?, true, Some(&tree)),
            placed(&frame(app_js, 1, u32::MAX)?, true, Some(&tree)),
            placed(&frame(app_js, 1, 17)?, true, None),
            placed(&frame(app_js, 1, 17)?, true, Some(&other)),
            placed(&frame(app_js, 2, 1)?, true, Some(&tree)),
            placed(&frame(app_js, 1, 17)?, true, Some(&tree)),
        ];
        let id = id.as_str();
        assert_eq!(
            found,
            [
                "NoScript".to_owned(),
                "Several(2)".to_owned(),
                "InPage".to_owned(),
                format!(
                    "NoSource(EvidenceId(\"{}\"))",
                    EvidenceId::of(b"fetch('/y')").as_str()
                ),
                format!("NoSource(EvidenceId(\"{id}\"))"),
                format!("OffSource(EvidenceId(\"{id}\"))"),
                format!("OffSource(EvidenceId(\"{id}\"))"),
                format!("NoTree(EvidenceId(\"{id}\"), 16)"),
                format!("NoTree(EvidenceId(\"{id}\"), 16)"),
                format!("NoModule(EvidenceId(\"{id}\"), 36)"),
                format!("Module(EvidenceId(\"{id}\"), 16, ModulePath(\"src/a.js\"))"),
            ]
        );
        Ok(())
    }

    #[test]
    fn a_file_that_is_not_a_capture_is_refused_whole() {
        let first = CAPTURE.lines().next().unwrap_or_default();
        let exchange = |at: u64, url: &str| {
            format!(
                r#"{{"exchange": {{"at": {at}, "page": "{url}", "exchange": {{"request": {{"method": "GET", "url": "{url}"}}}}}}}}"#
            )
        };
        let with = |line: &str| format!("{first}\n{line}\n");
        let frame = |frame: &str| {
            let sent = exchange(0, "https://shop.example/");
            with(&sent.replacen(r#""page""#, &format!(r#""stack": [{frame}], "page""#), 1))
        };
        let broken = [
            String::new(),
            r#"{"log": {"entries": []}}"#.to_owned(),
            exchange(0, "https://shop.example/"),
            with(first),
            with(&exchange(0, "https://tracker.example/pixel")),
            with(&exchange(0, "https://elsewhere.example/")),
            with("not json"),
            with(
                &exchange(0, "https://shop.example/")
                    .replace("https://shop.example/\", \"exchange", "\", \"exchange"),
            ),
            frame(r#"{"script": "", "line": 1, "column": 1}"#),
            frame(r#"{"line": 1, "column": 1}"#),
            frame(r#"{"script": "https://shop.example/app.js", "line": 0, "column": 1}"#),
            first.replace(r#"["tracker.example"]"#, r#"["shop.example"]"#),
            with(&SOCKET.replace("wss://shop.example", "wss://tracker.example")),
            with(&SOCKET.replace(r#""at": 9"#, r#""at": 1"#)),
        ];
        let refused: Vec<String> = (broken.iter())
            .map(|file| match Session::from_capture(file.as_bytes()) {
                Ok(_) => format!("NOT REFUSED: {file}"),
                Err(why) => why,
            })
            .collect();
        insta::assert_snapshot!("capture_refused", refused.join("\n"));
        // A stored record is checked the same way when it is read back.
        let shuffled = r#"{"tool": {"id": "chromium", "version": "1"}, "approved": ["a.example"], "exchanges": [{"exchange": "ab", "at": 9, "page": "p"}, {"exchange": "cd", "at": 1, "page": "p"}], "scripts": []}"#;
        assert!(Session::read(shuffled.as_bytes()).is_err());
        assert!(Session::read(&vec![b' '; Session::MAX + 1]).is_err());
    }
}
