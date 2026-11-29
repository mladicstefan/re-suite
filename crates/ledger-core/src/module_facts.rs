//! What a WebAssembly module asks of the page that loads it and what it gives back, as
//! a tool read them from the module's bytes: its imports, exports and memories, and the
//! names of its custom sections.
//!
//! The module is read by a tool, never here. [`ModuleFacts::from_skeleton`] reads what
//! `wasm-tools print --skeleton` prints: the module in the WebAssembly text format,
//! with every function body and data segment left out and every name in quotes.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{EvidenceId, ToolRef};

/// Whether a module asks the page for something or gives it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Way {
    Import,
    Export,
}

/// What a module imports or exports.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Item {
    Func,
    Table,
    Memory,
    Global,
    Tag,
}

impl Item {
    /// Its keyword in the text format: `func`, `memory`.
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Func => "func",
            Self::Table => "table",
            Self::Memory => "memory",
            Self::Global => "global",
            Self::Tag => "tag",
        }
    }

    fn of(keyword: &str) -> Option<Self> {
        [
            Self::Func,
            Self::Table,
            Self::Memory,
            Self::Global,
            Self::Tag,
        ]
        .into_iter()
        .find(|item| item.keyword() == keyword)
    }
}

/// One thing the module asks the page for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    /// The first of the two names it is asked for by, such as `env`.
    pub module: String,
    pub name: String,
    pub item: Item,
    /// As [`ModuleFacts`] writes a signature.
    pub signature: String,
}

/// One thing the module gives the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    pub name: String,
    pub item: Item,
    /// As [`ModuleFacts`] writes a signature.
    pub signature: String,
}

/// Evidence format for `EvidenceKind::ModuleFacts`: what one tool read in one module.
/// A signature is written `(i32, i32) -> (i32)` for a function or a tag, and as the
/// text format writes the type for anything else: `f32` or `(mut i32)` for a global,
/// `1 4` (pages, at least and at most) for a memory, `2 funcref` for a table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleFacts {
    pub tool: ToolRef,
    /// The module, as `artifact` evidence.
    pub module: EvidenceId,
    /// In the module's order.
    pub imports: Vec<Import>,
    /// In the module's order.
    pub exports: Vec<Export>,
    /// Each memory's limits, the imported ones first, as their signature is written.
    pub memories: Vec<String>,
    /// The names of its custom sections. The `name` section is listed when the module
    /// names anything in it, since the text format writes those names and not the section.
    pub custom: BTreeSet<String>,
}

impl ModuleFacts {
    /// The largest record read.
    pub const MAX: usize = 16 << 20;
    /// Deepest nesting of parentheses read in one part of the module.
    const DEPTH: usize = 64;

    /// A stored record.
    ///
    /// # Errors
    /// The bytes are over [`ModuleFacts::MAX`] or are not a record.
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > Self::MAX {
            let size = bytes.len();
            return Err(format!(
                "module facts are {size} bytes, limit {}",
                Self::MAX
            ));
        }
        serde_json::from_slice(bytes).map_err(|why| format!("the module facts do not read: {why}"))
    }

    /// The facts of the module `module`, from what `wasm-tools print --skeleton`
    /// printed for it. It is read twice: once for what the exports name, then for the
    /// imports and for the signature of each thing exported.
    ///
    /// # Errors
    /// The text is not one module in the text format, or holds a part this does not read.
    pub fn from_skeleton(tool: ToolRef, module: EvidenceId, text: &str) -> Result<Self, String> {
        let mut named = Fields::of(text)?;
        let mut exports = Vec::new();
        while let Some(field) = named.next()? {
            if let Some(export) = export_of(&field)? {
                exports.push(export);
            }
        }
        let mut wanted: BTreeMap<(Item, Ref), Vec<usize>> = BTreeMap::new();
        for (at, (_, item, target)) in exports.iter().enumerate() {
            wanted.entry((*item, target.clone())).or_default().push(at);
        }
        let mut facts = Self {
            tool,
            module,
            imports: Vec::new(),
            exports: Vec::new(),
            memories: Vec::new(),
            custom: BTreeSet::new(),
        };
        let mut signatures = vec![None; exports.len()];
        let mut counted = BTreeMap::new();
        let mut fields = Fields::of(text)?;
        while let Some(field) = fields.next()? {
            let Some((item, id, signature)) = facts.add(&field)? else {
                continue;
            };
            let index = counted.entry(item).or_insert(0_u64);
            let refs = [Some(Ref::Index(*index)), id.map(Ref::Id)];
            *index += 1;
            for target in refs.into_iter().flatten() {
                for at in wanted.get(&(item, target)).into_iter().flatten() {
                    signatures[*at] = Some(signature.clone());
                }
            }
        }
        for ((name, item, target), signature) in exports.into_iter().zip(signatures) {
            let signature = signature
                .ok_or_else(|| format!("export {name:?} names {target}, which is not there"))?;
            facts.exports.push(Export {
                name,
                item,
                signature,
            });
        }
        if fields.named {
            facts.custom.insert("name".into());
        }
        Ok(facts)
    }

    /// Records what one part of the module says: an import, a memory or a custom
    /// section. Returns the item it defines or imports, with its id and signature.
    fn add(&mut self, field: &Sexp) -> Result<Option<(Item, Option<String>, String)>, String> {
        let Some((head, rest)) = field.headed() else {
            return Err("a part of the module has no keyword".into());
        };
        if let Some(annotation) = head.strip_prefix('@') {
            let name = match (annotation, rest.first()) {
                ("custom", Some(Sexp::Str(name))) => name.clone(),
                ("custom", _) => return Err("a custom section has no name".into()),
                (other, _) => other.to_owned(),
            };
            self.custom.insert(name);
            return Ok(None);
        }
        let (described, imported) = match head {
            "import" => match rest {
                [Sexp::Str(module), Sexp::Str(name), described] => {
                    (described, Some((module.clone(), name.clone())))
                }
                _ => return Err("an import is not two names and what it imports".into()),
            },
            "func" | "table" | "memory" | "global" | "tag" => (field, None),
            _ => return Ok(None),
        };
        let (item, id, signature) = described_by(described)?;
        if item == Item::Memory {
            self.memories.push(signature.clone());
        }
        if let Some((module, name)) = imported {
            self.imports.push(Import {
                module,
                name,
                item,
                signature: signature.clone(),
            });
        }
        Ok(Some((item, id, signature)))
    }
}

/// What an export names: an item by its index or by its id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Ref {
    Index(u64),
    Id(String),
}

impl std::fmt::Display for Ref {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Index(index) => write!(f, "index {index}"),
            Self::Id(id) => write!(f, "${id}"),
        }
    }
}

/// An export's name and what it names, if `field` is an export.
fn export_of(field: &Sexp) -> Result<Option<(String, Item, Ref)>, String> {
    match field.headed() {
        Some(("export", rest)) => {
            let [Sexp::Str(name), target] = rest else {
                return Err("an export is not a name and what it names".into());
            };
            let (item, target) = match target.headed() {
                Some((keyword, [Sexp::Atom(index)])) => (keyword, index.parse().map(Ref::Index)),
                Some((keyword, [Sexp::Id(id)])) => (keyword, Ok(Ref::Id(id.clone()))),
                _ => return Err(format!("export {name:?} names no item")),
            };
            let item = Item::of(item).ok_or_else(|| format!("export {name:?} names a {item}"))?;
            let target = target.map_err(|_| format!("export {name:?} names no index"))?;
            Ok(Some((name.clone(), item, target)))
        }
        // An item written with its export inside it, which wasm-tools does not print.
        Some((head, rest)) if Item::of(head).is_some() && rest.iter().any(|s| s.is("export")) => {
            Err(format!("a {head} holds its own export"))
        }
        _ => Ok(None),
    }
}

/// What a `func`, `table`, `memory`, `global` or `tag` part describes: its item, its id
/// and its signature.
fn described_by(described: &Sexp) -> Result<(Item, Option<String>, String), String> {
    let Some((keyword, rest)) = described.headed() else {
        return Err("an import does not say what it imports".into());
    };
    let item = Item::of(keyword).ok_or_else(|| format!("a {keyword} is not imported"))?;
    let id = rest.iter().find_map(|part| match part {
        Sexp::Id(id) => Some(id.clone()),
        _ => None,
    });
    // Its id, an annotation and its inline import are not part of what it is.
    let mut parts = rest.iter().filter(|part| {
        !matches!(part, Sexp::Id(_))
            && !part.headed().is_some_and(|(head, _)| head.starts_with('@'))
            && !part.is("import")
    });
    let signature = match item {
        Item::Func | Item::Tag => {
            let types = |of: &str| {
                let lists = rest.iter().filter_map(|part| match part.headed() {
                    Some((head, types)) if head == of => Some(types),
                    _ => None,
                });
                let types = lists.flatten().filter(|t| !matches!(t, Sexp::Id(_)));
                types.map(Sexp::text).collect::<Vec<_>>().join(", ")
            };
            format!("({}) -> ({})", types("param"), types("result"))
        }
        // A global's type comes first; what follows is its starting value.
        Item::Global => parts.next().map_or_else(String::new, Sexp::text),
        Item::Memory | Item::Table => parts.map(Sexp::text).collect::<Vec<_>>().join(" "),
    };
    if signature.is_empty() {
        return Err(format!("a {keyword} has no type"));
    }
    Ok((item, id, signature))
}

/// A signature as it is compared: no space next to a parenthesis, a comma or an
/// arrow, and one space between words. `(i32,i32)->(i32)` and `(i32, i32) -> (i32)`
/// are the same signature.
#[must_use]
pub fn canonical(signature: &str) -> String {
    let tight = |c: char| "(),->".contains(c);
    let mut out = String::with_capacity(signature.len());
    let mut space = false;
    for c in signature.chars() {
        if c.is_whitespace() {
            space = true;
            continue;
        }
        if space && !out.is_empty() && !tight(c) && !out.ends_with(tight) {
            out.push(' ');
        }
        space = false;
        out.push(c);
    }
    out
}

/// One part of the text format: a list in parentheses, a keyword or number, a string
/// or an id.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Sexp {
    List(Vec<Self>),
    Atom(String),
    Str(String),
    /// Without its `$`.
    Id(String),
}

impl Sexp {
    /// A list's keyword and what follows it.
    fn headed(&self) -> Option<(&str, &[Self])> {
        match self {
            Self::List(parts) => match parts.split_first() {
                Some((Self::Atom(head), rest)) => Some((head.as_str(), rest)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether it is a list headed by `keyword`.
    fn is(&self, keyword: &str) -> bool {
        self.headed().is_some_and(|(head, _)| head == keyword)
    }

    /// As the text format writes it, with one space between parts.
    fn text(&self) -> String {
        match self {
            Self::List(parts) => {
                let parts: Vec<String> = parts.iter().map(Self::text).collect();
                format!("({})", parts.join(" "))
            }
            Self::Atom(atom) => atom.clone(),
            Self::Str(text) => format!("{text:?}"),
            Self::Id(id) => format!("${id}"),
        }
    }
}

/// The parts of one `(module …)`, one at a time.
struct Fields<'t> {
    text: &'t [u8],
    at: usize,
    /// Whether an id has been read: the text format writes the names a module keeps
    /// in its `name` section as ids.
    named: bool,
}

/// A piece of the text format.
enum Token {
    Open,
    Close,
    Part(Sexp),
}

impl<'t> Fields<'t> {
    fn of(text: &'t str) -> Result<Self, String> {
        let mut fields = Self {
            text: text.as_bytes(),
            at: 0,
            named: false,
        };
        match (fields.token()?, fields.token()?) {
            (Some(Token::Open), Some(Token::Part(Sexp::Atom(head)))) if head == "module" => {}
            (Some(Token::Open), Some(Token::Part(Sexp::Atom(head)))) if head == "component" => {
                return Err("it printed a component, not a module".into());
            }
            _ => return Err("it printed no `(module`".into()),
        }
        Ok(fields)
    }

    /// The next part of the module, or `None` once it has ended.
    fn next(&mut self) -> Result<Option<Sexp>, String> {
        let mut open: Vec<Vec<Sexp>> = Vec::new();
        loop {
            let token = self.token()?.ok_or("the module does not end")?;
            let deep = open.len() >= ModuleFacts::DEPTH;
            match (token, open.last_mut()) {
                (Token::Open, _) if deep => {
                    return Err(format!("a part nests deeper than {}", ModuleFacts::DEPTH));
                }
                (Token::Open, _) => open.push(Vec::new()),
                // The module's own id.
                (Token::Part(Sexp::Id(_)), None) => {}
                (Token::Part(part), Some(list)) => list.push(part),
                (Token::Part(part), None) => {
                    return Err(format!("{} stands outside any part", part.text()));
                }
                (Token::Close, None) => {
                    self.at = self.text.len();
                    return Ok(None);
                }
                (Token::Close, Some(_)) => {
                    let list = Sexp::List(open.pop().unwrap_or_default());
                    match open.last_mut() {
                        Some(outer) => outer.push(list),
                        None => return Ok(Some(list)),
                    }
                }
            }
        }
    }

    fn rest(&self) -> &'t [u8] {
        self.text.get(self.at..).unwrap_or_default()
    }

    /// Steps over white space and comments: `;;` to the end of a line, and `(; … ;)`,
    /// which may hold others.
    fn skip(&mut self) -> Result<(), String> {
        loop {
            let rest = self.rest();
            if rest.starts_with(b";;") {
                let end = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
                self.at += end;
            } else if rest.starts_with(b"(;") {
                let mut depth = 0_usize;
                let mut at = 0;
                loop {
                    let here = rest.get(at..).ok_or("a comment does not end")?;
                    if here.starts_with(b"(;") {
                        depth += 1;
                        at += 2;
                    } else if here.starts_with(b";)") {
                        depth -= 1;
                        at += 2;
                        if depth == 0 {
                            break;
                        }
                    } else if here.is_empty() {
                        return Err("a comment does not end".into());
                    } else {
                        at += 1;
                    }
                }
                self.at += at;
            } else if rest.first().is_some_and(u8::is_ascii_whitespace) {
                self.at += 1;
            } else {
                return Ok(());
            }
        }
    }

    /// The next token, or `None` at the end of the text.
    fn token(&mut self) -> Result<Option<Token>, String> {
        self.skip()?;
        let Some(&first) = self.rest().first() else {
            return Ok(None);
        };
        self.at += 1;
        Ok(Some(match first {
            b'(' => Token::Open,
            b')' => Token::Close,
            b'"' => Token::Part(Sexp::Str(self.string()?)),
            b'$' if self.rest().first() == Some(&b'"') => {
                self.at += 1;
                self.named = true;
                Token::Part(Sexp::Id(self.string()?))
            }
            _ => {
                let rest = self.rest();
                let end = (rest.iter())
                    .position(|b| b.is_ascii_whitespace() || b"()\";".contains(b))
                    .unwrap_or(rest.len());
                let atom = &self.text[self.at - 1..self.at + end];
                self.at += end;
                let atom = String::from_utf8_lossy(atom).into_owned();
                match atom.strip_prefix('$') {
                    Some(id) => {
                        self.named = true;
                        Token::Part(Sexp::Id(id.to_owned()))
                    }
                    None => Token::Part(Sexp::Atom(atom)),
                }
            }
        }))
    }

    /// A string's text, its opening quote read already. Escapes are read as the text
    /// format defines them; a name is UTF-8.
    fn string(&mut self) -> Result<String, String> {
        let mut bytes = Vec::new();
        loop {
            let &byte = self.rest().first().ok_or("a string does not end")?;
            self.at += 1;
            match byte {
                b'"' => break,
                b'\\' => self.escape(&mut bytes)?,
                byte => bytes.push(byte),
            }
        }
        String::from_utf8(bytes).map_err(|_| "a name is not UTF-8".into())
    }

    fn escape(&mut self, bytes: &mut Vec<u8>) -> Result<(), String> {
        let rest = self.rest();
        let (byte, read) = match rest.first() {
            Some(b't') => (b'\t', 1),
            Some(b'n') => (b'\n', 1),
            Some(b'r') => (b'\r', 1),
            Some(b'"' | b'\'' | b'\\') => (rest[0], 1),
            Some(b'u') => {
                let end = rest
                    .iter()
                    .position(|b| *b == b'}')
                    .ok_or("an escape does not end")?;
                let hex = rest.get(2..end).filter(|_| rest.get(1) == Some(&b'{'));
                let code = hex
                    .and_then(|hex| u32::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok())
                    .and_then(char::from_u32)
                    .ok_or("an escape is not a character")?;
                let mut buffer = [0; 4];
                bytes.extend_from_slice(code.encode_utf8(&mut buffer).as_bytes());
                self.at += end + 1;
                return Ok(());
            }
            _ => {
                let hex = rest.get(..2).and_then(|hex| std::str::from_utf8(hex).ok());
                let byte = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok());
                (byte.ok_or("an escape is not one the text format has")?, 2)
            }
        };
        bytes.push(byte);
        self.at += read;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn tool() -> ToolRef {
        ToolRef {
            id: "wasm-tools".into(),
            version: "1.263.0".into(),
        }
    }

    fn facts(text: &str) -> Result<ModuleFacts, String> {
        ModuleFacts::from_skeleton(tool(), EvidenceId::of(b"module"), text)
    }

    /// What wasm-tools 1.263.0 printed for `pricing.wasm`, the tests' module.
    const PRICING: &str = r#"(module $pricing
  (type (;0;) (func (result f64)))
  (type (;1;) (func (param i32 i32)))
  (type (;2;) (func (param i32 i32) (result i32)))
  (type (;3;) (func (param f64) (result f64)))
  (import "env" "now" (func $now (;0;) (type 0) (result f64)))
  (import "env" "log" (func $log (;1;) (type 1) (param i32 i32)))
  (import "env" "memory" (memory (;0;) 1))
  (global $tax (;0;) f32 f32.const 0x1.99999ap-3 (;=0.2;))
  (export "tax_rate" (global $tax))
  (export "total" (func $total))
  (export "discount" (func $discount))
  (func $total (;2;) (type 2) (param $count i32) (param $cents i32) (result i32) ...)
  (func $discount (;3;) (type 3) (param $total f64) (result f64) ...)
  (data (;0;) (i32.const 0) ...)
  (@custom "build_id" (after data) ...)
)
"#;

    /// What it printed for a module written to trip a reader up: names with dots,
    /// quotes, arrows and a line break in them, exports by index, a function with
    /// two results, a memory and a table imported, and no `name` section.
    const TRICKY: &str = r#"(module
  (type (;0;) (func (param i32 i64) (result f32)))
  (type (;1;) (func (param externref)))
  (type (;2;) (func (param i32 i32) (result i32)))
  (type (;3;) (func (result i32 i64)))
  (import "a.b" "c.d" (func (;0;) (type 0) (param i32 i64) (result f32)))
  (import "env" "x\u{22}y <- z" (func (;1;) (type 1) (param externref)))
  (import "env" "line\u{a}break \u{e9}" (global (;0;) (mut i32)))
  (import "js" "mem" (memory (;0;) 1 2 shared))
  (import "js" "tbl" (table (;0;) 2 funcref))
  (memory (;1;) 3 10)
  (export "add" (func 2))
  (export "two\u{22}results -> x" (func 3))
  (export "mem" (memory 1))
  (export "g" (global 0))
  (func (;2;) (type 2) (param i32 i32) (result i32) ...)
  (func (;3;) (type 3) (result i32 i64) ...)
  (@custom ".debug_info" (after code) ...)
  (@custom "my section \u{22}q\u{22}" (after code) ...)
)
"#;

    fn lines(facts: &ModuleFacts) -> Vec<String> {
        let imports = facts.imports.iter().map(|i| {
            let item = i.item.keyword();
            format!("import {:?} {:?} {item} {}", i.module, i.name, i.signature)
        });
        let exports = (facts.exports.iter())
            .map(|e| format!("export {:?} {} {}", e.name, e.item.keyword(), e.signature));
        let memories = facts.memories.iter().map(|m| format!("memory {m}"));
        let custom = facts.custom.iter().map(|c| format!("custom {c:?}"));
        imports
            .chain(exports)
            .chain(memories)
            .chain(custom)
            .collect()
    }

    #[test]
    fn the_skeleton_wasm_tools_prints_reads_as_what_the_module_imports_and_exports()
    -> Result<(), String> {
        assert_eq!(
            lines(&facts(PRICING)?),
            [
                r#"import "env" "now" func () -> (f64)"#,
                r#"import "env" "log" func (i32, i32) -> ()"#,
                r#"import "env" "memory" memory 1"#,
                r#"export "tax_rate" global f32"#,
                r#"export "total" func (i32, i32) -> (i32)"#,
                r#"export "discount" func (f64) -> (f64)"#,
                "memory 1",
                r#"custom "build_id""#,
                r#"custom "name""#,
            ]
        );
        assert_eq!(
            lines(&facts(TRICKY)?),
            [
                r#"import "a.b" "c.d" func (i32, i64) -> (f32)"#,
                r#"import "env" "x\"y <- z" func (externref) -> ()"#,
                r#"import "env" "line\nbreak é" global (mut i32)"#,
                r#"import "js" "mem" memory 1 2 shared"#,
                r#"import "js" "tbl" table 2 funcref"#,
                r#"export "add" func (i32, i32) -> (i32)"#,
                r#"export "two\"results -> x" func () -> (i32, i64)"#,
                r#"export "mem" memory 3 10"#,
                r#"export "g" global (mut i32)"#,
                "memory 1 2 shared",
                "memory 3 10",
                r#"custom ".debug_info""#,
                r#"custom "my section \"q\"""#,
            ]
        );
        Ok(())
    }

    #[test]
    fn text_that_is_not_one_module_the_reader_knows_is_refused() {
        let refused = |text: &str| {
            facts(text)
                .err()
                .unwrap_or_else(|| format!("NOT REFUSED: {text}"))
        };
        let all = [
            refused(""),
            refused("(component)"),
            refused("(module (export \"f\" (func 9)))"),
            refused("(module (export \"f\" (thing 0)))"),
            refused("(module (func (export \"f\") (param i32)))"),
            refused("(module (import \"env\" (func)))"),
            refused("(module (import \"env\" \"f\" (func))"),
            refused("(module (memory 1) (;"),
            refused("(module (import \"env\" \"\\ff\" (func)))"),
            refused(&format!("(module {}{})", "(".repeat(65), ")".repeat(65))),
        ];
        assert_eq!(
            all,
            [
                "it printed no `(module`",
                "it printed a component, not a module",
                "export \"f\" names index 9, which is not there",
                "export \"f\" names a thing",
                "a func holds its own export",
                "an import is not two names and what it imports",
                "the module does not end",
                "a comment does not end",
                "a name is not UTF-8",
                "a part nests deeper than 64",
            ]
        );
    }

    #[test]
    fn a_signature_is_compared_without_the_spaces_around_its_punctuation() {
        assert_eq!(canonical(" ( i32 ,i32 )->( i32 ) "), "(i32,i32)->(i32)");
        assert_eq!(canonical("(i32, i32) -> (i32)"), "(i32,i32)->(i32)");
        assert_eq!(canonical("1   2  shared"), "1 2 shared");
        assert_eq!(canonical("(ref  null func) -> ()"), "(ref null func)->()");
        assert_ne!(canonical("1 2"), canonical("12"));
    }
}
