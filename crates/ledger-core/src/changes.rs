//! What changed from one session of a site to a later one: the endpoints their
//! captures show, their scripts by address, the modules of a script that changed, the
//! sockets their pages opened, and the versions of the technologies the rules read.
//!
//! Things are matched by content first and by name after it, since a build can rename
//! what it did not change: a hashed file name, or a module a tool names by position.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::session::{Script, Socket};
use crate::source_tree::{Module, ModulePath};
use crate::traffic::{Group, Indexed, group};
use crate::{EvidenceId, SourceTree, TechnologyFacts};

/// One of the two sessions, as far as they are compared.
#[derive(Debug, Clone, Copy)]
pub struct Side<'a> {
    /// What the store's index holds of each of its exchanges.
    pub captured: &'a [Indexed],
    pub scripts: &'a BTreeSet<Script>,
    /// The tree recovered from each script that has one, by the script's source.
    pub trees: &'a BTreeMap<EvidenceId, SourceTree>,
    pub sockets: &'a [Socket],
    /// What the rules read in its responses, if they read them.
    pub technologies: Option<&'a TechnologyFacts>,
}

/// Endpoints, as [`group`] writes them, by whether the two sessions' captures show them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub only_older: Vec<Group>,
    pub only_newer: Vec<Group>,
    /// Shown by both, with other statuses or media types: the older group, then the newer.
    pub differ: Vec<(Group, Group)>,
    /// Shown by both alike.
    pub alike: usize,
}

/// The modules of the trees of two versions of one script. A pair is the older
/// module's path, then the newer's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Modules<'a> {
    /// The same text, under the same path or another.
    pub unchanged: Vec<(&'a ModulePath, &'a ModulePath)>,
    /// Other text under the same path. A tree of one module is the whole script, so
    /// two such trees are that module changed, whatever the tool named it after.
    pub changed: Vec<(&'a ModulePath, &'a ModulePath)>,
    pub removed: Vec<&'a ModulePath>,
    pub added: Vec<&'a ModulePath>,
}

/// What became of one script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptChange<'a> {
    /// The same text at the same address.
    Unchanged(&'a Script),
    /// The same text at another address, as a file named by its hash gets.
    Moved {
        older: &'a Script,
        newer: &'a Script,
    },
    /// Other text at the same address, or at another one whose tree has a module in
    /// common with the older's. `modules` is `None` until both have a tree.
    Changed {
        older: &'a Script,
        newer: &'a Script,
        modules: Option<Modules<'a>>,
    },
    Removed(&'a Script),
    Added(&'a Script),
}

/// Sockets, by the address each was opened at without its query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sockets<'a> {
    pub only_older: Vec<&'a str>,
    pub only_newer: Vec<&'a str>,
    /// Opened in both.
    pub both: usize,
}

/// A technology the rules read on one host in both sessions, at other versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version<'a> {
    pub host: &'a str,
    pub name: &'a str,
    pub older: &'a BTreeSet<String>,
    pub newer: &'a BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes<'a> {
    pub endpoints: Endpoints,
    /// Unchanged first, then moved, changed, removed and added, each in address order.
    pub scripts: Vec<ScriptChange<'a>>,
    pub sockets: Sockets<'a>,
    /// `None` unless both sessions have technology facts.
    pub versions: Option<Vec<Version<'a>>>,
}

/// What changed from `older` to `newer`.
#[must_use]
pub fn compare<'a>(older: Side<'a>, newer: Side<'a>) -> Changes<'a> {
    Changes {
        endpoints: endpoints(older.captured, newer.captured),
        scripts: scripts(older, newer),
        sockets: sockets(older.sockets, newer.sockets),
        versions: (older.technologies.zip(newer.technologies)).map(|(a, b)| versions(a, b)),
    }
}

/// Takes out of `old` and `new` every pair `score` gives a number: each of `old` in
/// turn with the one left of `new` it scores highest with, the first of equals.
fn pair<T: Copy>(
    old: &mut Vec<T>,
    new: &mut Vec<T>,
    score: impl Fn(T, T) -> Option<usize>,
) -> Vec<(T, T)> {
    let mut pairs = Vec::new();
    let mut left = Vec::with_capacity(old.len());
    for a in old.drain(..) {
        let scored = new.iter().enumerate();
        let best = scored.filter_map(|(at, &b)| Some((Reverse(score(a, b)?), at)));
        match best.min() {
            Some((_, at)) => pairs.push((a, new.remove(at))),
            None => left.push(a),
        }
    }
    *old = left;
    pairs
}

/// Whether two values match, as a score for [`pair`].
const fn when(matches: bool) -> Option<usize> {
    if matches { Some(1) } else { None }
}

fn endpoints(older: &[Indexed], newer: &[Indexed]) -> Endpoints {
    let mut old: BTreeMap<String, Group> = (group(older).into_iter())
        .map(|g| (g.endpoint.clone(), g))
        .collect();
    let (mut only_newer, mut differ, mut alike) = (Vec::new(), Vec::new(), 0);
    for new in group(newer) {
        match old.remove(&new.endpoint) {
            None => only_newer.push(new),
            Some(was) if was.statuses != new.statuses || was.media_types != new.media_types => {
                differ.push((was, new));
            }
            Some(_) => alike += 1,
        }
    }
    Endpoints {
        only_older: old.into_values().collect(),
        only_newer,
        differ,
        alike,
    }
}

/// An address without the query string and the fragment, which a build can change on
/// every release and which can hold keys.
fn plain(address: &str) -> &str {
    address.split(['?', '#']).next().unwrap_or(address)
}

/// Where a script was loaded from, as [`plain`] writes it.
fn address(script: &Script) -> &str {
    plain(script.address.as_str())
}

fn sockets<'a>(older: &'a [Socket], newer: &'a [Socket]) -> Sockets<'a> {
    let at = |sockets: &'a [Socket]| -> BTreeSet<&'a str> {
        (sockets.iter())
            .map(|s| plain(s.address.as_str()))
            .collect()
    };
    let (old, new) = (at(older), at(newer));
    Sockets {
        only_older: old.difference(&new).copied().collect(),
        only_newer: new.difference(&old).copied().collect(),
        both: old.intersection(&new).count(),
    }
}

fn scripts<'a>(older: Side<'a>, newer: Side<'a>) -> Vec<ScriptChange<'a>> {
    let mut old: Vec<&Script> = older.scripts.iter().collect();
    let mut new: Vec<&Script> = newer.scripts.iter().collect();
    let text = |a: &Script, b: &Script| a.source == b.source;
    let place = |a: &Script, b: &Script| address(a) == address(b);
    let unchanged = pair(&mut old, &mut new, |a, b| when(text(a, b) && place(a, b)));
    let moved = pair(&mut old, &mut new, |a, b| when(text(a, b)));
    let mut changed = pair(&mut old, &mut new, |a, b| when(place(a, b)));
    // Renamed and changed: the trees share the modules the build left alone.
    changed.extend(pair(&mut old, &mut new, |a, b| {
        let (a, b) = (older.trees.get(&a.source)?, newer.trees.get(&b.source)?);
        let texts: BTreeSet<&EvidenceId> = a.modules().values().map(|m| &m.source).collect();
        let shared = (b.modules().values()).filter(|m| texts.contains(&m.source));
        Some(shared.count()).filter(|n| *n > 0)
    }));
    let changed = changed.into_iter().map(|(older_script, newer_script)| {
        let trees = older.trees.get(&older_script.source);
        let trees = trees.zip(newer.trees.get(&newer_script.source));
        ScriptChange::Changed {
            older: older_script,
            newer: newer_script,
            modules: trees.map(|(a, b)| modules(a, b)),
        }
    });
    let moved = moved
        .into_iter()
        .map(|(older, newer)| ScriptChange::Moved { older, newer });
    (unchanged
        .into_iter()
        .map(|(_, now)| ScriptChange::Unchanged(now)))
    .chain(moved)
    .chain(changed)
    .chain(old.into_iter().map(ScriptChange::Removed))
    .chain(new.into_iter().map(ScriptChange::Added))
    .collect()
}

fn modules<'a>(older: &'a SourceTree, newer: &'a SourceTree) -> Modules<'a> {
    let mut old: Vec<(&ModulePath, &Module)> = older.modules().iter().collect();
    let mut new: Vec<(&ModulePath, &Module)> = newer.modules().iter().collect();
    let whole = old.len() == 1 && new.len() == 1;
    let text = |a: (&ModulePath, &Module), b: (&ModulePath, &Module)| a.1.source == b.1.source;
    let mut unchanged = pair(&mut old, &mut new, |a, b| when(text(a, b) && a.0 == b.0));
    unchanged.extend(pair(&mut old, &mut new, |a, b| when(text(a, b))));
    let changed = pair(&mut old, &mut new, |a, b| when(whole || a.0 == b.0));
    Modules {
        unchanged: unchanged
            .into_iter()
            .map(|((a, _), (b, _))| (a, b))
            .collect(),
        changed: changed.into_iter().map(|((a, _), (b, _))| (a, b)).collect(),
        removed: old.into_iter().map(|(path, _)| path).collect(),
        added: new.into_iter().map(|(path, _)| path).collect(),
    }
}

fn versions<'a>(older: &'a TechnologyFacts, newer: &'a TechnologyFacts) -> Vec<Version<'a>> {
    let mut changed = Vec::new();
    for (host, found) in &newer.hosts {
        for (name, now) in found {
            let was = older.hosts.get(host).and_then(|found| found.get(name));
            if let Some(was) = was.filter(|was| was.versions != now.versions) {
                changed.push(Version {
                    host,
                    name,
                    older: &was.versions,
                    newer: &now.versions,
                });
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Address;
    use crate::source_tree::Split;
    use crate::{Technology, ToolRef};
    use pretty_assertions::assert_eq;

    fn seen(method: &str, url: &str, status: u16, media: &str) -> Indexed {
        Indexed {
            method: method.into(),
            url: url.into(),
            status: Some(status),
            media_type: Some(media.into()),
            operation: None,
        }
    }

    fn side<'a>(
        captured: &'a [Indexed],
        scripts: &'a BTreeSet<Script>,
        trees: &'a BTreeMap<EvidenceId, SourceTree>,
    ) -> Side<'a> {
        Side {
            captured,
            scripts,
            trees,
            sockets: &[],
            technologies: None,
        }
    }

    #[test]
    fn endpoints_one_session_shows_or_both_show_differently_are_set_apart() {
        let json = "application/json";
        let older = [
            seen("GET", "https://api.shop.example/v1/cart/me", 200, json),
            seen("GET", "https://shop.example/logo.png", 200, "image/png"),
            seen("GET", "https://api.shop.example/v1/users/7", 200, json),
            seen("GET", "https://shop.example/", 200, "text/html"),
        ];
        let newer = [
            seen("GET", "https://shop.example/", 200, "text/html"),
            seen("GET", "https://api.shop.example/v2/cart/me", 200, json),
            seen("GET", "https://shop.example/logo.png", 200, "image/webp"),
            seen("GET", "https://api.shop.example/v1/users/42", 200, json),
            seen("GET", "https://api.shop.example/v1/users/43", 404, json),
        ];
        let none = (BTreeSet::new(), BTreeMap::new());
        let changes = compare(
            side(&older, &none.0, &none.1),
            side(&newer, &none.0, &none.1),
        );
        let endpoints = |groups: &[Group]| -> Vec<String> {
            groups.iter().map(|g| g.endpoint.clone()).collect()
        };
        let found = &changes.endpoints;
        assert_eq!(
            endpoints(&found.only_older),
            ["GET api.shop.example/v1/cart/me"]
        );
        assert_eq!(
            endpoints(&found.only_newer),
            ["GET api.shop.example/v2/cart/me"]
        );
        let differ: Vec<(&str, &str)> = (found.differ.iter())
            .map(|(a, b)| (a.endpoint.as_str(), b.endpoint.as_str()))
            .collect();
        // The users answered 404 once more, and the logo is another media type.
        assert_eq!(
            differ,
            [
                (
                    "GET api.shop.example/v1/users/{id}",
                    "GET api.shop.example/v1/users/{id}"
                ),
                ("GET shop.example/logo.png", "GET shop.example/logo.png"),
            ]
        );
        assert_eq!(
            found.differ[0].1.statuses,
            BTreeSet::from([Some(200), Some(404)])
        );
        assert_eq!(found.alike, 1);
    }

    #[test]
    fn an_operation_one_session_sends_is_a_change_of_its_own() {
        let operation = |name: &str| {
            let mut indexed = seen(
                "POST",
                "https://api.shop.example/graphql",
                200,
                "application/json",
            );
            indexed.operation = Some(format!("body.operationName={name}"));
            indexed
        };
        let older = [operation("GetCart"), operation("AddItem")];
        let newer = [operation("GetCart"), operation("GetBasket")];
        let none = (BTreeSet::new(), BTreeMap::new());
        let changes = compare(
            side(&older, &none.0, &none.1),
            side(&newer, &none.0, &none.1),
        );
        let shown = |groups: &[Group]| -> Vec<String> {
            groups.iter().map(|g| g.endpoint.clone()).collect()
        };
        let found = &changes.endpoints;
        assert_eq!(
            shown(&found.only_older),
            ["POST api.shop.example/graphql body.operationName=AddItem"]
        );
        assert_eq!(
            shown(&found.only_newer),
            ["POST api.shop.example/graphql body.operationName=GetBasket"]
        );
        assert_eq!((found.differ.len(), found.alike), (0, 1));
    }

    fn script(address: &str, text: &str) -> Result<Script, &'static str> {
        Ok(Script {
            address: Address::new(address)?,
            source: EvidenceId::of(text.as_bytes()),
            source_map: None,
        })
    }

    /// A tree of modules, each named by its path and given by its text.
    fn tree(from: &str, modules: &[(&str, &str)]) -> Result<SourceTree, String> {
        let modules = (modules.iter())
            .map(|(path, text)| {
                let module = Module {
                    source: EvidenceId::of(text.as_bytes()),
                    ranges: Vec::new(),
                };
                Ok((ModulePath::new(*path)?, module))
            })
            .collect::<Result<_, String>>()?;
        let tool = ToolRef {
            id: "wakaru".into(),
            version: "1.17.0".into(),
        };
        let script = EvidenceId::of(from.as_bytes());
        SourceTree::new(tool, script, "webpack5".into(), Split::Structural, modules)
    }

    /// Each change as a word and the addresses it is about, older first.
    fn shown<'a>(changes: &'a [ScriptChange<'a>]) -> Vec<(&'static str, &'a str, &'a str)> {
        let at = |s: &'a Script| s.address.as_str();
        (changes.iter())
            .map(|change| match change {
                ScriptChange::Unchanged(s) => ("unchanged", at(s), at(s)),
                ScriptChange::Moved { older, newer } => ("moved", at(older), at(newer)),
                ScriptChange::Changed { older, newer, .. } => ("changed", at(older), at(newer)),
                ScriptChange::Removed(s) => ("removed", at(s), ""),
                ScriptChange::Added(s) => ("added", "", at(s)),
            })
            .collect()
    }

    #[test]
    fn scripts_are_matched_by_text_then_by_address_then_by_a_module_in_common() -> Result<(), String>
    {
        let shop = "https://shop.example/static/js";
        let at = |name: &str| format!("{shop}/{name}");
        let older = BTreeSet::from([
            script(&at("vendor.js"), "react")?,
            script(&at("main.4f2a.js"), "main 1")?,
            script(&format!("{}?v=1", at("app.js")), "app 1")?,
            script(&at("cart.11aa.js"), "cart 1")?,
            script(&at("legacy.js"), "legacy")?,
        ]);
        let newer = BTreeSet::from([
            script(&at("vendor.js"), "react")?,
            script(&at("main.9c1b.js"), "main 1")?,
            script(&format!("{}?v=2", at("app.js")), "app 2")?,
            script(&at("cart.22bb.js"), "cart 2")?,
            script(&at("chat.js"), "chat")?,
        ]);
        // The cart bundle kept one of its two modules; nothing else has a tree.
        let source = |text: &str| EvidenceId::of(text.as_bytes());
        let trees = BTreeMap::from([
            (
                source("cart 1"),
                tree("cart 1", &[("api.js", "fetch v1"), ("money.js", "cents")])?,
            ),
            (
                source("cart 2"),
                tree(
                    "cart 2",
                    &[("module-9.js", "cents"), ("api.js", "fetch v2")],
                )?,
            ),
        ]);
        let changes = compare(side(&[], &older, &trees), side(&[], &newer, &trees));
        let (cart_1, cart_2) = (at("cart.11aa.js"), at("cart.22bb.js"));
        let (app_1, app_2) = (
            format!("{}?v=1", at("app.js")),
            format!("{}?v=2", at("app.js")),
        );
        assert_eq!(
            shown(&changes.scripts),
            [
                ("unchanged", &*at("vendor.js"), &*at("vendor.js")),
                ("moved", &at("main.4f2a.js"), &at("main.9c1b.js")),
                ("changed", &app_1, &app_2),
                ("changed", &cart_1, &cart_2),
                ("removed", &at("legacy.js"), ""),
                ("added", "", &at("chat.js")),
            ]
        );
        let modules = changes.scripts.iter().filter_map(|change| match change {
            ScriptChange::Changed { modules, .. } => Some(modules.as_ref()),
            _ => None,
        });
        let path = |text: &str| ModulePath::new(text);
        let (api, money, nine) = (path("api.js")?, path("money.js")?, path("module-9.js")?);
        let expected = Modules {
            unchanged: vec![(&money, &nine)],
            changed: vec![(&api, &api)],
            removed: vec![],
            added: vec![],
        };
        // The app has no tree, so its modules are not compared.
        assert_eq!(modules.collect::<Vec<_>>(), [None, Some(&expected)]);
        Ok(())
    }

    #[test]
    fn modules_are_matched_by_text_first_then_by_path() -> Result<(), String> {
        let older = tree(
            "v1",
            &[
                ("module-1.js", "a"),
                ("module-2.js", "b"),
                ("module-3.js", "c"),
                ("module-4.js", "d"),
                ("module-6.js", "f"),
            ],
        )?;
        // A module was put in front: the tool numbered the rest one later, and one
        // module took the path another had.
        let newer = tree(
            "v2",
            &[
                ("module-1.js", "new"),
                ("module-2.js", "a"),
                ("module-3.js", "b"),
                ("module-4.js", "c"),
                ("module-5.js", "d2"),
                ("module-6.js", "f2"),
            ],
        )?;
        let found = modules(&older, &newer);
        let names = |pairs: &[(&ModulePath, &ModulePath)]| -> Vec<(String, String)> {
            (pairs.iter())
                .map(|(a, b)| (a.as_str().to_owned(), b.as_str().to_owned()))
                .collect()
        };
        let pairs = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            (list.iter())
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        };
        assert_eq!(
            names(&found.unchanged),
            pairs(&[
                ("module-1.js", "module-2.js"),
                ("module-2.js", "module-3.js"),
                ("module-3.js", "module-4.js"),
            ])
        );
        assert_eq!(
            names(&found.changed),
            pairs(&[("module-6.js", "module-6.js")])
        );
        let plain = |list: &[&ModulePath]| -> Vec<String> {
            list.iter().map(|p| p.as_str().to_owned()).collect()
        };
        assert_eq!(plain(&found.removed), ["module-4.js"]);
        assert_eq!(plain(&found.added), ["module-1.js", "module-5.js"]);
        // A script that is no bundle is one module named after the script, so the
        // name changes with the text; the two are still that module, changed.
        let (x, y) = (tree("x", &[("x.js", "1")])?, tree("y", &[("y.js", "2")])?);
        let one = modules(&x, &y);
        assert_eq!(names(&one.changed), pairs(&[("x.js", "y.js")]));
        assert!(one.added.is_empty() && one.removed.is_empty());
        Ok(())
    }

    #[test]
    fn sockets_are_matched_by_address_without_the_query() -> Result<(), &'static str> {
        let socket = |address: &str| -> Result<Socket, &'static str> {
            Ok(Socket {
                address: Address::new(address)?,
                page: Address::new("https://chat.example/")?,
                at: 0,
                messages: Vec::new(),
                dropped: 0,
            })
        };
        let older = [
            socket("wss://chat.example/live?token=1")?,
            socket("wss://chat.example/presence")?,
        ];
        let newer = [
            socket("wss://chat.example/live?token=2")?,
            socket("wss://chat.example/live?token=3")?,
            socket("wss://chat.example/typing")?,
        ];
        let none = (BTreeSet::new(), BTreeMap::new());
        let with = |sockets| Side {
            sockets,
            ..side(&[], &none.0, &none.1)
        };
        let found = compare(with(&older), with(&newer)).sockets;
        let expected = Sockets {
            only_older: vec!["wss://chat.example/presence"],
            only_newer: vec!["wss://chat.example/typing"],
            both: 1,
        };
        assert_eq!(found, expected);
        Ok(())
    }

    #[test]
    fn technology_versions_that_differ_are_listed() {
        let facts = |next: &str, nginx: &[&str]| {
            let found = |versions: &[&str]| Technology {
                versions: versions.iter().map(|v| (*v).to_owned()).collect(),
                categories: BTreeSet::new(),
                exchanges: BTreeSet::new(),
            };
            let shop = BTreeMap::from([
                ("Next.js".to_owned(), found(&[next])),
                ("Nginx".to_owned(), found(nginx)),
            ]);
            TechnologyFacts {
                tool: "fingerprint 1".into(),
                session: EvidenceId::of(next.as_bytes()),
                hosts: BTreeMap::from([("shop.example".to_owned(), shop)]),
            }
        };
        let (older, newer) = (facts("14.2.3", &["1.25.3"]), facts("14.2.5", &["1.25.3"]));
        let none = (BTreeSet::new(), BTreeMap::new());
        let with = |facts| Side {
            technologies: Some(facts),
            ..side(&[], &none.0, &none.1)
        };
        let changes = compare(with(&older), with(&newer));
        let versions = |v: &BTreeSet<String>| v.iter().cloned().collect::<Vec<_>>();
        let found: Vec<(&str, &str, Vec<String>, Vec<String>)> = (changes.versions.iter())
            .flatten()
            .map(|v| (v.host, v.name, versions(v.older), versions(v.newer)))
            .collect();
        assert_eq!(
            found,
            [(
                "shop.example",
                "Next.js",
                vec!["14.2.3".to_owned()],
                vec!["14.2.5".to_owned()]
            )]
        );
        // Without facts on both sides there is nothing to compare.
        let alone = compare(with(&older), side(&[], &none.0, &none.1));
        assert_eq!(alone.versions, None);
    }
}
