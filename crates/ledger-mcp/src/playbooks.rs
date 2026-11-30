//! The playbooks an agent follows, as a table. Each row says when its playbook applies
//! to what the ledger holds, and carries the playbook's file from `playbooks/`. The
//! next playbook is one row here and one file there.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use ledger_core::{ClaimKind, EvidenceId, EvidenceKind, HttpExchange, Ledger, ModuleFacts, Status};
use ledger_store::Store;

use crate::runner::{AST_GREP, FINGERPRINT, WAKARU};
use crate::tools::{Rejection, coverage, made_from, readable_exchange, recovered, reject, session};

struct Playbook {
    /// The name agents ask for it by.
    id: &'static str,
    title: &'static str,
    /// Whether it applies to what the ledger holds now. The store is there for
    /// evidence the ledger names but does not read, such as a session's scripts.
    applies: fn(&Store, &Ledger) -> bool,
    /// Why it applies, in one line.
    why: &'static str,
    text: &'static str,
}

static PLAYBOOKS: [Playbook; 11] = [
    Playbook {
        id: "capture-a-session",
        title: "1. Capture a session",
        applies: holds_no_session,
        why: "the ledger holds no browser session, and every other web playbook reads one",
        text: include_str!("../../../playbooks/web/1-capture-a-session.md"),
    },
    Playbook {
        id: "fingerprint-the-stack",
        title: "2. Fingerprint the stack",
        applies: holds_an_unread_session,
        why: "the ledger holds a session that no fingerprint run has read",
        text: include_str!("../../../playbooks/web/2-fingerprint-the-stack.md"),
    },
    Playbook {
        id: "recover-source",
        title: "3. Recover source from minified JavaScript",
        applies: holds_an_unrecovered_script,
        why: "a session holds a script that no source tree was recovered from",
        text: include_str!("../../../playbooks/web/3-recover-source.md"),
    },
    Playbook {
        id: "api-in-code",
        title: "4. Find the API in the code",
        applies: holds_an_unsearched_tree,
        why: "the ledger holds a source tree that no code search has read",
        text: include_str!("../../../playbooks/web/4-api-in-code.md"),
    },
    Playbook {
        id: "map-the-api",
        title: "5. Map the API from traffic",
        applies: holds_an_uncovered_endpoint,
        why: "the ledger holds captured exchanges whose endpoints no claim covers",
        text: include_str!("../../../playbooks/web/5-map-the-api.md"),
    },
    Playbook {
        id: "trace-a-request",
        title: "6. Trace a request to the code that sent it",
        applies: holds_a_request_code_sent,
        why: "a session holds a request with the stack of calls that sent it",
        text: include_str!("../../../playbooks/web/6-trace-a-request.md"),
    },
    Playbook {
        id: "websocket",
        title: "8b. WebSocket messages",
        applies: holds_a_socket,
        why: "the ledger holds a WebSocket a page opened, with its messages",
        text: include_str!("../../../playbooks/web/8b-websocket.md"),
    },
    Playbook {
        id: "compare-two-versions",
        title: "9. Compare two versions",
        applies: holds_two_sessions_of_one_site,
        why: "the ledger holds two sessions of one site: their approved hosts have one in common",
        text: include_str!("../../../playbooks/web/9-compare-two-versions.md"),
    },
    Playbook {
        id: "sessions-and-login",
        title: "7. Sessions and login",
        applies: holds_a_signed_in_request,
        why: "a session holds a request that sends a `Cookie` or `Authorization` header",
        text: include_str!("../../../playbooks/web/7-sessions-and-login.md"),
    },
    Playbook {
        id: "graphql",
        title: "8a. GraphQL operations",
        applies: holds_an_uncovered_operation,
        why: "a captured request names a GraphQL operation that no claim covers",
        text: include_str!("../../../playbooks/web/8a-graphql.md"),
    },
    Playbook {
        id: "webassembly",
        title: "8c. Read a WebAssembly module",
        applies: holds_an_unclaimed_module,
        why: "a session holds a WebAssembly module that no module_interface claim covers",
        text: include_str!("../../../playbooks/web/8c-webassembly.md"),
    },
];

fn holds_a_socket(_: &Store, ledger: &Ledger) -> bool {
    ledger.evidence_of(EvidenceKind::Socket).next().is_some()
}

fn holds_no_session(_: &Store, ledger: &Ledger) -> bool {
    ledger.evidence_of(EvidenceKind::Session).next().is_none()
}

fn holds_an_unread_session(_: &Store, ledger: &Ledger) -> bool {
    holds_unread(
        ledger,
        EvidenceKind::Session,
        FINGERPRINT.id,
        EvidenceKind::TechnologyFacts,
    )
}

/// A tree of JavaScript, which Wakaru recovers: the rules search no other language.
fn holds_an_unsearched_tree(_: &Store, ledger: &Ledger) -> bool {
    let searched = read_by(ledger, AST_GREP.id, EvidenceKind::CodeFacts);
    let mut trees = ledger.evidence_of(EvidenceKind::SourceTree).filter(|tree| {
        ledger
            .derivation_of(tree)
            .is_some_and(|(tool, _)| tool.id == WAKARU.id)
    });
    trees.any(|tree| !searched.contains(tree))
}

/// Whether the ledger holds evidence of kind `read` that the tool `by` has not made
/// evidence of kind `made` from.
fn holds_unread(ledger: &Ledger, read: EvidenceKind, by: &str, made: EvidenceKind) -> bool {
    let inputs = read_by(ledger, by, made);
    ledger.evidence_of(read).any(|e| !inputs.contains(e))
}

/// The evidence the tool `by` has made evidence of kind `made` from.
fn read_by<'l>(ledger: &'l Ledger, by: &str, made: EvidenceKind) -> BTreeSet<&'l EvidenceId> {
    let ran = |output| {
        ledger
            .derivation_of(output)
            .filter(|(tool, _)| tool.id == by)
    };
    (ledger.evidence_of(made))
        .filter_map(ran)
        .flat_map(|(_, inputs)| inputs)
        .collect()
}

/// An index that does not read counts too: asking for the uncovered endpoints says why.
fn holds_an_uncovered_endpoint(store: &Store, ledger: &Ledger) -> bool {
    coverage(store, ledger).map_or(true, |(_, _, covered)| covered.contains(&false))
}

/// An index that does not read counts too, as for [`holds_an_uncovered_endpoint`].
fn holds_an_uncovered_operation(store: &Store, ledger: &Ledger) -> bool {
    coverage(store, ledger).map_or(true, |(_, groups, covered)| {
        (groups.iter().zip(covered)).any(|(group, covered)| group.graphql && !covered)
    })
}

/// A session whose record does not read counts too: listing its scripts says why.
fn holds_an_unrecovered_script(store: &Store, ledger: &Ledger) -> bool {
    let recovered = recovered(ledger);
    ledger.evidence_of(EvidenceKind::Session).any(|id| {
        session(store, id).map_or(true, |record| {
            let mut scripts = record.scripts().iter();
            scripts.any(|script| !recovered.contains_key(&script.source))
        })
    })
}

/// Whether two sessions are of one site: the person approved a host for both. A
/// session whose record does not read is of no site.
fn holds_two_sessions_of_one_site(store: &Store, ledger: &Ledger) -> bool {
    let sites: Vec<BTreeSet<String>> = (ledger.evidence_of(EvidenceKind::Session))
        .filter_map(|id| session(store, id).ok())
        .map(|record| {
            let approved = record.header().approved.iter();
            approved.map(|host| host.to_ascii_lowercase()).collect()
        })
        .collect();
    let mut each = sites.iter().enumerate();
    each.any(|(at, hosts)| {
        sites[at + 1..]
            .iter()
            .any(|other| !hosts.is_disjoint(other))
    })
}

/// A session whose record does not read records no stack: the trace skips it too.
fn holds_a_request_code_sent(store: &Store, ledger: &Ledger) -> bool {
    ledger.evidence_of(EvidenceKind::Session).any(|id| {
        session(store, id).is_ok_and(|record| {
            let mut sent = record.exchanges().iter();
            sent.any(|sent| !sent.stack.is_empty())
        })
    })
}

/// Whether a session sends a `Cookie` or `Authorization` header in one of its requests,
/// read until the first one does. A session whose record does not read counts too:
/// asking about its requests says why.
fn holds_a_signed_in_request(store: &Store, ledger: &Ledger) -> bool {
    let signed_in = |exchange: HttpExchange| {
        let mut headers = exchange.request.headers.iter();
        headers.any(|h| ["cookie", "authorization"].contains(&&*h.name.to_ascii_lowercase()))
    };
    ledger.evidence_of(EvidenceKind::Session).any(|id| {
        session(store, id).map_or(true, |record| {
            let mut sent = record.exchanges().iter();
            sent.any(|s| readable_exchange(store, &s.exchange).is_some_and(signed_in))
        })
    })
}

/// Whether a session holds a WebAssembly module that no `module_interface` claim that is
/// neither refuted nor withdrawn covers: none names its address as the checker reads
/// one, without the query. A module whose facts show no import and no export has
/// nothing to claim. A session whose record does not read counts too: listing its
/// modules says why.
fn holds_an_unclaimed_module(store: &Store, ledger: &Ledger) -> bool {
    let standing = (ledger.claims().zip(ledger.statuses()))
        .filter(|(_, (_, status))| !matches!(status, Status::Refuted | Status::Retracted));
    let claimed: BTreeSet<&str> = standing
        .filter_map(|((_, claim), _)| match &claim.kind {
            ClaimKind::ModuleInterface(c) => Some(c.module.as_str()),
            _ => None,
        })
        .collect();
    let facts = made_from(ledger, EvidenceKind::ModuleFacts);
    // Facts that do not read say nothing, so the module may still have something to claim.
    let empty = |module: &EvidenceId| {
        let stored = facts
            .get(module)
            .and_then(|f| store.evidence(f).ok().flatten());
        let read = stored.and_then(|bytes| ModuleFacts::read(&bytes).ok());
        read.is_some_and(|f| f.imports.is_empty() && f.exports.is_empty())
    };
    ledger.evidence_of(EvidenceKind::Session).any(|id| {
        session(store, id).map_or(true, |record| {
            record.modules().iter().any(|module| {
                let at = module.address.as_str().split(['?', '#']).next();
                !at.is_some_and(|at| claimed.contains(at)) && !empty(&module.bytes)
            })
        })
    })
}

/// The playbooks that apply to what `ledger` holds, one line each, or the text of
/// the one called `id`.
///
/// # Errors
/// No playbook is called `id`.
pub fn answer(store: &Store, ledger: &Ledger, id: Option<&str>) -> Result<String, Rejection> {
    if let Some(id) = id {
        let found = PLAYBOOKS.iter().find(|playbook| playbook.id == id);
        return found
            .map(|playbook| playbook.text.to_owned())
            .ok_or_else(|| {
                let ids: Vec<&str> = PLAYBOOKS.iter().map(|playbook| playbook.id).collect();
                reject(
                    "playbook_unknown",
                    id,
                    format!("No playbook has this id. There are: {}.", ids.join(", ")),
                    "Call ask about=playbooks without a subject to list the ones that apply.",
                )
            });
    }
    let mut out = String::new();
    for playbook in PLAYBOOKS
        .iter()
        .filter(|playbook| (playbook.applies)(store, ledger))
    {
        let _ = writeln!(out, "{}  {}: {}", playbook.id, playbook.title, playbook.why);
    }
    out.push_str(if out.is_empty() {
        "none applies to what this ledger holds"
    } else {
        "read one with ask about=playbooks subject=<id>"
    });
    Ok(out)
}
