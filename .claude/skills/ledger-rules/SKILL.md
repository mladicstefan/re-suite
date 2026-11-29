---
name: ledger-rules
description: Invariants of the replay ledger in this repo. Use before changing any crate under crates/, adding a claim kind, evidence type, checker, event or dependency.
---

# Ledger rules

These are invariants, not style. A change that breaks one is wrong even if CI passes.

## ledger-core stays pure
- Synchronous only: no IO, no async, no SQLite, no network.
- No clocks (`SystemTime`, `Instant`, `jiff::Timestamp::now`) and no randomness
  without an explicit seed passed in by the caller.
- IO belongs in ledger-store, async and tokio in ledger-mcp only.

## IDs are content hashes
- `ClaimId` and `EvidenceId` are blake3 hashes of canonical content
  (`ClaimId::of`, `EvidenceId::of`, `Claim::id`).
- Never mint random, sequential or time-based IDs for them. No uuid.
- Timestamps may be stored on events (ledger-store `recorded_at` column) but never
  enter a hash.
- Use `BTreeMap`/`BTreeSet` in hashed types so canonical JSON is deterministic.

## Status is derived, never stored
- `Ledger::status` computes it from verdicts and premises on read.
- Never add a status column, field, setter or event that sets it directly.
- A verdict counts only while its checker is at the version the log last listed
  (`Event::CheckersSet`, written by the server when it starts). Bump a checker's
  `VERSION` whenever it could answer differently, and add every new checker to
  `ledger_checkers::CHECKERS`; an unlisted checker is refused.

## One way in, one way to change
- Nothing enters the ledger except through `admit`, which returns
  `WellFormed<Claim>`. Do not add another constructor for `WellFormed`.
- Stored proposals are admitted again when a ledger loads. One that today's
  rules refuse is loaded as withdrawn (`Event::Lapsed`), never as a live
  claim and never as an error: tightening a rule must not make a ledger
  unreadable.
- The ledger changes only through `Event`s applied by `Ledger::apply`.
  The events table is append-only; never UPDATE or DELETE it.

## Verdicts carry their proof
- A refutation must carry a `Counterexample` (evidence ID + detail).
- A held verdict must carry a non-zero run count (`NonZeroU64`). Captures the claim
  is about that held nothing to check are counted apart (`skipped`), never in it.
- A certificate is built only by prover code; never construct one in a
  checker, the MCP server, the CLI or a test helper outside the prover.

## Adding a claim kind
Every new `ClaimKind` variant needs all four, in the same change:
1. A schema: derive `JsonSchema` so MCP tool inputs pick it up.
2. An admission check in `admit`.
3. A sentence template in `Claim::sentence` with an insta snapshot test.
4. A checker in ledger-checkers behind the `Checker` trait, wired into
   `check_claim`, with at least one test.

## Format descriptions
- A `format` claim's description is Kaitai Struct, and only part of it is read
  (`ledger_core::format`). A key or type outside that part is refused by name at
  admission, never skipped.
- For now the checker walks the description itself (`ledger_checkers::format`).
  The decision is to replace that reader with the Kaitai compiler's generated
  parser, run in a worker process with time and memory limits. Do not grow the
  reader; build the worker instead.
- `tests/kaitai_oracle.rs` compares the reader with the Kaitai compiler's parser.
  Reading more of the language means adding a case there, and bumping
  `FormatChecker::VERSION`.

## Checkers are offline
- Checkers replay saved evidence only. Never send anything to a live target.

## One place says which captures a web claim is about
- `ledger_checkers::is_about`, through `Endpoint::mismatch`, decides it: the
  endpoint's request line, its scope (`type=`, `body.name=value`, `body.a.b=value`
  for a field inside objects) and the statuses
  the claim covers; for `graphql_operation`, also that the request names the operation
  and carries a document. Checks, `all_captures` and `ask` all go through it. The store's
  index may rule a capture out by what it holds (its request line, and the operation
  it names against a body condition on the same field or an operation claim's name),
  in one place, `ledger_checkers::capture_for`, which `covered` and the server's
  `captures_where` share; where the claim reads more than the index holds, the capture
  itself is read. Never decide it a second way.
- The index writes the operation a request names as the endpoint that selects it
  (`traffic::operation`), and `ask about=uncovered` gives each operation a row.
  Whatever it writes there must select the captures it was read from.
- A GraphQL document is untrusted: the checker reads at most `MAX_DOCUMENT` bytes and
  graphql-parser's 50 nested brackets, and does not hand it a block string with
  whitespace outside ASCII, on which graphql-parser 0.4.1 panics. It parses behind
  `catch_unwind`, so a panic on another input counts as not read too. A document it
  does not read makes a check inconclusive, never held or refuted.
- A change to the endpoint grammar keeps every endpoint that parsed before
  reading as it did (`endpoints_written_before_scopes_read_as_they_did`).
- A message claim (`message_schema`) is about sockets, not exchanges:
  `ledger_checkers::socket_is_about` decides which. The socket's address is the
  endpoint's request line with the method `WS`; a message counts when it is text, in
  the claim's direction, and has every `body.name=value` field, read as a request
  body's is (`ledger_core::string_at`, so `body.a.b=value` is inside objects). The
  checker keeps exactly those messages, `all_captures` reads every socket the ledger
  holds through it, and a binary message is never read. A refutation names the socket
  and the message's place on it and what failed, never the payload.
- A `flows_from` claim has two endpoints: it is about every request to the first
  and every answered exchange of the second, and `is_about` says so. It is checked
  on sessions, each walked in the order it sent, so `all_captures` gives it the
  sessions that recorded a capture it is about and those captures
  (`recorded_by_sessions`, which `sent_from_evidence` uses too), and the checker
  refuses a capture no session given names. It has no `endpoint_of`: it covers no endpoint in
  `ask about=uncovered` and is not exported as OpenAPI.
- A flow is matched on values of `flow::MIN_VALUE` bytes or more, and no reply,
  counterexample or log line prints a value: places, lengths and ids only.

## An export states only what holds
- `ledger-cli --openapi` writes held claims only, and every statement carries
  `x-ledger`: the claim's id, the captures it held on and its sentence.
- A claim that OpenAPI cannot scope as the claim is scoped is left out and counted
  by reason in the description. Never widen or narrow a statement to fit it in.
- The same ledger gives the same bytes. A test runs the validator the flake pins
  (`LEDGER_TEST_OPENAPI`) on the export.

## A rerun reports and records nothing
- `ledger_checkers::rerun` replays the held claims on the captures of a new build and
  says what became of each: holds, failed with the capture that refutes it, moved, or
  no capture. It writes no event. One refuted verdict refutes a claim for good, so a
  new build's captures must never become a verdict on a claim that held on its own;
  a verdict per build needs contexts (Phase 3).
- `ledger-cli --rerun-har` or `--rerun-snapshots`, and `ask about=changes` (on the
  newer session's exchanges alone), are its callers. Never add another way to rerun.
- It replays claims about HTTP exchanges and snapshots. A `message_schema` claim is
  not rerun; `ask about=changes` counts it with the claims about other evidence, and
  a `sent_from` claim too: it is about the stacks a session recorded, which a build of
  exchanges does not hold, so it is neither refuted nor without a capture there. So is
  a `flows_from` claim, which has no one endpoint and is about the order a session
  sent its requests in.

## Outside tools run in one place
- Only `ledger-mcp`'s `runner` module starts a process. Checkers, the store and
  the CLI never do; a checker reads what a tool printed from stored evidence. The
  exceptions are `ledger-capture web` and `proxy`, which start Chromium and
  mitmproxy for a person (below).
- A tool is one entry in `runner::ADAPTERS` and its output parser. Adding one
  changes nothing else but the flake.
- A program is found only by the absolute path in `LEDGER_TOOL_<ID>`, which
  `flake.nix` sets to a store path. Never search PATH, and refuse a relative path.
- It runs with an empty environment and no stdin, on copies of its inputs in a
  private temporary directory that is its working directory, with a time limit,
  one run at a time per tool.
- An adapter reads a fixed number of inputs of one kind, or one session
  (`Reads::Session`): then the evidence of the kind it asks for that the session
  names (its exchanges, or its scripts' sources and modules' bytes) is copied in beside it, each under
  its id. Only the session is the recorded input: it names the rest by hash. A
  session that names evidence the ledger lacks is refused before anything starts.
  Or one source tree (`Reads::Tree`): its modules are written under `src/` at their
  module paths, so the file names a tool prints are module paths, and only the tree
  is the recorded input.
  Add what a tool reads as a `Reads` case, never as a branch for one tool. A file
  is named by its id and the adapter's `named` suffix (`.js` for Wakaru, which
  names a script that is no bundle after its input).
- A tool's reported version changes whenever its output could. A wrapper of our own
  says its own version next to its library's (`reading` in `tools/fingerprint`).
  Text of ours given in the arguments, such as ast-grep's rule set
  (`tools/ast-grep/calls.yml`, an adapter's `rules`), has its hash in the version.
- Every run is confined by `ledger_os::confined`, and the runner has no other way
  to start a program. On Linux that is bubblewrap, found by `LEDGER_TOOL_BWRAP`:
  the tool sees the Nix store read-only, its directory, an empty `/tmp` of 64 MiB,
  its own `/proc` and a read-only `/dev`. No network, no home directory, no ledger
  or evidence files, no other process, and it dies with the server. A program
  outside the store cannot be started, so a tool that loads anything from the host
  (a prebuilt binary that asks for `/lib64/ld-linux-x86-64.so.2`) is patched in the
  flake. Where no confinement is written, no tool starts (`tool_unconfined`).
- Each adapter names a memory limit and an output limit. The runner reads the
  resident memory of the tool's processes every 20 ms (`ledger_os::resident`) and
  stops it above the limit (`tool_over_memory`); it keeps at most the output limit
  of what the tool prints and stops it past that (`tool_over_output`).
- Not confined: the size of files a tool writes in its own directory, memory the
  kernel holds for it outside its processes (pipes, `memfd`), which system calls
  it makes (no seccomp filter), and the CPU it uses until its time limit. `ledger-capture web` and its browser, and
  `ledger-capture proxy` and mitmproxy, are started by a person, not by the runner,
  and are not confined.
- What it prints is stored as evidence and logged as `Event::Derived`: the tool,
  the version it reported, the inputs and the output, all evidence the ledger
  holds. The same tool, version and inputs never run twice. A file stored as it
  is, such as a program or a script, is `artifact` evidence.
- A tool may also leave files under `out` in its directory. They are untrusted:
  after the run the runner reads them back and refuses all of them for a link, a
  device, a name that is not a `ModulePath` (relative, plain names, nothing that
  climbs out), or more than `MAX_WRITTEN_FILES`, `MAX_WRITTEN_FILE` or
  `MAX_WRITTEN`. What the adapter keeps is stored as `artifact` evidence, one piece
  per file, then the one record that names them; `Event::Derived` names the record.
  Kinds are checked before the first write, so a refused run records nothing.
- A WebAssembly module is read, never run: `wasm-tools print --skeleton` gives
  its `module_facts` (`ModuleFacts::from_skeleton` reads the text format, which
  quotes every name), and `wasm-decompile`'s text is the one module of a
  `source_tree`. Do not read the facts from `wasm-objdump`: it prints names as
  they are, so a name can forge a line. Code search (playbook 4), placing a
  request's call (`sent_from`, `ask about=trace`) and comparing two sessions read
  only the trees Wakaru made (`tools::recovered`): a call in JavaScript is never
  placed in a module's text.
- `<ledger>.sources/<tree id>/` holds a `source_tree`'s modules as files for agents
  to read with their own tools. It is a copy of evidence, owner-only, written whole
  once (`ledger_os::write_tree_once`) and laid out again from the evidence when it
  is gone. Nothing reads it back as evidence.

## Live captures are a person's
- Memory of a running process is read by `ledger-capture` only, for a person at a
  terminal who types the process's name. Never read a process from the server, a
  checker or a test of another process, and never give the tool a terminal it does
  not have (`script`, a pty) to get past the question.
- What the person saw travels in the capture's first line, so it is under the
  evidence's hash. A layout field named like a seen value must read as it.
- A browser session is captured by `ledger-capture web` only, for a person at a
  terminal who names the hosts with `--host`. Nothing is asked: naming them is the
  approval, and the tool says what is about to happen before it starts. Like
  `memory`, it starts nothing when nobody is at a terminal. Chromium is found by
  `LEDGER_TOOL_CHROMIUM`, gets a new profile and the cache off, is told to keep
  nothing in the person's keyring (a locked one stops every page load), and keeps the
  person's environment (a window needs their display). A request to any other host is refused before it is sent, by the
  protocol's fetch interception on every page, and no host and port but the approved
  ones resolves (`--host-resolver-rules`, one `MAP` per approved port; `EXCLUDE` would
  pass every port). The protocol holds no WebSocket for approval, so the resolver is
  what stops a socket to another host or port. The refused hosts are listed in the
  session, never fetched.
- Another client's traffic is captured by `ledger-capture proxy` only, approved and
  refused as `web` is. mitmdump is found by `LEDGER_TOOL_MITMPROXY`, runs with an empty
  environment, our addon (`tools/mitmproxy/capture.py`, compiled in) and its own
  state in a private directory, and listens on loopback unless the person names an
  address. A connection to an address no approved host has is refused in the
  addon's `server_connect`, the hook every connection mitmproxy opens passes before
  the name is looked up; the refused hosts are listed in the session. The addon only
  refuses and reports; `ledger-capture` writes the capture file and holds its limits.
- A real host's name is given at run time only. Tests serve their own site on
  loopback, and no file in the repository names a real target.
- The browser capture is also `ledger-cli`'s library, so that the server's
  whole-chain test (`ledger-mcp`'s `chain.rs`) captures a page on loopback the way
  the tool's own test does, as if a person were at a terminal. `ledger-mcp` takes it as a
  dev-dependency only; the server never links it and never starts a browser.

## One place says where a recorded call is
- `Session::place` turns a call of a recorded stack into the script parsed from its
  address, the byte its line and column name in that script's source, and the module
  of the script's tree that holds the byte, or says which of these is missing. The
  trace (`ask about=trace`) and the `sent_from` checker go through it. Never place a
  call a second way.
- A call at an address that is also a page's is not placed (`Place::InPage`): the
  browser counts an inline script's lines in the page, and the capture keeps no start.
  Placing it in the script's own source would name a wrong module.
- A `sent_from` claim is checked on sessions and the captures they recorded, and for
  a module on the script and its tree. `all_captures` gathers them in one place
  (`ledger-mcp`'s `sent_from_evidence`). Missing evidence for a module is refused
  (`script_missing`, `tree_missing`), never a refutation; a call that cannot be
  placed makes the verdict inconclusive. An empty stack is the page's own request only
  in a session that records stacks: a session whose header says `no_stacks` (the
  proxy's) is no evidence for or against, and a claim with nothing else is not
  checked. Decide it by that field, never by the tool's name. A HAR file records no stacks, so a rerun on
  one finds no evidence for it, `ask about=changes` counts it as not rerun, and
  OpenAPI states nothing about it.

## Playbooks
- A playbook is a file in `playbooks/` and one row in `ledger-mcp`'s
  `playbooks::PLAYBOOKS`: an id, a title, a function of the ledger (and the store,
  for evidence the ledger names but does not read, such as a session's scripts)
  that says whether it applies, one line saying why, and the file compiled in.
  Adding one changes nothing else.
- Write it in short, plain sentences, and say what the agent cannot do itself.

## Compile time first
- Prefer `const` items and `const fn` over values computed at run time, and
  over macros wherever a `const fn`, an associated const or a generic can say
  the same thing.
- Limits, versions and ids are named constants, never repeated literals.
- `clippy::missing_const_for_fn` is on for the whole workspace, so CI fails on
  a function that could be `const` and is not.

## OS-dependent code lives in its own crate
- Anything that differs by operating system (memory mapping, file locking,
  flush calls, process and memory limits, sandboxing) goes in a crate of its
  own, never inline in the core, the store, the checkers or the server.
- That crate is `crates/ledger-os`. It selects the system's functions at
  compile time with `#[cfg(...)]` and exposes one portable API. No run-time
  checks of the operating system.
- No other crate uses `#[cfg]` on the system, `std::os` or a crate that wraps
  system calls (memmap2 and the like). Add what you need to `ledger-os`.
- A change there must still compile for the other systems:
  `cargo clippy -p ledger-os --target x86_64-pc-windows-gnu -- -D warnings`,
  and the same for `aarch64-apple-darwin`.

## IO is never skipped
- Blocking work (SQLite, hashing, file IO, checks) never runs on the async
  executor: hand it to the blocking pool or use async IO.
- Do not put off IO, durability or concurrency work behind a `shortcut:`
  comment, even where existing code did.

## Dependencies
- Add with `cargo add -p <crate> <dep>`; never write or edit a version in a
  `Cargo.toml` by hand. Commit `Cargo.lock`.
- Do not add: sonic-rs, mimalloc, rustc-hash, smallvec, petgraph, zerocopy,
  salsa, uuid, or any UI crate.
