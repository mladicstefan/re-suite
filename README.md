# re-suite

An agent-first reverse-engineering workbench. AI agents do the analysis; a person
approves what touches a live target and reviews the findings.

Its core is a **replay ledger**. An agent cannot record a finding as free text. It
files a typed claim, the ledger re-checks the claim offline against saved evidence
(captured web traffic, scripts, memory snapshots, what a tool recovered from a
program), and the person sees one plain sentence with a status, plus the case that
contradicts it when it fails. Checks never contact the target.

## Where it stands

| | |
| :- | :- |
| **Works today** | The ledger: seventeen claim kinds, an MCP server with five verbs, an append-only log, reruns on a new build of the target. Web claims on captured traffic. Every outside tool pinned, and confined when the server runs it. |
| **Being built** | Web reverse engineering end to end, as nine playbooks (below). This comes first. |
| **Paused (TODO)** | Binaries, file formats and live memory. What exists stays and is tested: call edges through Rizin, format claims, `ledger-capture`. |
| **After web works** | The read model for a person reviewing findings, then the desktop interface. |

`ROADMAP.md` has the plan, the rules that do not change, and a checkbox for each piece.

## How it works

The agent finds things. The ledger checks them against saved recordings of the
target and remembers the answer.

<img src="docs/how-it-works.svg" alt="The target is recorded once into capture files. The agent reads them and writes a claim. The ledger tests the claim against the captures, returns a verdict, logs it, and shows the human a sentence, a status and the capture that disagrees." width="900">

1. **Record.** The target is recorded once into capture files: a web request with
   its response, or a snapshot of memory.
2. **Read.** The agent reads the captures and forms a guess about how the target works.
3. **Claim.** The agent writes the guess as a precise statement and names the
   captures to test it on.
4. **Verdict.** The ledger replays the statement on each capture. It answers
   `held on N`, or `refuted` with the capture and field that disagree.
5. **Remember.** The claim and its verdict go into a log that is never edited.
6. **Show.** The human gets one sentence per finding, its status, and the failing
   case if there is one.

The ledger knows nothing about the target and cannot come up with a claim. The
agent can, but is often wrong without noticing. A real run on six captures of
crates.io:

```
claim    200 responses to `GET crates.io/api/v1/crates/{name}` have documentation: null
verdict  refuted by capture 70f35bf33291
         "https://docs.rs/regex" is not of type "null" at /crate/documentation

claim    the same, with documentation and homepage allowed to be a string or null
verdict  held on 6 captures
```

"Held on 6" means six captures did not contradict the claim. It is not proof.

## Web playbooks

A playbook is one situation an agent meets: what to run, on what, and which claims
the work ends in. The tools are existing ones, pinned, and run on saved evidence.
Only the first playbook touches the target, and only a person can start it.

| # | Playbook | Tools | Ends in |
| :- | :- | :- | :- |
| 1 | Capture a session. A person at a terminal approves the hosts | Chromium over the DevTools Protocol; mitmproxy for clients that are not browsers | a session: exchanges in order, the script and line that started each, every script's source and every WebAssembly module's bytes |
| 2 | Fingerprint the stack: frameworks, servers, CDNs, bot walls, libraries | Wappalyzer rules on saved responses (`ledger-fingerprint`); retire.js | a `uses_technology` claim, and the choice of the next playbook. A bot wall stops the agent |
| 3 | Recover source from minified JavaScript | Wakaru; a captured source map and webcrack for obfuscated code later | readable modules as evidence, each with the bytes of the script it came from, laid out as files |
| 4 | Find the API in the code | ast-grep | endpoints the scripts name that no capture shows |
| 5 | Map the API from traffic | the ledger; openapi-spec-validator checks the export in a test | schema, status and header claims on endpoints scoped by media type and body field; an OpenAPI export of what holds |
| 6 | Trace a request to the code that sends it | the session's stacks, then the tree from playbook 3 | `sent_from` claims on where an endpoint's requests start; a signing key as secret evidence and a `request_signature` claim |
| 7 | Sessions and login | the ordered session | flow claims: this token came from that response |
| 8 | GraphQL, WebSocket, WebAssembly | captures; graphql-parser; wabt, wasm-tools | operation and frame claims; for GraphQL (8a), each operation's type and root fields, with its variables and response; for WebAssembly (8c), a module's imports and exports as `module_interface` claims, and its code made readable |
| 9 | Compare two versions | a second session | what holds, moved or failed; which modules changed |

Each playbook is a file in `playbooks/web/`. An agent asks the server which ones apply
to what its ledger holds (`ask about=playbooks`) and gets the text of one by its id.
Playbooks 1 to 7, the GraphQL (`8a`) and WebSocket (`8b`) parts of the eighth, and the ninth are written so far.

Three rules hold in every playbook. Static analysis comes first, and a new capture
is asked for only when saved evidence cannot answer. Recovered code and names are
the agent's reading until a claim about them holds. A tool's output is stored as
evidence, with the tool, its version and its inputs on record.

Most of this is not built yet. What is: the ledger, the web claim kinds, the pinned
tools, the runner that stores a tool's output as evidence, playbook 1 without a
real capture yet (`ledger-capture web` and `proxy`, and `session` evidence), playbook 2 without
retire.js (the Wappalyzer rules on a session, `technology_facts`, `uses_technology`),
playbook 3 without source maps (Wakaru on a captured script, `source_tree`, the
modules as files), playbook 4 (ast-grep's fixed rule set on a source tree,
`code_facts`, `names_endpoint`, and the addresses the code names that no capture
shows), playbook 5 (endpoints scoped by media type and body field, `ask
about=uncovered`, and `ledger-cli --openapi`), the WebSocket part of playbook 8
(each socket a page opened, with its messages, as `socket` evidence; `message_schema`;
a socket summed up by `ask`), the WebAssembly part of playbook 8 (each module
a page compiles, or a proxy sees served as WebAssembly, kept in its session;
wasm-tools' `module_facts`, `module_interface`, and wasm-decompile's text as a file),
playbook 9 (`ask about=changes` between two sessions,
with the held claims rerun on the newer), playbook 6 (the trace of a captured request
to the module of recovered code that sent it, `ask about=trace`, and the claim that an
endpoint's requests are sent from there, `sent_from`), playbook 7 (`flows_from`, and `ask
about=flows` for where a request's token, cookie or CSRF value came from earlier in
its session), the GraphQL part of playbook 8 (a row per operation, sent by
POST or GET or as a persisted query, and `graphql_operation`), and the server's list of
the playbooks that apply. What each tool did on
a real minified bundle is in `docs/trials/web-tools.md`.

## Claim kinds

A claim is one of twenty typed statements. Each has an admission rule, a sentence, and a
checker that replays it on saved evidence.

| Kind | Says | Checked on |
| :- | :- | :- |
| `memory_layout` | a type is N bytes, with typed fields at fixed offsets | snapshots |
| `record_array` | a count is followed by that many fixed-size records | snapshots |
| `field_relation` | one integer equals a length or a sum taken from the rest | snapshots |
| `tagged_records` | a run of (size, tag, value) records | snapshots |
| `string_table` | a region holds a stated number of NUL-terminated strings | snapshots |
| `format` | every file parses under a Kaitai Struct description, which can place fields at offsets that counts decide | snapshots |
| `request_signature` | requests carry a MAC of stated parts, under a key kept as secret evidence | HTTP exchanges |
| `request_header` | requests carry a header whose value matches a schema | HTTP exchanges |
| `request_body_schema` | request bodies match a JSON Schema | HTTP exchanges |
| `response_schema` | responses with one status match a JSON Schema | HTTP exchanges |
| `response_header` | responses with one status carry a header whose value matches a schema | HTTP exchanges |
| `status_set` | an endpoint only answers with the listed statuses | HTTP exchanges |
| `call_edge` | one function calls another directly, within the code a tool recovered | what Rizin recovers from a program |
| `uses_technology` | the Wappalyzer rules read a technology, and a version if one is given, in a host's saved responses | what the rules read in a session |
| `names_endpoint` | a pattern search finds a call to an endpoint in the code recovered from a script | what ast-grep finds in a source tree, with the session that loaded the script |
| `message_schema` | the text messages one way on a WebSocket, or one kind of them picked by a field, match a JSON Schema | sockets of a session |
| `sent_from` | every recorded request to an endpoint had a call on its stack in a script, and in a module of its recovered code and a function of a name where those are given | sessions and the captures they recorded; for a module, the script and its source tree |
| `flows_from` | the value requests to an endpoint send at a place (`header:Authorization`, `cookie:sid`, `query:token`, `body:/a`) holds what the newest earlier response of another endpoint gave at a place in it; only values of 8 bytes or more count | sessions and the exchanges they name, in the order sent |
| `graphql_operation` | requests that name a GraphQL operation carry a document in which it is a query, mutation or subscription selecting exactly the listed root fields | HTTP exchanges that name the operation and carry a document |
| `module_interface` | a WebAssembly module imports or exports a thing of a name and kind, with a signature if one is given | what wasm-tools reads in the module, with the session that loaded it |

Toolchain: Rust 1.100.0 (pinned in `rust-toolchain.toml`), edition 2024, resolver 3.

## What has been measured

Each trial is a write-up with its numbers, its method and what it found wrong.

| Trial | Result |
| :- | :- |
| [Half-Life saves](docs/trials/half-life-saves.md) | 20 of 21 deliberately wrong claims caught |
| [Web traffic](docs/trials/web-api.md) | 19 of 19 caught |
| [Real websites](docs/trials/real-sites.md) | 14 of 15 caught; the one that held is true of the captures |
| [A staging site](docs/trials/staging-site.md) | 8 of 8 caught; the browser's cache had dropped a header from the capture |
| [A binary](docs/trials/crash-handler.md) | 3 of 3 caught |
| [With and without the ledger](docs/trials/ledger-loop.md) | no difference when the ledger holds only what the agent has read; 60 of 298 claims that held on 40 files failed on 6,554 held out |
| [Format claims](docs/trials/format-claims.md) | 10 of 10 caught; the ledger's count of contradicting files equals a count by hand |
| [Version reruns](docs/trials/version-rerun.md) | holds, moved and failed on a simulated pair of builds |
| [Rizin's recovery and lifting](docs/trials/rzil-coverage.md) | 96% to 98% of instructions lifted, 55% to 80% of functions in full |
| [The web tools](docs/trials/web-tools.md) | Wakaru split a 640 KB minified bundle into 105 modules in 2.5 s |

## Crates

| Crate | Purpose |
| :- | :- |
| `ledger-core` | Pure, synchronous model: claim kinds (one serde-tagged enum), content-hash IDs, `admit` → `WellFormed<Claim>`, events, verdicts, status derived from verdicts and premises. A verdict counts only while its checker is at the version the log last listed. A stored claim that today's admission rules refuse loads as withdrawn, so tightening a rule never makes a ledger unreadable. A `derived` event records each run of an outside tool: the tool, the version it reported, the evidence it read and the evidence it made. The ledger answers which run made a piece of evidence, and whether a run was made already. A `session` record keeps one browser session: the hosts the person approved and the ones that were blocked, every exchange in the order it was sent with the page it was for and the stack of script calls that sent it, every script the pages parsed with its source map's address, and every WebAssembly module they compiled with its address. The exchanges, the scripts' sources, the sockets and the modules' bytes are evidence of their own, which the record names by id; it holds no clock time, so the same capture always has the same id, and a session from before sockets or modules keeps its id. A `socket` holds one WebSocket: its address, the page that opened it, when it started to open, and its messages in order, each with its time, its direction and its payload, text or base64, with how many the capture dropped past its limits. `technology_facts` hold what a rule set read in one session's responses: by host, each technology with the versions read, its categories and a few of the exchanges it was read in. A `source_tree` holds the modules a tool recovered from one script: the tool, the script, the bundle format and whether the split followed the bundler's module table or a heuristic, and for each module a checked relative path, the id of its text (`artifact` evidence of its own) and the byte ranges of the script it came from. It says which module holds a given byte of the script, and a stack frame's line and column turn into that byte as the browser counts them. One pure function places a recorded call: in the one script the session parsed from its address, at the byte its line and column name in that script's source, in the module of the script's tree that holds the byte; or it says which of these is missing: no script from that address, an address that is also a page's (the browser counts an inline script's lines in the page, and the session does not keep where the script starts), several scripts from it, a line and column outside the source, no tree, or a byte the tree left out of every module. `code_facts` hold the calls a pattern search found in one source tree that name an address: for each, the module, line and column, the rule, the method when the call states it, the address as written and, when the code writes out where it goes, as a template with `{}` for each part it computes. A `const` at the top of a module is read as its text unless the module binds its name again. The facts keep at most 1,000 calls and say how many were found. `module_facts` hold what a tool read in one WebAssembly module: each import with the two names it is asked for by, each export, the kind (`func`, `table`, `memory`, `global`, `tag`) and signature of each, every memory's limits and the names of the custom sections. They are read from what `wasm-tools print --skeleton` prints, the text format with every body left out and every name quoted; a name that holds a quote, a dot or a line break reads as it is. A pure function says which of the addresses no captured request shows: by path template, by host where the code names one (a path that starts with `/` has none and matches any host), by method where the code states one; any other relative address is read against the script's own address. Another groups captured exchanges by method, host, path template and the operation the request names, where a segment that is plainly an identifier (digits, a UUID, 16 or more hex digits with a digit among them) becomes `{id}`, `{id2}` and so on, with the statuses and media types seen. The operation is written as an endpoint selects it: a GraphQL operation named in a JSON body (`body.operationName=GetCart`) or in a GET's query string (`?operationName=Search`), a JSON-RPC method, or the hash of a persisted query that names none. |
| `ledger-os` | Everything that differs by operating system, chosen at compile time behind one portable API: memory-mapped files, writing a file, or a directory of files, so that it is whole and on the disk before it is named, copying a file in under the name of its bytes, owner-only files and directories, a private temporary directory for a child process, a lock file, absolute paths other programs accept, the SQLite settings that make a commit durable, reading the memory of a running process, the confinement an outside tool runs in (bubblewrap: the Nix store read-only, its own directory, a small empty `/tmp`, no network and no other file or process of the host), and the resident memory of a process and everything under it (these three Linux only so far; elsewhere they say so, and the server then starts no tool). Checked for Linux, Windows and macOS. |
| `ledger-store` | SQLite in WAL mode. One writer thread behind a bounded flume queue commits everything queued as one transaction, then publishes an immutable snapshot (state plus sequence number) that readers take without touching the writer. Append-only `events` table, `evidence` table indexing files named by content hash in `<ledger>.evidence/`, versioned schema; the index holds each capture's request line, status, response media type and the operation it names, written as an endpoint selects it; the migration that added the last two, and the one that began reading the operation from a GET's query string and a persisted query's hash, each read every capture again. State is rebuilt by replaying events through ledger-core. One store holds a lock on a ledger file at a time; reading it needs none. Evidence files are copied in, never mapped from where an agent points, and the same bytes cannot be stored as two kinds. Recovered source is laid out for agents in `<ledger>.sources/`, a copy of evidence. |
| `ledger-checkers` | Offline checkers behind one `Checker` trait, each with an id and a version: memory layout over snapshots (typed fields: fixed bytes, integer and float ranges, value sets, pointers, text, zero padding), signature replay and JSON Schema over captured HTTP exchanges (request line, status, headers, text or base64 bodies; an endpoint is `METHOD [host]/path` with optional query conditions, then after a space an optional scope: `type=text/html` for the response's media type, `body.name=value` for a string field of a JSON request body, with `.` between the names of nested fields; a capture of another endpoint, outside the scope or of another status is refused, and `is_about` is the one place that decides it), technology claims over `technology_facts` (refuted with what the rules read on the host; facts from a session the host did not answer in cannot check one), `names_endpoint` over `code_facts` with the session that loaded the script (refuted with the nearest addresses the code does name; inconclusive when the code names the path but not a method or host the claim states; facts of another script cannot check one), `module_interface` over `module_facts` with the session that loaded the module (refuted with what the module has under that name, or the nearest names it has; facts of another module cannot check one; a signature is compared without the spaces around its punctuation), `sent_from` over the stacks sessions recorded for the endpoint's requests (any call on a stack counts, not only the innermost; a module is decided by `Session::place` on the script's source and the tree recovered from it, each placement made once per position; refuted by the first request with no such call, naming the capture and its innermost calls, or saying the page itself sent it when the stack is empty; inconclusive when a call in the script cannot be placed; a capture no given session recorded, or a session that recorded none given, cannot check one, and a module claim without the script or its tree is refused as missing that evidence), `flows_from` over sessions and the exchanges they name, each session walked in the order it sent (refuted by the first request whose value the newest earlier source response did not give, with the ids of both captures and the lengths of the values, never a value; a held verdict counts the requests that sent no value at the place), `graphql_operation` over the captures that name the operation in `operationName` and carry a document, in a JSON body or a GET's query string (parsed with graphql-parser, at most 256 KiB and 50 nested brackets; a persisted query carries no document and is not about the claim; refuted with the type or root fields the document gives, or with the operations it holds), and a reader that walks a Kaitai Struct description over a file without generating code, compared in a test with the Kaitai compiler's own parser. A check has a time limit and parsed evidence a size limit; exceeding either never yields "held". |
| `ledger-mcp` | MCP server over stdio with five tools: `propose`, `ask`, `explain`, `add_evidence`, `retract`. Input schemas come from ledger-core types via schemars. A check that was already made on the same claim, evidence and checker version is not run again. Two identical checks arriving together share one run. A claim that says less than an earlier refuted one is marked as weaker, with what it gave up. `add_evidence` takes single captures, a whole HAR file, a capture file of a browser session (stored as its exchanges, its scripts' sources and its WebAssembly modules as `artifact`, its sockets as `socket`, and the `session` record that names them; a file that is not a capture records nothing, and a socket is taken only inside its session), a file as it is (`artifact`), or a tool and the ids of the evidence it reads. Outside programs are started in one place, the `runner` module, from a table with one entry per tool. A program is found only by the absolute path in its `LEDGER_TOOL_<ID>` variable, which the flake's shell sets, never on PATH. It runs with an empty environment and no input, on copies of its inputs in a private temporary directory that is also its working directory, with a time limit and one run at a time per tool. Every run is confined (`ledger_os::confined`, bubblewrap found by `LEDGER_TOOL_BWRAP`): the tool sees the Nix store read-only and its own directory, reaches no network and no other file of the host, and dies with the server. Each adapter names a memory limit, held by reading the resident memory of the tool's processes every 20 ms, and an output limit, past which nothing more is read; a run past either is stopped and rejected (`tool_over_memory`, `tool_over_output`), and on a system with no confinement written no tool starts (`tool_unconfined`). Not confined: the size of what a tool writes in its own directory, kernel memory outside its processes, and system calls, which no filter narrows yet. What it prints is stored as evidence and the run is logged, so the same tool at the same version on the same inputs runs once. A program given as `binary_facts` is stored as `artifact` evidence and Rizin reads it, in its own sandbox; the program is never run. An adapter reads a fixed number of inputs of one kind, or one session with the evidence it names written beside it under each id; only the session is recorded as the input, since it names the rest by hash, and a session that names evidence the ledger lacks is refused before anything starts. `fingerprint` runs the Wappalyzer rules (`ledger-fingerprint`) on a session's responses; the reply gives one line per host, and a line that tells the agent to stop and tell the person when the rules read a security service that can be a bot wall. A tool can also leave files in an `out` directory: the runner reads them back within limits on their number and size, refuses links, devices and names that climb out, stores each kept file as `artifact` evidence and then one record that names them, and a refused run records nothing. `wakaru` splits one script into modules (`--unpack=auto`, with its provenance of byte ranges) and stores them with a `source_tree`; the reply lays the modules out as files under `<ledger>.sources/<tree id>/`, owner-only and written whole once, and gives the directory, the module count and the largest modules. A script that is no bundle comes back as one module. `ast-grep` runs the rule set in `tools/ast-grep/calls.yml`, compiled into the server, on one source tree, whose modules are written into the run's directory at their paths; the hash of the rules is part of its version, so a change to them is a new run. It stores `code_facts`, and the reply counts the calls and addresses and lists the addresses that no request of the sessions that loaded the script shows, with where each is in the code. `wasm-tools` reads one WebAssembly module (`print --skeleton`) and stores `module_facts`; the reply gives the counts, the custom sections and each import and export with its signature, up to 50 of each. `wasm-decompile` makes the module readable, much like C, and stores the text as the one module of a `source_tree`, laid out as a file as Wakaru's modules are; code search, tracing a request and comparing two sessions read only Wakaru's trees. Both read the module, never run it, confined like every tool; a truncated module or one past wasm-tools' own limits is refused (`tool_failed`), one that prints past the limit is stopped (`tool_over_output`). `explain` says which run made a claim's evidence. At start the server writes its checkers and their versions to the log, then replays in the background every check an older checker version made, on the evidence that check read, so a fixed checker does not leave its claims unchecked. `ask` can list the captures of an endpoint, the captured endpoints no claim covers (`about=uncovered`: grouped by method, host, path template and operation, one row for each operation an address's requests name, uncovered first and most captures first, a row covered when a claim that is neither refuted nor withdrawn is about one of its captures), the sessions the ledger holds (`about=evidence` with no subject: in the order they were imported, each with its tool, its counts and its approved hosts), a session's scripts and WebAssembly modules (size, address without its query, for a script its source map and the tree recovered from it, for a module its facts and its text), which code sent an endpoint's or one capture's requests (`about=trace`: each distinct stack the sessions recorded once, with its number of requests, most first; each call on a line of its own with its function, its script's address without the query, line and column, the module of the script's tree that holds it and the file to read, named by the tree's short id and the module's path, with each tree's directory given once above the stacks, and 40 characters of the script there; or what is missing and the call that adds it, and the captures no session names; an endpoint's trace shows a stack's 8 innermost calls and names one of its captures for the rest, and one capture's trace shows 32 calls of a stack, all that a browser capture keeps, and pages a longer one), where each value of 8 bytes or more that a request sends first appeared earlier in its session (`about=flows`: the place, the length and the capture, a response before a request, and a `flows_from` claim to propose; never a value), and the playbooks that apply to what the ledger holds, with the text of each. `ask about=changes` with two session ids, the older first, says what changed from one to the other: the endpoints only one shows or both show with other statuses or media types; the scripts unchanged, moved (the same text at a new address), changed, removed and added; for a changed script whose two versions both have a tree, its modules unchanged, changed, removed and added, matched by text first and by path after, with the trees' directories; the sockets only one session opened, by address without the query; and the technologies the rules read at another version. The same reply replays the held claims about captures on the newer session's captures alone, as `--rerun-har` does, and says of each whether it still holds, which capture refutes it, which renamed endpoint it holds for, or that the newer session has no capture of it; like every rerun it records nothing, so no claim's status changes. Held claims about other evidence, `message_schema` on socket messages and `sent_from` on call stacks among them, are counted and not rerun. Responses are short, paged by key, use short ids and start with the sequence number they were computed at; rejections carry a stable code and a next step. The only crate with tokio; blocking work runs off the executor. |
| `ledger-cli` | `ledger-cli <file>` prints every claim with its status. With `--openapi <out>` it writes the held claims about web traffic as an OpenAPI 3.1 document: paths and methods from their endpoints, placeholders as path parameters, response schemas by status and media type, statuses, headers and request bodies, and a host as an operation's server with the scheme as a variable. Each statement carries `x-ledger` with the claim's id, the captures it held on and its sentence. A claim that does not hold, or that OpenAPI cannot scope as it is scoped (query conditions; a media type on anything but a response schema; a body field on anything but a request body schema, which becomes a JSON Schema `if`, nested for a field inside objects), and every `graphql_operation`, is left out, and the description counts each reason and says that held is not proof. The same ledger gives the same bytes; a test runs openapi-spec-validator on the export. With `--rerun-har` or `--rerun-snapshots` it re-checks the held claims against the captures of a new build and reports what holds, moved, failed or has no evidence, without recording anything. "Moved" is a suggestion: the claim holds at shifted offsets or under a renamed endpoint. A second program, `ledger-capture`, takes the captures only a person may take. `ledger-capture memory` reads memory from a running process and writes it with what the person saw on screen at that moment (`--seen hp=73`), as a file the server takes as `live_snapshot` evidence; a layout claim that names a seen value must then read as that value. `ledger-capture web --host <host>... <out> <address>...` starts Chromium, not confined by the runner, from the absolute path in `LEDGER_TOOL_CHROMIUM`, with a new profile and the cache off, and drives it over the DevTools Protocol. A request to a host the person did not name is refused before it is sent and the host is listed as blocked; no other host, nor another port of an approved one, even resolves, and that is what stops a WebSocket, which the protocol cannot hold for approval. It records the stack of script calls that sent each request, the source of every script, the bytes of every WebAssembly module once, and each WebSocket on an approved host with its messages in order, text as it is and binary as base64, up to 100,000 messages, 1 MiB a message and 16 MiB a socket, counting what it drops; it writes a capture file for `session` evidence. Without `--headed` each address loads until the page settles; with it the person uses the browser and closes it to finish. `ledger-capture proxy --host <host>... [--listen <address>] [--state <dir>] <out>` starts mitmproxy, not confined by the runner, from the absolute path in `LEDGER_TOOL_MITMPROXY`, with an empty environment and its state in a private directory, listening on loopback unless the person names an address, for a client that is not a browser page. Its addon (`tools/mitmproxy/capture.py`, compiled in) refuses a connection to any address of a host the person did not name before mitmproxy looks the name up, and the host is listed as blocked; it reports each exchange, and `ledger-capture` writes the capture file within its limits, with a script for each JavaScript response, a WebAssembly module for each response served as `application/wasm` (fetched, which a proxy cannot tell from compiled), no stacks and no WebSocket messages. The person makes mitmproxy's certificate authority trusted on the client; nothing on their computer trusts it. Ctrl-C ends the capture. All three run only for a person at a terminal, and nothing is read or sent without one: `memory` asks them to type the process's name, and `web` and `proxy` take the hosts named with `--host` as approved and say what is about to happen. The checks and the browser and proxy captures are also a library, so that a test of the server can capture a page on loopback the way the tool does, standing in for the person as the tool's own test does; the server takes it as a dev-dependency only and never links it. |
| `ledger-bench` | `cargo run --release -p ledger-bench` reproduces the baseline table in ROADMAP.md and exits non-zero if a budget is broken. |

## Resolved dependency versions

From `cargo tree -p <crate> --depth 1`:

| Crate | Dependencies | Dev-dependencies |
| :- | :- | :- |
| `ledger-core` | base64 0.23.1, blake3 1.8.7, hex 0.4.3, schemars 1.2.3, serde 1.0.229, serde_json 1.0.154, thiserror 2.0.21 | insta 1.49.0, pretty_assertions 1.4.1, proptest 1.12.0 |
| `ledger-os` | memmap2 0.9.12, tempfile 3.27.0 | |
| `ledger-store` | flume 0.12.0, jiff 1.0.3, ledger-core (path), ledger-os (path), rusqlite 0.43.0 (bundled), serde_json 1.0.154, thiserror 2.0.21, tracing 0.1.44 | proptest 1.12.0, tempfile 3.27.0 |
| `ledger-checkers` | base64 0.23.1, hex 0.4.3, hmac 0.13.0, jsonschema 0.63.1 (no default features), ledger-core (path), md-5 0.11.0, rayon 1.12.0, serde 1.0.229 (derive), serde_json 1.0.154, sha1 0.11.0, sha2 0.11.2, thiserror 2.0.21, tracing 0.1.44 | tempfile 3.27.0 |
| `ledger-mcp` | anyhow 1.0.105, ledger-checkers (path), ledger-core (path), ledger-os (path), ledger-store (path), rmcp 3.11.0 (server, macros, transport-io), schemars 1.2.3, tokio 1.54.1 (rt, macros, io-std, process, time, sync), tracing 0.1.44, tracing-subscriber 0.3.23 | insta 1.49.0, ledger-cli (path), tempfile 3.27.0 |
| `ledger-cli` | anyhow 1.0.105, clap 4.6.10, ledger-checkers (path), ledger-core (path), ledger-os (path), ledger-store (path), serde 1.0.229 (derive), serde_json 1.0.154, tungstenite 0.30.0 | insta 1.49.0, tempfile 3.27.0 |
| `ledger-bench` | ledger-checkers (path), ledger-core (path), ledger-store (path), rusqlite 0.43.0 (bundled) | tempfile 3.27.0 |

## Running

The only thing to install is [Nix](https://nixos.org/download) with flakes turned on. `flake.nix` and
`flake.lock` pin every tool: the Rust toolchain, the cargo tools CI uses, bubblewrap, which confines every tool the server starts, Rizin, the Kaitai Struct compiler,
gdb, uv, llvm, Node and Chromium, and the web tools: Wakaru, webcrack and retire.js (versions in
`tools/js/package-lock.json`), ast-grep, mitmproxy, prettier, wabt, wasm-tools, and `ledger-fingerprint`, the
Wappalyzer rule set on saved responses (`tools/fingerprint`), and openapi-spec-validator, which a test runs on the OpenAPI export. `uv.lock` pins the Python packages. Linux only so far.

```bash
nix develop                            # a shell with all of the tools; the commands below run inside it
cargo run -p ledger-mcp -- ledger.db   # MCP server on stdio
cargo run -p ledger-cli -- ledger.db   # list claims with status
cargo run -p ledger-cli -- ledger.db --openapi api.json   # what holds about web traffic, as OpenAPI 3.1
cargo run -p ledger-cli --bin ledger-capture -- memory --pid 1234 --address 0x7ffd1000 --len 64 --seen hp=73 player.capture   # a live capture; asks you to confirm
cargo run -p ledger-cli --bin ledger-capture -- web --host shop.example shop.session https://shop.example/   # a browser session; asks you to confirm
cargo run -p ledger-cli --bin ledger-capture -- proxy --host api.example app.session   # another client's traffic through mitmproxy, until Ctrl-C; asks you to confirm
uv run --locked docs/trials/lifter-compare.py <program>   # a trial script, with its Python packages
scripts/ci.sh                          # enters the shell itself: fmt, clippy (ledger-os also for Windows and macOS), nextest, doctests, deny, machete, uv lock
```
