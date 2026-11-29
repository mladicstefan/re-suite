# re-suite: replay ledger

Backend of an agent-first reverse-engineering workbench (binaries, web APIs,
games, firmware, network captures). AI agents do the analysis; a human verifies
and steers. The core is a replay ledger: every finding is filed as a typed,
machine-checkable claim, re-checked offline against saved evidence (memory
snapshots, captured requests), and shown to the human as a plain sentence with a
status and a counterexample when it fails. Nothing is ever sent to a live
target; all checks replay captures.

## Crate map
- `crates/ledger-core`: pure sync model (claims, `admit`, events, verdicts, derived status, which tool run made which evidence, the `session`, `source_tree` and `module_facts` records, a session's sockets with their messages, captured traffic grouped by endpoint and the operation it names, what changed between two sessions, places in a request or a response and where a request's values first appeared in its session (`flow`)). No IO.
- `crates/ledger-os`: everything that differs by operating system, picked at compile time, including the confinement every outside tool runs in (bubblewrap on Linux; elsewhere no tool starts). No other crate uses `#[cfg]` on the system or `std::os`.
- `crates/ledger-store`: SQLite WAL, single writer thread with group commit, published snapshots, append-only events, evidence files by hash.
- `crates/ledger-checkers`: offline checkers behind the `Checker` trait, and `rerun`, which replays held claims on a new build's captures and records nothing. GraphQL documents are parsed with graphql-parser, within the limits the `ledger-rules` skill gives.
- `crates/ledger-mcp`: stdio MCP server (propose, ask, explain, add_evidence, retract). Only crate with tokio.
  Its `runner` module is the one place that starts outside programs, each found by the absolute path in `LEDGER_TOOL_<ID>`,
  confined by `ledger_os::confined`, and stopped past its adapter's time, memory or output limit.
  An adapter reads inputs of one kind, or one session with the evidence it names written beside it (`fingerprint`).
  A tool may leave files under `out`; each kept file becomes `artifact` evidence and one record names them (`wakaru`).
  A `source_tree`'s modules are laid out for agents to read under `<ledger>.sources/<tree id>/`.
  A WebAssembly module is read, never run: `wasm-tools` gives its `module_facts`, `wasm-decompile` its text as a `source_tree`.
  `ask about=trace` places each call a session recorded in a module of its script's tree (`Session::place`).
- `crates/ledger-cli`: prints claims with status from a ledger file, and writes what holds as OpenAPI (`--openapi`). `ledger-capture` takes what only a person may capture: `memory` of a running process, a `web` session in Chromium, another client's traffic through mitmproxy (`proxy`). Its second binary, `ledger-capture`, is how a person takes a live capture.
  The `web` capture is also its library, for ledger-mcp's whole-chain test (`chain.rs`), and `proxy` sits beside it there; the server never links it.
- `playbooks/`: what an agent does in each situation, one file each. `ask about=playbooks` serves the ones that apply, from the table in `crates/ledger-mcp/src/playbooks.rs`.
- `crates/ledger-bench`: `cargo run --release -p ledger-bench` checks the ROADMAP.md budgets.
- `tools/`: what of ours the outside tools run: `ast-grep/calls.yml` (the code-search
  rules, compiled into ledger-mcp; a change to them is a new tool version),
  `fingerprint` (the Wappalyzer wrapper), `js` (the npm lockfile) and
  `mitmproxy/capture.py` (the addon `ledger-capture proxy` runs, compiled into it).
- `playbooks/web/`: one file per playbook, each a row in ledger-mcp's `playbooks.rs`.

## Checks
- Tools: `flake.nix` pins every outside tool (Rust, cargo tools, bubblewrap, Rizin, Kaitai compiler, gdb, uv, llvm, Node, Chromium).
  Run anything that needs one with `nix develop -c <command>`. Never install a tool on the machine; add it to the flake.
  npm tools are pinned in `tools/js`: add one with `npm install --package-lock-only --save-exact --ignore-scripts <name>` there.
  `tools/fingerprint` is a Go wrapper; after changing its dependencies, refresh `vendorHash` in the flake.
  Bump its `reading` constant whenever what it reads or prints changes: the ledger reuses a run at the same version.
- Full CI: `scripts/ci.sh` (fmt, clippy -D warnings, clippy of ledger-os for Windows and macOS, nextest, doctests, cargo deny, cargo machete, uv lock check).
  It enters the flake's shell itself. Tests that start a confined tool need the flake's variables
  (`LEDGER_TOOL_*`, `LEDGER_TEST_SH`), so run cargo inside `nix develop` too.
- Hooks in `.claude/settings.json` run `cargo check -p <crate>` after `.rs` edits and
  `scripts/ci.sh` before `git commit`; they also guard protected config, hand-written
  versions and uncommented `#[allow]`.
- Python (trial scripts, pypcode, kaitaistruct, Z3): `uv run --locked <script>`. Packages and the Python version
  are pinned in `pyproject.toml`, `.python-version` and `uv.lock`; uv downloads both into `.venv`. Add a package
  with `uv add` only, never with pip or the system's package manager.
- New insta snapshots: `INSTA_UPDATE=always cargo test -p ledger-core`, then review the `.snap` diff.

## Rules
Read the `ledger-rules` skill (`.claude/skills/ledger-rules/SKILL.md`) before
changing any crate. Add dependencies with `cargo add` only.
