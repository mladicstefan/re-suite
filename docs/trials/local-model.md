# Trial 9: a local model takes one real capture through the playbooks

29 November 2026. The Phase 2 trial: an agent that is given only the
ledger server and one approved capture of a real site. The site is the
owner's own. Its address was given at run time and is written nowhere in
this repository; the captures and the run's log are not kept here
either, because they echo full addresses.

## Setup

- **Captures:** the owner took both with `ledger-capture web`, one page
  load each in headless Chromium, the second after the first.
  Each holds 24 exchanges over 19 endpoints, 15 scripts and one
  WebAssembly module. One third-party host the page asked for was not
  approved, so nothing was sent to it.
- **The site:** one server-rendered page with script chunks from a
  bundler, a 3D scene (a model file, a lighting file, a mesh decoder in
  WebAssembly) and a contact form that the capture did not submit. No
  JSON API is called on a page load. Nothing in it signs in, speaks
  GraphQL or opens a socket.
- **Agent:** a 120-billion-parameter open model (Qwen, mixture of
  experts, 3-bit weights) on the owner's workstation, behind an
  OpenAI-style endpoint. `local-agent.py` is the loop: the model gets
  the ledger's five tools as the server lists them, and two that only
  read the recovered source files. It has no shell and no network.
- **Steps:** `local-agent.drive.py` starts the model once per playbook
  that `ask about=playbooks` lists, with `local-agent.task.md` and the
  two or three sentences the model wrote after each earlier step. It
  carries nothing else from step to step. Then one step files a wrong
  variant of every held claim, and two more add the second capture and
  compare.
- **Ledger:** the release `ledger-mcp`, with every outside tool from
  the flake.

Ten steps, 241 tool calls, 118 model turns. Twelve calls were rejected,
each with a `Next:` line.

## What held

| Playbook | Held | What |
| --- | --- | --- |
| 2, fingerprint | 4 | Four technologies the rules read from the responses |
| 3, recover source | none to file | 15 scripts became 15 source trees; a tree is evidence, not a claim |
| 4, API in the code | 1 | A `POST` the contact form's code names and the capture never shows |
| 5, map the API | 23 | The statuses of all 19 endpoints; three response headers and one request header of the page |
| 6, trace a request | 3 | The module, and for one the function, behind the two scene files and one script chunk |
| 8c, WebAssembly | 9 | Every export of the mesh decoder, with its signature |
| 9, compare | a report | See metric 3 |

40 claims held. Playbooks 7, 8a and 8b were never listed: the capture
has nothing for them to read.

The export, `ledger-cli --openapi`, wrote 19 operations and 22
statements and left 31 held or refuted claims out, saying why. The
pinned validator accepts it.

I counted the statuses of every endpoint and the page's headers in the
capture file by hand. They agree with the 23 held claims about HTTP
exchanges.

## What was caught

- **30 wrong variants, each with one thing changed:** another status
  (18), a header that is not sent or a value it does not have (3), a
  technology or version the rules did not read (2), an address the code
  does not name (1), a module or function that is not on the stack (3),
  an export's name or signature (3). All 30 were refuted, each with the
  capture or the fact that contradicts it.
- **Two mistakes of the model's own.** "The page's data responses are
  JSON" was refuted by 2 of 2 captures: they are a line format. "The
  code names a `POST` to the mail service" was refuted: that address is
  built from a variable, and the pattern search reads only addresses
  written out. The model dropped the first and reported the second in
  words.

## Metrics

1. **Deliberately wrong claims caught: 30 of 30 that were checked.**
   Seven more wrong variants never got a verdict: six were sent with
   evidence the claim is not about or an id the ledger does not hold,
   and one with none, so they stayed unchecked. None held. One variant the model meant as wrong (another
   header) is true of the captures, and held.
2. **Attempts per accepted claim: 43 proposals for 39 accepted claims
   (1.10)**, about 840 tokens of ledger traffic and 1,400 tokens
   written by the model per accepted claim. Reading the recovered
   source added half as much traffic again.
3. **Claims that passed and later failed: 0 of 23.** On the second
   capture `ask about=changes` reported 19 endpoints alike, 15 scripts
   unchanged, no technology at another version, and all 23 held claims
   about HTTP exchanges still holding. A count by hand of the second
   file agrees. The site had not changed between the captures, so
   "moved" and "failed" were not exercised here; trial 4 stages those.

## Reruns

The same two captures and the same model, run twice more with
`local-agent.drive.py`: once after the first five fixes
below, and once on 30 November after the rest.

| | Trial 9 | Rerun | Second rerun |
| --- | --- | --- | --- |
| Steps, tool calls, model turns | 10, 241, 118 | 9, 208, 107 | 10, 217, 118 |
| Calls rejected, each with a `Next:` line | 12 | 5 | 8 |
| Claims held after the playbooks | 40 | 38 | 40 |
| Wrong variants refuted, of those checked | 30 of 30 | 38 of 38 | 33 of 33 |
| Wrong variants left without a verdict | 7 | 0 | 0 |
| Proposals per accepted claim | 1.10 | 1.05 | 1.03 |
| Held claims that failed on the second capture | 0 of 23 | 0 of 28 | 0 of 23 |
| Export: operations, statements | 19, 22 | 19, 25 | 19, 23 |

- **The rerun filed no WebAssembly claim.** The playbook was not listed
  once the module's facts were in the ledger, so no step worked on it.
  In the second rerun it was listed and nine exports held.
- **The second rerun left seven held claims without a wrong variant.**
  The step reached its 60 calls with 38 claims to cover and said so in
  its report. Its limit is now 90; that has not been run.
- **Two variants the model meant as wrong were weaker, not wrong:** a
  status set with one status more. One held and one, sent with no
  evidence, stayed unchecked.
- **Four variants were first sent on too little evidence** (facts
  without their session, a capture without its script's tree). Each
  rejection named what to send, and each was refuted on the next call.

## Findings

- **Fixed: `all_captures` dropped the evidence named with it.** A claim
  read from a tool's facts has no capture about it. The model sent its
  first WebAssembly claim with `all_captures=true` and the facts and
  session ids; the ledger filed it unchecked and said no capture was
  about it. Now the named evidence is used for a claim of a kind no
  capture is ever about. A claim about an endpoint that no capture
  shows is still filed unchecked.
- **Fixed: a ledger could not list its sessions.** A step that starts
  with nothing but the ledger had no way to find a session's id.
  `ask about=evidence` with no subject now lists them.
- **Fixed: the capture's browser waited on a locked keyring** and
  loaded no page. Its profile is new and empty, so it is told to keep
  nothing there.
- **Fixed: a model server could not turn the `propose` schema into a
  grammar.** Each claim kind was written as a reference with `kind`
  beside it. One server (llama.cpp) follows the reference and drops
  `kind`, so no proposal of two practice runs with a smaller model was
  accepted (0 of 19 and 0 of 29), and it refuses a schema that is the
  boolean `true`. The listed schemas now write every kind out in place.
  That was checked with llama.cpp's converter and with one step of the
  model used here, not with a model behind llama.cpp. The server used
  here passes booleans and numbers as text; `local-agent.py` still
  turns those back.
- **Fixed: a page opened before its tab was ready lost events.** Found
  when the machine was busy with this trial: the capture's socket test
  failed in 14 of 24 runs under load. The capture now waits for every
  setup command before it opens a page. The two captures of this trial
  were taken before that fix; their exchange and script counts are
  equal, and the site opens no socket.
- **Fixed after the rerun: the WebAssembly playbook left the list too
  early.** It applied only while a module's facts were unread. It now
  stays until a claim covers each module that imports or exports
  something.
- **Fixed after the rerun: a step at its call limit reported nothing.**
  The later steps then started without its ids. The model is now asked
  once, with no tools, for its report.
- **Fixed after the rerun: a trace cut at eight calls did not say how
  to see the rest.** It now names the capture to trace, and one
  capture's trace shows its whole stack.
- **Fixed after the rerun: three answers that gave no way on.** An
  empty `subject` was not read as a missing one; "not a session" did
  not say what the id was; a claim that did not read came back as a
  bare parse error. Each now says what was sent and what to send.
- **Fixed after the rerun: recovered source could not be read by the
  short tree id** the ledger prints. `local-agent.py` now resolves it.
- **Open: a wrong `sent_from` claim is hard to file on named
  evidence.** Six of the seven variants without a verdict were
  `sent_from` claims the model sent with a capture and a tree, a
  session and a tree, a session alone, or nothing. Each rejection said what the evidence was not; none said that
  the claim takes a session together with the captures it recorded.
  With `all_captures=true` the same claims were checked and refuted.
  In the second rerun two such variants were rejected with
  `all_captures=true` as the next step, and were refuted on it.
- **Open: the fingerprint says little about a bundled site.** The rules
  read the server and two protocol features, and one library the code
  does not seem to use. The framework and the 3D library, which the
  recovered source shows plainly, are not in what they read.
- **Open: a trace ends in a module of a megabyte.** The bundler put the
  whole 3D library and its callers in one module, so "sent from this
  module" says little. Naming the function helps where the browser
  names one.
- **Open: a response that is not JSON has no claim kind.** The page's
  data responses are text in a line format; only their status and
  headers can be claimed.
- **Not covered:** playbooks 7, 8a and 8b, and with them the claim
  kinds `flows_from`, `request_signature`, `graphql_operation`,
  `message_schema` and `request_body_schema`. They need a site that
  signs in, speaks GraphQL and opens a socket. The Phase 2 trial is
  done only for the playbooks this site has something for.
