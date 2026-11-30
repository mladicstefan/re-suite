# 6. Trace a request to the code that sent it

**What it is for.** A capture shows what a request sent. The browser also recorded the
calls that sent it: the stack, innermost first. This playbook follows that stack into
the code recovered from the script (playbook 3), to the module and the function that
built the request. It ends in a claim the ledger checks: that an endpoint's requests
are sent from there. For a signed request, it ends in the key and what is signed.

**When it applies.** A session holds a request with a recorded stack.

**It is all offline.** The trace reads the session and the recovered modules. Nothing
is sent to the site.

## Trace an endpoint

```
ask about=trace subject="GET api.shop.example/v1/cart/{id}"
```

Write the endpoint as claims write it, with its scope if it has one. To trace one
capture, give its id instead: `ask about=evidence subject=<endpoint>` lists them.

## What comes back

```
trace of `GET api.shop.example/v1/cart/{id}`: 2 requests with 1 stack
tree ab88aedbfec8: files in /home/you/ledger.db.sources/ab88aedbfec8…
stack 1: 2 requests, first request 3 of session 841648c103ad
  o  https://shop.example/static/js/main.js:1:101  module-318.js in ab88aedbfec8/module-318.js  `fetch(n+"/cart/"+e,{credentials:"include…`
  s  https://shop.example/static/js/main.js:1:422  module-907.js in ab88aedbfec8/module-907.js  `(e);document.title=t.items.length+" item…`
  r  https://shop.example/static/js/main.js:1:590  in no module of tree ab88aedbfec8: code the tool kept out of every module, such as a bundler's runtime  `(s,s.exports,r),s.exports}r.d=(e,t)=>{fo…`
  (top level)  https://shop.example/static/js/main.js:1:937  entry.js in ab88aedbfec8/entry.js  `r(907)})();`
end
```

- A stack is one way the code sent the request. The stacks that sent the most requests
  come first, five to a page; `more: ask again with after=...` gives the next page.
- A line is one call, innermost first: the function as the browser named it, the
  script's address without its query string, the line and the column, the module that
  holds the call and the file to read, then the script's text at the call.
- The file is named under its tree, by the tree's short id. The `tree ...: files in`
  line above the stacks gives that tree's directory, once.
- The innermost call is often a library's request helper, such as a `fetch` wrapper or
  axios. The site's own code is further out.
- An endpoint's trace shows the 8 innermost calls of a stack. A longer stack ends in
  `and 9 calls further out: ask about=trace subject=<capture id> for the whole stack`.
  Make that call to read the rest. One capture's trace shows up to 32 calls of each
  stack, all that a browser capture keeps. Past that, its line says which `after` to
  ask again with.
- The file is the module made readable, so its lines and columns are not the script's.
  Find the call in it by the text shown.
- In minified code a function's name is the minifier's (`o`, `s`), and a module's
  name is the bundler's id. Both change with every build.

## What is missing, and what to do

- `no source tree yet: add_evidence kind=source_tree tool=wakaru inputs=["<id>"]`: make
  that call (playbook 3), then trace again.
- `in no module of tree ...`: the call is in code Wakaru kept out of every module, such
  as the bundler's runtime. Read the script itself at the text shown, or go further out.
- `no script from this address is in the session`: the capture left the script out.
  Only the person can capture it, with playbook 1.
- `this address is also a page's`: the call is in a script written inside the page, or
  in a worker. The browser counts an inline script's lines in the page, and the session
  does not keep where the script starts, so the call is not placed. Read the page's
  HTML in its capture.
- `this line and column are not in script ...`: the browser ran other code than the
  session holds.
- `no call: the browser sent it for the page itself`: the page, a tag in it or a
  redirect sent it, not code. There is nothing to trace.
- `no call recorded: the session's tool ... records no call stacks`: the request was
  captured through the proxy, which sees traffic and not code. Ask the person for a
  browser capture of it, if the client is a page.
- `named by no session`: those captures came without a session, from a HAR file or on
  their own, so nothing recorded what sent them. Add the session they were captured in.
- A file that is gone: the same `add_evidence` call for the tree lays it out again.

## Read the module

Open the file the line names, in its tree's directory, with your own tools, and find
the text shown. Work outward through the stack: which call builds the address, the
body and the headers.
Names in the module are Wakaru's guesses. What a function does is your reading, not a
fact the ledger checked. Say so when you report it.

## File the claim

```
propose claim={"kind": "sent_from", "endpoint": "GET api.shop.example/v1/cart/{id}", "script": "https://shop.example/static/js/main.js", "module": "module-318.js"} all_captures=true
```

- `script` is the script's address as the trace shows it, without the query string.
- `module` is optional: the module's path as the trace shows it.
- `function` is optional: the function's name as the browser recorded it. In minified
  code it is the minifier's, and the claim says so. It fails on the next build.
- The module and the function are of one call. Any call on the stack counts, not only
  the innermost.
- With `all_captures=true` the ledger checks the claim on every session that recorded
  a request to the endpoint, those captures, and for a module the script and its tree.

It holds when every recorded request to the endpoint had such a call. It is
inconclusive when a call in the script cannot be placed in a module. A claim with a
module is refused with `tree_missing` while no tree was recovered from the script, and
the refusal says which call recovers one.

## Read a refutation

```
refuted      c6c77daf273a  Every recorded request to `GET api.shop.example/v1/cart/{id}` had a call on its stack in module `module-642.js` of the code recovered from `https://shop.example…
refuted by 04c02d052efb: no call on its stack is where the claim says; innermost: `o` at https://shop.example/static/js/main.js:1:101 in module-318.js, `s` at https://shop.example/static/js/main.js:1:422 in module-907.js, `907` at https://shop.example/static/js/main.js:1:484 in module-907.js and 3 further out (2 of 2 captures disagree; this is the smallest)
```

The reply names the capture that disagrees and its innermost calls, with the module
each is in. A request that the page itself sent refutes every `sent_from` claim on its
endpoint, since no code sent it. A request of a session that records no stacks, a
proxy capture, is no evidence either way; a claim with only such requests is not
checked, and says so. Do not drop what the capture shows to make a claim
pass. Narrow the claim instead:

- Name the module or the script the calls are in.
- Or scope the endpoint, when different code sends different requests to it: a media
  type, a body field, a query condition.

## A signed request

Some sites sign each request: a header carries a MAC of the body, or of the method,
the path, a timestamp and the body. To check one:

1. Trace the signed endpoint. Read outward from the request call to where the
   signature header is set.
2. Find what is signed and in what order, the algorithm (`hmac_sha256`, `hmac_sha1`,
   or `keyed_md5` for md5 of the key then the body), the encoding (`hex` or `base64`),
   and the key. The key is often a string in the code, or put together from parts.
3. Write the key's raw bytes to a file and add it: `add_evidence kind=secret
   path=<file>`. It is cited by its id from then on. Never write the key into a claim,
   a reply or a report.
4. Propose the signature on every capture of the endpoint:

```
propose claim={"kind": "request_signature", "endpoint": "POST api.shop.example/v1/orders", "header": "x-signature", "algorithm": "hmac_sha256", "encoding": "hex", "key": "<secret id>", "signed": [{"header": "x-timestamp"}, {"text": "."}, "body"]} all_captures=true
```

- `signed` lists what is signed, joined with nothing in between: `"body"`, `"method"`,
  `"path"`, `"query"`, `{"header": "<name>"}` and `{"text": "<characters>"}`. Leave it
  out when only the body is signed.
- The ledger recomputes the header with the key on each request the server did not
  turn down, and compares.
- A refutation shows the value the header had and the one recomputed. Check the order
  of the parts, the separators and the encoding.
- Propose a `sent_from` claim on the module that signs too, so the person can find it.

Never send a signed request yourself, and never ask for one to be sent outside a capture.

## When to stop

Stop when each endpoint you care about has a `sent_from` claim that holds, and each
signed one a `request_signature` claim that holds. Stop on an endpoint whose calls
cannot be placed: no script, no tree from it, or inline scripts. Tell the person what
is missing and why.

## What to do next

- Playbook 7, sessions and login: a value in one request that comes from an earlier
  response or cookie. It is not built yet.
- When the site ships a new build, compare two sessions (playbook 9). A `sent_from`
  claim is not rerun there: its function and module names belong to one build. Trace
  the new session and propose again.
- `ask about=playbooks` lists what applies now.
