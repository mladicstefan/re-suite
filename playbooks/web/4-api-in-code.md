# 4. Find the API in the code

**What it is for.** A capture shows only what the visit did. The code shows what the
site can do. This playbook lists the addresses a recovered script calls, with `fetch`,
`XMLHttpRequest`, `WebSocket`, `EventSource`, `navigator.sendBeacon`, axios or jQuery,
and says which of them no captured request shows. Those are the parts of the site the
capture did not reach.

**When it applies.** The ledger holds a source tree that no code search has read.

**It is all offline.** ast-grep reads the tree's saved modules with a fixed rule set.
Nothing is sent to the site.

## Run it

```
add_evidence kind=code_facts tool=ast-grep inputs=["<tree id>"]
```

The tree id is on the `evidence` line of the reply to playbook 3, and in the scripts
listed by `ask about=evidence subject=<session id>`. A tree is read once per version of
the tool and its rules; asking again starts no run and gives the same reply.

## What comes back

```
calls 2, read as a template 2, distinct addresses 2
compared with requests 1, of the sessions that loaded it from https://shop.example/static/js/main.4f2a.js
no capture shows 1 of 2:
POST api.shop.example/v1/orders  module-318.js:8:12
```

- A call is one place in the code that sends a request. `module-318.js:8:12` is the
  module, the line and the column, in the files playbook 3 laid out.
- An address reads as a template when the code writes out where it goes. `{}` stands
  for a part the code computes when it runs, such as an id: `/v1/cart/{}`. A `const` at
  the top of the module is read as its text, unless something else in the module has
  the same name.
- A call whose address is a name or a call, such as `fetch(url)` or
  `fetch(api.url("cart"))`, has no template. Read the code around it yourself.
- An address that starts with `/` has no host: it goes to the page's host. Any other
  relative address is read against the script's own address. The browser reads it
  against the page, so check one that matters in the code.
- The method is there when the call states it. `fetch(url)` and `fetch(url, {...})`
  without a `method` are `GET`.

## What an address no capture shows means

The code can send that request and the capture did not. It may be a feature the visit
did not use, a page it did not open, or dead code.

Never send the request yourself, and never ask for it to be sent outside a capture.
Tell the person which addresses are missing, where they are in the code, and what in
the site you think sends them. Only they can capture again, with playbook 1, and use
that part of the site while they do.

## File what matters

```
propose claim={"kind": "names_endpoint", "script": "https://shop.example/static/js/main.4f2a.js", "endpoint": "POST api.shop.example/v1/orders"} evidence=["<facts id>", "<session id>"]
```

- `script` is the script's address as the session lists it, without the query string.
- `endpoint` is written as other web claims write one: `METHOD [host]/path`, with
  `{name}` for a segment that varies. Leave out the method when the code states none,
  and the host when the code writes none: `/v1/cart/{id}`.
- Give the session with the facts. It says which script was at that address.

The claim holds when a call in the facts names the endpoint. It is refuted with the
nearest addresses the code does name. It is inconclusive when the code names the path
but not a method or host the claim states. Facts of another script cannot check it.

This is what a pattern search found in recovered code. It says the code can call the
endpoint, not that it does, and not what the endpoint answers.

## What to do next

- Map the API from the traffic you have (playbook 5): the claims about statuses,
  headers and bodies are there already.
- Tell the person which addresses no capture shows, so they can capture them.
- Playbook 6, tracing a captured request to the function that sent it, is not built
  yet.
- `ask about=playbooks` lists what applies now.
