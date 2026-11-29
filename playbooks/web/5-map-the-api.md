# 5. Map the API from traffic

**What it is for.** Someone else will build on the map of this API. This playbook turns
the captured requests into claims about each endpoint: the statuses it answers with,
what its bodies look like, and the headers it sends and takes. The ledger checks each
claim on every capture it is about. What held is then written as an OpenAPI document,
and each statement in it names the claim it rests on.

**When it applies.** The ledger holds captured exchanges whose endpoints no claim covers.

**It is all offline.** Every check replays saved captures. Nothing is sent to the site.

## Find what no claim covers

```
ask about=uncovered
```

```
uncovered: 4 of 7 endpoints, 6 of 11 captures
uncovered  GET api.shop.example/v1/users/{id}  3 captures  status 200 404  type application/json
uncovered  GET api.shop.example/v1/users/me  1 capture  status 200  type application/json
uncovered  GET shop.example/logo.png  1 capture  status 200  type image/png
uncovered  POST api.shop.example/graphql body.operationName=AddItem  1 capture  status 200  type application/json
covered    POST api.shop.example/graphql body.operationName=GetCart  2 captures  status 200  type application/json
covered    GET shop.example/about  1 capture  status 200  type text/html
end
next: for an uncovered endpoint, propose a status_set, response_schema, ...
```

- A row is one endpoint: a method, a host and a path, written as a claim writes it.
- A path segment that is plainly an identifier is shown as `{id}`, then `{id2}`: digits,
  a UUID, or 16 or more hex digits with a digit among them. `me` and `logo.png` stay.
- An address whose requests name an operation has one row for each: a GraphQL operation
  (`body.operationName=...`, or `?operationName=...` when it is sent by GET), a JSON-RPC
  method (`body.method=...`), or a persisted query that sends only its hash
  (`body.extensions.persistedQuery.sha256Hash=...`). The address alone is the requests
  that name none. Playbook 8a says what to claim about a GraphQL operation.
- `status` lists the statuses seen. `none` is a request that got no answer.
- `type` lists the media types of the responses.
- Uncovered rows come first, most captures first. A row is covered once a claim that is
  neither refuted nor withdrawn is about one of its captures. A claim on the address
  alone is about every operation there, so it covers each of their rows.
- `more: ask again with after=...` gives the next page.

## Propose on all captures

Propose a claim on the endpoint as the row writes it, with `all_captures=true`. The
ledger picks the captures the claim is about and replays it on each of them.

```
propose claim={"kind": "status_set", "endpoint": "GET api.shop.example/v1/users/{id}", "statuses": [200, 404]} all_captures=true
```

- `status_set`: the statuses the endpoint answers with.
- `response_schema`: what a response of one status looks like, as JSON Schema.
- `response_header` and `request_header`: a header that responses of one status carry,
  or that requests send.
- `request_body_schema`: what the request bodies look like.

Write what every capture shows, not what the first one shows.

## Scope an endpoint

When one row mixes kinds of exchange, add a scope after the path. Put each part after
one space.

- `type=text/html` keeps the exchanges whose response has that media type.
  `GET shop.example/{page} type=text/html` is the pages and not the logo.
- `body.operationName=GetCart` keeps the requests whose JSON body has that string at that
  top-level field. A field inside objects has a `.` after each name that leads to it:
  `body.extensions.persistedQuery.sha256Hash=...`. Write one claim for each GraphQL
  operation and each JSON-RPC method, on the endpoint its row shows.
- Query conditions still work: `?name`, `?name=value` and `?!name`.

## Read a refutation

```
refuted      d33fa44e96bf  `GET api.shop.example/v1/users/{id}` only answers with 200.
refuted by a4c8d81fe6b4: answered 404
```

The reply names the capture that disagrees and what it shows. Do not drop what the
captures show to make a claim pass. Narrow the claim instead:

- Add what the capture shows: `[200, 404]` instead of `[200]`.
- Or scope the endpoint, when the capture is another kind of exchange: another media
  type, another operation, another query.

`explain claim=<id>` shows the counterexample again. A new claim that says less than a
refuted one is marked weaker, with what it gave up.

## When to stop

Stop when `ask about=uncovered` lists no uncovered row. Also stop when what is left is not
worth a claim, such as a tracker, a font or one capture of a file. Tell the person what you
left and why.

## Hand it over

Export what holds as OpenAPI 3.1. The server has no verb for it. Run the command if you
have a shell; otherwise tell the person to run it.

```
ledger-cli <ledger.db> --openapi api.json
```

- Each statement carries `x-ledger`: the claim's id, how many captures it held on, and its
  sentence.
- A claim that is refuted, withdrawn, on hold or unchecked is left out.
- A claim that OpenAPI cannot scope as the claim does is left out too: query conditions,
  `type=` on anything but a response schema, and a body field on anything but a request
  body. A body field on a request body schema is written as a JSON Schema `if`.
- The document's description counts what was left out, by reason.
- Held is not proof. A request that no capture shows can differ. Tell the person so when
  you hand the document over.

## What to do next

- Trace a captured request to the code that sent it, and check how a signed request is
  signed (playbook 6).
- `ask about=playbooks` lists what applies now.
