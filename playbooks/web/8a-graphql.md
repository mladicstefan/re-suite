# 8a. GraphQL operations

**What it is for.** A GraphQL API sends every operation to one address, so a map of the
address says little. This playbook makes claims about each operation the client sent:
what kind it is, which fields it asks for at the root, and what its variables and its
response look like. The ledger checks each claim on every capture it is about.

**When it applies.** A captured request names a GraphQL operation that no claim covers.

**It is all offline.** Every check replays saved captures. Nothing is sent to the site.

## List the operations

```
ask about=uncovered
```

```
uncovered  POST api.shop.example/graphql body.operationName=GetCart  3 captures  status 200  type application/json
uncovered  POST api.shop.example/graphql body.operationName=AddToCart  1 capture  status 200  type application/json
uncovered  GET api.shop.example/graphql?operationName=Search  1 capture  status 200  type application/json
uncovered  POST api.shop.example/graphql body.extensions.persistedQuery.sha256Hash=9b4a…  1 capture  status 200  type application/json
```

- Each operation is a row, written as the endpoint that picks its requests.
- `body.operationName=GetCart` is an operation named in a JSON body.
- `?operationName=Search` is an operation sent by GET, with its document in the query string.
- `body.extensions.persistedQuery.sha256Hash=...` is a persisted query that names no
  operation. It sends a hash in place of its document.
- The address alone is the requests that name no operation. A request that sends a
  document but no `operationName` stays there: the list does not read documents.

## Claim what each operation is

Propose a `graphql_operation` on the row's endpoint, with all captures.

```
propose claim={"kind": "graphql_operation", "endpoint": "POST api.shop.example/graphql body.operationName=GetCart", "operation": "GetCart", "type": "query", "fields": ["cart", "me"]} all_captures=true
```

- `operation` is the name the requests give in `operationName`.
- `type` is `query`, `mutation` or `subscription`.
- `fields` are the root fields by name, not by alias. Fields in inline fragments and in
  fragments the operation spreads count. `__typename` counts when the document asks for it.
- The claim is about the requests that name the operation and carry a document. The
  endpoint can be the address alone; the name still picks the requests.

A refutation says what the document shows:

```
refuted by 3c1f0a9b2d4e: `AddToCart` is a mutation
refuted by 3c1f0a9b2d4e: `GetCart` selects `cart`, `me` at the root
refuted by 3c1f0a9b2d4e: the document holds no operation `GetCart`, only `GetBasket`
```

Write what every capture shows. If two documents differ, claim what both share, or tell
the person that one operation name is sent with two documents.

## Claim its variables and its response

On the same endpoint, with all captures:

- `request_body_schema` for the variables:
  `{"required": ["variables"], "properties": {"variables": {"required": ["user"]}}}`.
- `response_schema` with status 200 for the data: `{"required": ["data"]}`, then what
  `data` holds. A GraphQL error comes back with status 200 too, under `errors`.
- `status_set` for the statuses.

An operation sent by GET has its variables in the query string, as JSON text. No claim
reads them yet. Claim its response, and tell the person its variables are unchecked.

## What a persisted query hides

A persisted query sends a hash. The server keeps the document. Such a capture is not
about a `graphql_operation` claim, and the reply says how many were left out. Its
variables and its response can still be claimed. If the client sent the same hash with
the document once, that capture is checked with the others of its name.

## Introspection is the person's

The captures hold no schema. Asking the server for one (`__schema`) is a request to the
live site. You cannot send it, and neither can the server. If a schema would settle a
question, tell the person; only they can send that request.

## When to stop

Stop when `ask about=uncovered` lists no uncovered operation. Rows left on the address
alone are requests that name no operation. Tell the person how many there are, and that
their operations are not split out.

## Hand it over

`ledger-cli <ledger.db> --openapi api.json` writes the variables and responses that hold.
OpenAPI has no place for a GraphQL document, so `graphql_operation` claims are left out
and counted in the description. Give the person the claims with `ask about=all`.

## What to do next

`ask about=playbooks` lists what applies now.
