# 8b. WebSocket messages

**What it is for.** Some pages talk to their server over a WebSocket: prices, chat,
presence, game state. This playbook turns the messages a page exchanged into claims
about their shape, one kind of message at a time. The ledger checks each claim on
every message it is about.

**When it applies.** The ledger holds a socket: a session's capture had a WebSocket on
an approved host.

**It is all offline.** Every check replays the saved messages. Nothing is sent to the
site. You cannot open a socket or send a message yourself; only the person can capture
again, with `ledger-capture web`.

## List a session's sockets

```
ask about=evidence subject=<session id>
```

```
session 4ff5d947ddf7: scripts 1, sockets 2
socket 61af96b6c4f7  wss://chat.example/presence  2 messages
script c0a15c523724  69 bytes  https://chat.example/app.js  no tree yet
socket ca7d9d497f8f  wss://chat.example/live  12 messages
end
```

The rows come in id order, scripts and sockets mixed. An address is shown without its
query string, which can hold a token. A socket to a host the person did not approve
was never opened, so it is not here; its host is in the session's blocked hosts.

## Read a socket's summary

```
ask about=evidence subject=<socket id>
```

```
socket ca7d9d497f8f  wss://chat.example/live  page https://chat.example/
as an endpoint: `WS chat.example/live`
opened 120 ms into the session; 12 messages, 0 more dropped past a limit
sent: 4 text, 0 binary
  channel: prices 1, trades 1
  token: many values, or ones that may be ids or tokens; not listed
  type: auth 1, ping 1, subscribe 2
received: 7 text, 1 binary
  channel: prices 1, trades 1
  price: many values, or ones that may be ids or tokens; not listed
  symbol: ABC 3, XYZ 1
  type: ack 2, pong 1, price 3, trade 1
```

- `as an endpoint` is how a claim names this socket.
- Each line under `sent` and `received` is a top-level string field of the text
  messages that are JSON objects, with the values it takes and how often.
- A field like `type` or `op` that takes few values names the kinds of message. Write
  one claim for each kind.
- A field whose values are not listed takes many values, or ones that look like ids or
  tokens. Do not ask for them.
- `dropped` counts messages the capture did not keep: past 100,000 on one socket,
  over 1 MiB, or past 16 MiB on one socket. A claim says nothing about them.

## Propose on one kind of message

Write the socket as the endpoint, the direction, and what every such message has, as
JSON Schema. Add `body.<field>=<value>` after the endpoint to keep one kind of message;
a field inside an object is `body.<object>.<field>=<value>`.
Use `all_captures=true`: the ledger finds every socket the claim is about.

```
propose claim={"kind": "message_schema", "endpoint": "WS chat.example/live body.type=subscribe", "direction": "sent", "schema": {"required": ["channel"], "properties": {"channel": {"type": "string"}}}} all_captures=true
```

- `direction` is `sent` (by the page) or `received` (from the server).
- A path segment written `{name}` stands for any one segment, as in other endpoints:
  `WS chat.example/{socket}` is every socket on that host one segment deep.
- Without `body.`, the claim is about every text message that way, and one that is not
  JSON refutes it.
- `explain claim=<id>` says how many messages it held on.

Write what every message of the kind shows, not what the first one shows.

## Read a refutation

```
refuted      1f951b2092f4  Text messages received on `WS chat.example/live body.type=price` match JSON Schema 55fda8b8: 1 properties, 1 required.
refuted by ca7d9d497f8f: message 12 of 12 on the socket, at 1100 ms: fails `type` at /price (schema /properties/price/type)
```

- `refuted by` names the socket. `message 12 of 12` is the message's place on it,
  counting both directions, and `at 1100 ms` is its time after the socket opened.
- Then what failed: the schema keyword, where in the message, and where in the schema.
  The message itself is not quoted, since it can hold a token.
- When more than one message fails, the reply says how many.

Do not drop what the messages show to make a claim pass. Narrow the claim instead:
allow what the message shows (`"type": ["number", "string"]`), or scope it to another
kind of message.

## Binary messages

A binary message is kept as its bytes in base64 and counted in the summary. No claim
reads it, and no tool decodes it yet. If the binary messages matter, tell the person:
they carry data this ledger cannot check.

## When to stop

Stop when each kind of message that matters, each way, has a claim that holds. Leave a
heartbeat (`ping`, `pong`) or a one-off message when it is not worth a claim. Tell the
person what you left, which sockets hold binary messages, and how many messages were
dropped.

## What to do next

- `ask about=playbooks` lists what applies now.
