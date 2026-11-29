# 1. Capture a session

**What it is for.** Every other web playbook reads a session: one visit to the site
in Chromium, with every exchange in the order it was sent, the script and line that
sent each request, and the source of every script the pages ran.

**When it applies.** The ledger holds no session yet, or the one it holds does not
reach the part of the site you need. Everything else is done on saved evidence; this
is the one step that contacts the site.

**You cannot run the capture.** Only a person at a terminal can. The hosts they name
with `--host` are their approval, and the tool stops before anything is sent when
nobody is at a terminal. Do not try to get past that, and do not fetch the site
yourself.

## Ask the person to run this

From the re-suite checkout:

```
nix develop -c cargo run --release -p ledger-cli --bin ledger-capture -- \
  web --host <host> [--host <host> ...] [--headed] <file> <address> ...
```

- `--host` once for each host they approve: `shop.example`, or `127.0.0.1:8080` with
  its port. A request to any other host is refused before it is sent.
- `--headed` opens a window, so they can log in and use the site themselves. The
  capture ends when they close the browser. Without it, each address loads until the
  page settles. A window needs a desktop: in a shell without a display, such as one
  reached over SSH, the tool refuses `--headed` before it asks anything.
- Every address must be on an approved host. `<file>` must not exist yet.

Say which hosts you need and why. Ask for as few as the task needs.

## A client that is not a browser page

Use the proxy when the client is a phone app, a desktop program or a command-line
tool. mitmproxy runs on the person's computer and the client sends through it.

It records less than the browser:

- No stack. A proxy sees the traffic, not the code that sent it. The session says
  so, so playbook 6 neither traces its requests nor counts them for or against a
  `sent_from` claim.
- Scripts only as they were fetched. A JavaScript response is kept as a script;
  code built into the app, or written inside a page, is not.
- Nothing behind certificate pinning. An app that pins its certificate refuses the
  proxy's, and those requests fail. mitmproxy's messages say so.
- No WebSocket messages. The request that opens a socket is kept; what is sent on it
  is not.
- Nothing that does not use the proxy. Some apps ignore the system's proxy setting.

Ask the person to run this:

```
nix develop -c cargo run --release -p ledger-cli --bin ledger-capture -- \
  proxy --host <host> [--host <host> ...] [--listen <address>] [--state <dir>] <file>
```

- `--host` as for the browser. A connection to any other host is refused before it
  is opened, and the host is listed as blocked.
- `--listen` is `127.0.0.1:8080` unless they name another. A phone needs the
  computer's address on their network, such as `0.0.0.0:8080`; anyone on that
  network can then use the proxy, for the approved hosts only.
- The tool prints where mitmproxy listens and where its certificate authority is.
  The person sets the client's HTTP and HTTPS proxy to that address. For HTTPS they
  trust the authority on the client, or open `http://mitm.it` through the proxy.
  Nothing on their computer trusts it.
- `--state <dir>` keeps the authority, so a phone trusts it once. Without it a new
  one is made and deleted with each capture.
- `--server-ca <file>` checks the hosts' certificates against that authority
  instead of the public ones: for a staging server with its own.
- They use the client, then press Ctrl-C. The file is written then.

**While they capture, you do nothing.** Do not start the proxy, set a client to use
it or send anything through it. Wait for the file.

## What comes back

The tool prints the file it wrote, how many exchanges, scripts and sockets it holds,
and the blocked hosts. When the person gives you the file, store it:

```
add_evidence kind=session path=<file>
```

The reply counts the exchanges, scripts and sockets, lists the approved and blocked
hosts, and names the session's evidence. Each exchange is now `http_exchange` evidence,
each script's source is `artifact` evidence and each WebSocket is `socket` evidence,
named in the session by id. A socket to a host that was not approved was never opened;
its host is listed as blocked. A session by mitmproxy names each request's own
address as its page, and says it records no stacks.

## What to do next

- If a blocked host matters, tell the person what it is and why. Only they can
  approve it, by capturing again with `--host` for it.
- `ask about=evidence subject="GET <host>/<path>"` lists the captures of an endpoint.
- `ask about=playbooks` lists what applies now.
