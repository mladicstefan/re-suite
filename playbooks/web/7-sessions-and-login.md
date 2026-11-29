# 7. Sessions and login

**What it is for.** A client of this site must sign in and keep its session alive. This
playbook finds where each token, cookie and CSRF value a request sends came from earlier
in the same session, and files each finding as a `flows_from` claim the ledger checks.

**When it applies.** A session holds a request that sends a `Cookie` or `Authorization`
header.

**It is all offline.** Every check replays the saved session. Nothing is sent to the
site. You never see a value: replies give places, lengths and capture ids.

## Find the login

List the captures of the endpoints that look like a login: a `POST` to `login`,
`session`, `token`, `auth` or `oauth`.

```
ask about=evidence subject="POST api.shop.example/v1/{action}"
```

```
evidence 5b9214cc8d34  200  POST https://api.shop.example/v1/login
evidence f57c3a910ae8  200  POST https://api.shop.example/v1/token
end
```

The login comes first in the session. A refresh comes later and gives a new token.

## Ask where a request's values came from

Pick a request made after the login, such as the first call to the API, and ask where
each of its values came from.

```
ask about=flows subject=<evidence id of the request>
```

`ask about=evidence subject="GET api.shop.example/v1/me"` lists the ids. The reply says
where in the session the request is.

```
flows into evidence bcb9bb82852f (GET api.shop.example/v1/me), exchange 7 of 8 in session 6e63989108fc; values of 8 bytes or more: 4
header:authorization  27 bytes  from the response of evidence f57c3a910ae8 (POST api.shop.example/v1/token, exchange 6) at body:/token
cookie:csrf  16 bytes  from the response of evidence 0f8d6f4dcb58 (GET shop.example/login, exchange 1) at set-cookie:csrf
cookie:sid  18 bytes  from the response of evidence 5b9214cc8d34 (POST api.shop.example/v1/login, exchange 3) at set-cookie:sid
header:user-agent  44 bytes  first sent by the request of evidence 0f8d6f4dcb58 (GET shop.example/login, exchange 1) at header:user-agent; no earlier response gave it
end
next: propose claim={"endpoint":"GET api.shop.example/v1/me","kind":"flows_from","place":"header:authorization","source":"POST api.shop.example/v1/token","source_place":"body:/token"} all_captures=true
```

- A row is one place in the request and the length of its value. Only values of 8 bytes
  or more are listed: shorter ones match by chance.
- `from the response of evidence ...` names the earlier capture, its endpoint, and the
  place in its response that gave the value. These rows come first.
- `first sent by the request of ...; no earlier response gave it` is a value the browser
  made, such as its user agent, or one from before the capture started.
- `not seen earlier in this session` is a value the person typed, or one the page
  computed. A password looks like this.
- The last line gives a claim to propose. Ask about one request before the refresh and
  one after it: here the token came from the login first and from `/v1/token` later.

## Propose a flow claim

Propose it on every capture it is about. When two endpoints give the same value, as the
login and the refresh do here, write the source so that it covers both.

```
propose claim={"kind": "flows_from", "endpoint": "GET api.shop.example/v1/me", "place": "header:authorization", "source": "POST api.shop.example/v1/{action}", "source_place": "body:/token"} all_captures=true
```

```
held         4cac847ece89  `GET api.shop.example/v1/me` requests carry at `header:authorization` the `body:/token` of the newest earlier `POST api.shop.example/v1/{action}` response.
held on 2 runs; 1 more of the captures it is about had nothing to check
```

- `place` is where the request sends the value: `header:Name`, `cookie:name`,
  `query:name` or `body:/json/pointer`.
- `source_place` is where the source's response gave it: `header:Name`,
  `set-cookie:name` or `body:/json/pointer`.
- The request's value may hold the source's inside it, as `Bearer <token>` does.
- Each request is held to the newest earlier response of `source` that has a value at
  `source_place`, in the session's order.
- `held on N runs` counts the requests that sent a value. Requests that sent none at the
  place, here the call made before the login, are counted apart as captures with
  nothing to check.

Write one claim for each value that matters: the bearer token, the session cookie, the
CSRF header.

```
propose claim={"kind": "flows_from", "endpoint": "GET api.shop.example/v1/me", "place": "cookie:sid", "source": "POST api.shop.example/v1/login", "source_place": "set-cookie:sid"} all_captures=true
propose claim={"kind": "flows_from", "endpoint": "POST api.shop.example/v1/login", "place": "header:x-csrf-token", "source": "GET shop.example/login", "source_place": "set-cookie:csrf"} all_captures=true
```

## Read a refutation

```
refuted      4dd1d896064d  `GET api.shop.example/v1/me` requests carry at `header:authorization` the `body:/refresh` of the newest earlier `POST api.shop.example/v1/login` response.
refuted by 58b82f21cb30: it sends 27 bytes at `header:authorization`, which do not hold the 20 bytes the newest earlier `POST api.shop.example/v1/login` response, evidence 5b9214cc8d34, gave at `body:/refresh` (2 of 2 requests disagree; this is the first)
```

The reply names the request that disagrees and the response it was held to, with the
lengths of both values. It never shows a value.

- Here the source place is wrong: the login's `body:/refresh` is the refresh token, not
  the one the request sends. Ask about the request again and take the place it names.
- `no earlier ... response in its session gave a value` means the source endpoint is
  wrong, or the value came from before the capture started.
- A request that holds what another endpoint gave means the source is too narrow. Widen
  it, as `POST api.shop.example/v1/{action}` covers the login and the refresh. The
  reply marks the new claim as a revision of the refuted one.

## Expiry and rotation

A token that was replaced shows up as a refutation that names the newer response:

```
refuted      6748e4a3bb2f  `GET api.shop.example/v1/orders` requests carry at `header:authorization` the `body:/token` of the newest earlier `POST api.shop.example/v1/{action}` response.
refuted by 9da9f93d8abd: it sends 27 bytes at `header:authorization`, which do not hold the 20 bytes the newest earlier `POST api.shop.example/v1/{action}` response, evidence f57c3a910ae8, gave at `body:/token`; they hold what an older one gave, evidence 5b9214cc8d34, so the value was replaced
```

- `they hold what an older one gave` means the request sent the token from before the
  refresh. Look at its status with `ask about=evidence`. A 401 or 403 means the server
  refused a stale token: the site works as it should, and the client kept an old value.
- Do not narrow or widen the claim to make that request pass. The refutation is the
  finding. Tell the person which request sent the old value and how it was answered.
- `expires_in` and similar fields in a response say how long a token lasts. The ledger
  does not check time: a session records when each request was sent, not the clock.

## What you cannot do here

- You cannot sign in, refresh a token or capture a new session. Only the person can
  capture, with `ledger-capture web`.
- A value inside a larger one in a response, such as a code inside a `Location` address,
  is not found: only a request value that holds the whole response value is.
- Form bodies, base64 bodies and the path of the address are not read. A value there is
  not listed.
- A response counts from when its request was sent: the session does not record when
  the answer came.

## When to stop

Stop when each value a signed-in request sends that came from a response has a claim
that holds, or a refutation you have told the person about. Leave the user agent and
values the person typed.

## What to do next

- Playbook 5 maps the endpoints these requests reach.
- `ask about=playbooks` lists what applies now.
