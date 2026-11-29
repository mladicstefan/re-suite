# 9. Compare two versions

**What it is for.** A site ships a new build, and the person captures it again. This
playbook finds what changed between the two sessions and which claims still hold on the
new one. The ledger compares the sessions and replays the claims; you read the code
that changed and decide what to file.

**When it applies.** The ledger holds two sessions of the same site: two sessions whose
approved hosts have one in common.

**It is all offline.** The comparison and every replay read saved captures. Nothing is
sent to the site. Only the person can capture the new build (playbook 1).

## Ask what changed

```
ask about=changes subject="<older session id> <newer session id>"
```

Give the older session first. The ledger cannot tell which is older: ask the person,
or use the order you imported them in. `ask about=evidence` with no subject lists the
sessions in that order, with their ids. The reply to `add_evidence kind=session` gives a
session's id too; importing the same file again gives it again and records nothing.

```
changes from session ce9bf234bc75 to session dfbfdc80739b
endpoints: 2 only in the older, 2 only in the newer, 1 seen differently, 2 alike
scripts: 0 unchanged, 0 moved, 1 changed, 0 removed, 1 added
sockets: 0 only in the older, 0 only in the newer, 0 in both
technologies: 1 at another version
claims: 4 held claims about HTTP exchanges replayed on the newer session's: 1 still holding, 1 refuted, 1 moved, 1 without a capture there
only older  GET api.shop.example/v1/cart/me  1 capture  status 200  type application/json
only newer  GET api.shop.example/v2/cart/me  1 capture  status 200  type application/json
differs    GET shop.example/logo.png  1 capture  status 200  type image/png; now 1 capture  status 200  type image/webp
changed    https://shop.example/static/js/main.js  script c37b170ad6ba now 7fe545c3a764  modules 3 unchanged, 1 changed, 0 removed, 0 added; files in /home/you/ledger.db.sources/209c… and /home/you/ledger.db.sources/2ff8…
module     changed module-318.js  in script 7fe545c3a764
added      https://shop.example/static/js/chat.js  script e62a0f243366  no tree yet: add_evidence kind=source_tree tool=wakaru inputs=["e62a0f243366"]
technology Next.js on shop.example  14.2.3 now 14.2.5
refuted    721826b885e3  200 responses to `GET shop.example/logo.png` carry header `content-type` ...  by b6b84144bbcc: ...
moved      9834175c9d6a  200 responses to `GET api.shop.example/v1/cart/me` match ...  it holds for `GET api.shop.example/v2/cart/me`, on 1 capture
end
```

The counts come first, then one row per change:

- **Endpoints**, grouped as `ask about=uncovered` groups them: `only older`, `only newer`,
  and `differs` for one both show with other statuses or media types. A renamed endpoint
  is one `only older` row and one `only newer` row.
- **Scripts**, by address without the query string. An unchanged script is only
  counted. `moved` is the same text at a new address, as a hashed file name gives.
  `changed` is new text at the same address. `removed` and `added` are the rest.
- **Modules** of a changed script, when both versions have a tree. They are matched by
  text first, so an unchanged module is found under any name, and then by path.
- **Sockets** a page opened in one session only, by address without the query string.
  Their messages are not compared.
- **Technologies** the rules read at another version, when both sessions were
  fingerprinted. Otherwise the line gives the calls that fingerprint them (playbook 2).
- **Claims**: every held claim about HTTP exchanges, replayed on the newer session alone.
- `more: ask again with after=...` gives the next page.

## Recover the changed scripts

- A `changed` row that says `modules not compared until both have a tree` gives the
  calls that recover each version. Run them (playbook 3), then ask again.
- With hashed file names, a changed script shows as one `removed` and one `added` row.
  Recover both. Once their trees share a module, the reply pairs them as `changed`.
- An `added` script is new code. Recover it and search it (playbooks 3 and 4).

## Read the changed modules

The `changed` row names the two trees' directories. For each `module changed` row, read
the file at that path in both directories and compare them with your own tools. A
`module added` is only in the newer directory, a `module removed` only in the older.

- Wakaru names a webpack module by the bundle's own id, which a new build usually keeps.
  A heuristic split, or a script that is no bundle, names modules another way. A changed
  module whose name also moved then shows as one removed and one added.
- What the code does differently is your reading, not a fact the ledger checked.

## Rerun the claims

The `claims:` rows replay each held claim about HTTP exchanges on the newer session's
exchanges only. The rerun records nothing. Every claim keeps its status, because it
still holds on the captures it was checked on.

- `holds`: it still holds on the new build. Nothing to do.
- `refuted by <capture>`: a capture of the new build contradicts it. Look at that
  capture (`ask about=evidence subject=<endpoint>`). Then do one of these:
  - Propose what holds on both builds, with `all_captures=true`: add the new status,
    widen the type. A claim checked on all captures is checked on both sessions.
  - If the person wants the ledger to describe the site as it is now, retract the old
    claim and say why: `changed in the build of session <id>: <capture> shows ...`.
- `moved`: the claim holds under a renamed endpoint. The rerun only suggests it: it
  tried endpoints that differ in at most two path segments or the host. Check it against
  the `only older` and `only newer` rows. If it is right, propose the same claim with
  the new endpoint and `all_captures=true`; only the new build has captures there. The
  old claim still holds on the old build; retract it only as above.
- `no capture`: the new session did not reach that endpoint. That is not evidence that
  it is gone: the person may not have opened that page. Ask the person.
- A held claim about other evidence, such as `uses_technology`, `names_endpoint`, a
  `message_schema` on a socket's messages or a `sent_from` on the calls that sent a
  request, is counted and not rerun. Propose it again
  with `all_captures=true` or on the new session's evidence if it matters; a
  `message_schema` proposed so is checked on the sockets of both sessions.

## When to stop

Stop when every changed and added script has a tree and you have read its changed
modules, and every refuted or moved claim is re-proposed, retracted, or reported to the
person. Then run `ask about=uncovered` for endpoints only the new build shows
(playbook 5). Tell the person what changed, which claims no longer hold on the new
build, and which endpoints the new session did not reach.

## What you cannot do

- Capture the new build. Only the person can.
- File a claim about one build only. A claim is about every capture of its endpoint,
  in every session. Claims per build need contexts, which are not built yet.
- Tell which session is older from the ledger alone.

## What to do next

- `ask about=playbooks` lists what applies now.
