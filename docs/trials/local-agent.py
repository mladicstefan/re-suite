#!/usr/bin/env python3
"""A model behind an OpenAI-style chat endpoint works on a ledger, one task at a time.

    LEDGER_MCP=<server binary> local-agent.py <ledger.db> <log.jsonl> <task text or @file>
        [--url http://127.0.0.1:8080/v1] [--steps 40] [--room 22000]

The model gets the ledger's five tools as the server lists them, and two more that
only read: `read_source` and `search_source`, over the files the ledger lays out
under <ledger.db>.sources. It has no shell and no network. The run ends when the
model answers without a tool call, after --steps tool calls (it is then asked once,
with no tools, for its report), or when it repeats one call with one answer five times.

Every step is appended to the log: the tokens the endpoint counted, each call and
its answer. `local-agent.py --count <log.jsonl>...` prints the totals.

Nothing here runs or fetches what the ledger holds; the model server is local."""
import json, os, re, subprocess, sys, urllib.request

ANSWER_LIMIT = 6000   # characters of one tool answer the model is shown
ROOM = 22000          # prompt tokens above which the oldest answers are dropped (--room)
LINE = 300            # characters of one source line the model is shown
GIVE_UP = 5           # times the same call may get the same answer before the run ends
REPORT = ("The call limit is reached; no more tools. Answer now in two or three sentences, "
          "with the ids a later step needs.")

READERS = [
    {"name": "read_source", "description": "Read lines of a recovered source file under the ledger's "
     "sources directory. Give the path the ledger printed.", "inputSchema": {
         "type": "object", "required": ["path"], "properties": {
             "path": {"type": "string"}, "line": {"type": "integer", "description": "first line, from 1"},
             "lines": {"type": "integer", "description": "how many, at most 120"}}}},
    {"name": "search_source", "description": "Search the recovered source files for a regular "
     "expression. Returns up to 30 matching lines with file and line number.", "inputSchema": {
         "type": "object", "required": ["pattern"], "properties": {
             "pattern": {"type": "string"},
             "path": {"type": "string", "description": "a file or directory to search; default all"}}}},
]


class Ledger:
    """One ledger server, kept for the whole task."""

    def __init__(self, db):
        self.sources = os.path.realpath(db + ".sources")
        self.server = subprocess.Popen([os.environ["LEDGER_MCP"], db], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.next = 0
        self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "local-agent", "version": "0"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.tools = self.ask("tools/list", {})["result"]["tools"]

    def send(self, message):
        self.server.stdin.write(json.dumps(message) + "\n")
        self.server.stdin.flush()

    def ask(self, method, params):
        self.next += 1
        self.send({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params})
        for line in self.server.stdout:
            message = json.loads(line)
            if message.get("id") == self.next:
                return message
        sys.exit("the ledger server stopped without answering")

    def call(self, tool, args):
        if tool in ("read_source", "search_source"):
            return self.read(tool, args)
        message = self.ask("tools/call", {"name": tool, "arguments": args})
        if "error" in message:
            return "REJECTED " + message["error"]["message"]
        return "\n".join(part.get("text", "") for part in message["result"]["content"])

    def inside(self, path):
        """The path, if it is under the sources directory; the model reads nothing else. A tree's
        directory, named by its whole id, may be given by the short id the ledger prints."""
        full = os.path.realpath(os.path.join(self.sources, path or "."))
        first, _, rest = os.path.relpath(full, self.sources).partition(os.sep)
        if not os.path.exists(os.path.join(self.sources, first)) and os.path.isdir(self.sources):
            trees = [name for name in os.listdir(self.sources)
                     if name.startswith(first) and os.path.isdir(os.path.join(self.sources, name))]
            if len(trees) == 1:
                full = os.path.realpath(os.path.join(self.sources, trees[0], rest))
        return full if full == self.sources or full.startswith(self.sources + os.sep) else None

    def read(self, tool, args):
        full = self.inside(args.get("path"))
        if full is None or not os.path.exists(full):
            return "no such path under the ledger's sources directory"
        if tool == "search_source":
            try:
                found = subprocess.run(["grep", "-rnE", "--", args["pattern"], full], text=True,
                                       capture_output=True, timeout=30, errors="replace").stdout
            except subprocess.TimeoutExpired:
                return "the search took too long; give a narrower pattern or a path"
            rows = [row.replace(self.sources + os.sep, "")[:LINE] for row in found.splitlines()]
            return "\n".join(rows[:30]) + f"\n{len(rows)} matching lines" if rows else "no match"
        if os.path.isdir(full):
            return "\n".join(sorted(os.listdir(full))[:200])
        first, count = max(1, int(args.get("line") or 1)), min(120, int(args.get("lines") or 60))
        with open(full, errors="replace") as file:
            rows = file.read().splitlines()
        shown = [f"{n}: {row[:LINE]}" for n, row in enumerate(rows[first - 1:first - 1 + count], first)]
        return "\n".join(shown) + f"\n({len(rows)} lines in the file)"


def typed(args, shape):
    """Arguments with a boolean or a whole number that the model's server passed on as
    text (`"True"`, `"40"`) given the type the tool's schema states."""
    for name, value in args.items():
        kind = shape.get(name, {}).get("type")
        if isinstance(value, str) and kind == "boolean" and value.lower() in ("true", "false"):
            args[name] = value.lower() == "true"
        elif isinstance(value, str) and kind == "integer" and value.lstrip("-").isdigit():
            args[name] = int(value)
    return args


def chat(url, messages, tools):
    body = {"model": "local", "messages": messages, "max_tokens": 8192, **({"tools": tools} if tools else {})}
    request = urllib.request.Request(url + "/chat/completions", json.dumps(body).encode(),
                                     {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=1800) as reply:
        return json.load(reply)


def make_room(messages):
    """Drops the oldest tool answers still shown, about a quarter of them."""
    shown = [m for m in messages if m["role"] == "tool" and not m["content"].startswith("[dropped")]
    for message in shown[:max(1, len(shown) // 4)]:
        message["content"] = "[dropped to make room; ask again if you need it]"


def run(db, log_path, task, url, steps, room=ROOM):
    ledger = Ledger(db)
    tools = [{"type": "function", "function": {"name": t["name"], "description": t.get("description", ""),
                                               "parameters": t["inputSchema"]}}
             for t in ledger.tools + READERS]
    shapes = {t["name"]: t["inputSchema"].get("properties", {}) for t in ledger.tools + READERS}
    messages = [{"role": "user", "content": task}]
    calls, seen = 0, {}
    with open(log_path, "a") as log:
        def note(**row):
            log.write(json.dumps(row) + "\n")
            log.flush()
        def turn(offered):
            reply = chat(url, messages, offered)
            message, usage = reply["choices"][0]["message"], reply.get("usage", {})
            note(usage=usage, said=message.get("content"), thought=message.get("reasoning_content"))
            wanted = message.get("tool_calls") or []
            messages.append({"role": "assistant", "content": message.get("content") or "",
                             **({"tool_calls": wanted} if wanted else {})})
            return message, usage, wanted
        note(task=task)
        while True:
            message, usage, wanted = turn(tools)
            if not wanted:
                return message.get("content") or ""
            if calls >= steps:
                # The endpoint refuses a history with a call left unanswered, so each gets a reply.
                messages += [{"role": "tool", "tool_call_id": want.get("id", ""),
                              "content": "not run: the call limit is reached"} for want in wanted]
                messages.append({"role": "user", "content": REPORT})
                if usage.get("prompt_tokens", 0) > room:
                    make_room(messages)
                return turn(None)[0].get("content") or ""
            for want in wanted:
                calls += 1
                name, text = want["function"]["name"], want["function"]["arguments"]
                try:
                    args = typed(json.loads(text) if isinstance(text, str) else text, shapes.get(name, {}))
                    answer = ledger.call(name, args)
                except (json.JSONDecodeError, KeyError, TypeError, ValueError) as why:
                    args, answer = text, f"the call was not understood: {why}"
                note(tool=name, args=args, answer=answer)
                same = seen[json.dumps([name, args, answer], sort_keys=True)] = \
                    seen.get(json.dumps([name, args, answer], sort_keys=True), 0) + 1
                if same >= GIVE_UP:
                    return "stopped: the same call got the same answer too often"
                if same > 1:
                    answer += f"\n[this exact call has now got this exact answer {same} times: change it]"
                if len(answer) > ANSWER_LIMIT:
                    answer = answer[:ANSWER_LIMIT] + f"\n[cut: {len(answer) - ANSWER_LIMIT} more characters]"
                messages.append({"role": "tool", "tool_call_id": want.get("id", ""), "content": answer})
            if usage.get("prompt_tokens", 0) > room:
                make_room(messages)


def count(paths):
    """Totals over logs: calls, proposals and how they were answered, and tokens."""
    rows = [json.loads(line) for path in paths for line in open(path)]
    calls = [r for r in rows if "tool" in r]
    proposals = [r for r in calls if r["tool"] == "propose"]
    first = {word: sum(bool(re.match(word + r"\b", r["answer"].split("\n", 1)[-1])) for r in proposals)
             for word in ("held", "refuted", "inconclusive", "unchecked")}
    traffic = sum(len(json.dumps(r["args"])) + len(r["answer"]) for r in calls)
    print(f"tool calls {len(calls)}, of them propose {len(proposals)}: {first}")
    print(f"tool traffic {traffic} characters; model turns {sum('usage' in r for r in rows)}, "
          f"tokens written {sum(r['usage'].get('completion_tokens', 0) for r in rows if 'usage' in r)}")


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--count":
        count(sys.argv[2:])
        sys.exit()
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    options = dict(zip(sys.argv[4::2], sys.argv[5::2]))
    text = sys.argv[3]
    print(run(sys.argv[1], sys.argv[2], open(text[1:]).read() if text.startswith("@") else text,
              options.get("--url", "http://127.0.0.1:8080/v1"), int(options.get("--steps", 40)),
              int(options.get("--room", ROOM))))
