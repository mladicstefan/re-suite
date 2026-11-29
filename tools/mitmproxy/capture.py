"""What `ledger-capture proxy` runs in mitmproxy.

A connection goes only to an address in `ledger_reach`; any other is refused before
mitmproxy looks its name up or opens it. Each exchange, each refused address and the
address mitmproxy listens on are written as one JSON line to the standard output
mitmproxy started with. The capture file itself is ledger-capture's: it reads these
lines, keeps what fits and writes the file.
"""

import base64
import json
import os
import re
import sys
import threading
import zlib
from compression import zstd

import brotli
from mitmproxy import ctx, version

# ledger-capture reads what was standard output; mitmproxy's own messages go to
# standard error from here on.
OUT = os.fdopen(os.dup(1), "wb")
os.dup2(2, 1)

# Text with these in it is written as base64, so a line stays near its body's size.
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def say(kind, what):
    # A name or header that is not UTF-8 comes as lone surrogates; they become "?".
    line = json.dumps({kind: what}, ensure_ascii=False).encode("utf-8", "replace")
    OUT.write(line + b"\n")
    OUT.flush()


def decoded(raw, coding, limit):
    """`raw` without its content coding, or None when that is over `limit` bytes.
    A coding this does not know, or a body that does not decode, is kept as it came."""
    try:
        match coding:
            case "gzip" | "x-gzip" | "deflate":
                # 32 + 15: a gzip or a zlib header, whichever it has.
                data = zlib.decompressobj(47).decompress(raw, limit + 1)
            case "br":
                data = brotli.Decompressor().process(raw, output_buffer_limit=limit + 1)
            case "zstd":
                data = zstd.ZstdDecompressor().decompress(raw, max_length=limit + 1)
            case _:
                data = raw
    except (zlib.error, brotli.error, zstd.ZstdError):
        data = raw
    return data if len(data) <= limit else None


def body(message, limit):
    # None when there is none, or when it was over the limit and passed on unread.
    if not message.raw_content:
        return None
    coding = message.headers.get("content-encoding", "").strip().lower()
    data = decoded(message.raw_content, coding, limit)
    if data is None:
        return None
    try:
        text = data.decode("utf-8")
        if not CONTROL.search(text):
            return {"text": text}
    except UnicodeDecodeError:
        pass
    return {"base64": base64.b64encode(data).decode("ascii")}


def message(m, limit):
    headers = [{"name": n, "value": v} for n, v in m.headers.items(multi=True)]
    return {"headers": headers, "body": body(m, limit)}


class Capture:
    def __init__(self):
        self.reach = set()
        self.blocked = set()
        self.limit = 0

    def load(self, loader):
        loader.add_option(
            "ledger_reach", str, "[]", "Where a connection may go, as JSON [host, port] pairs."
        )

    def configure(self, updated):
        self.reach = {(h.lower(), p) for h, p in json.loads(ctx.options.ledger_reach)}
        # Bodies over this are streamed and never held, so none larger is kept.
        self.limit = int(ctx.options.stream_large_bodies or 0)

    def running(self):
        host, port, *_ = ctx.master.addons.get("proxyserver").listen_addrs()[0]
        say("ready", {"version": version.VERSION, "listening": [host, port]})
        threading.Thread(target=self.watch, daemon=True).start()

    def watch(self):
        # ledger-capture holds the other end of standard input. It closes it to end
        # the capture, and it is closed when ledger-capture ends in any way.
        sys.stdin.buffer.read()
        ctx.master.shutdown()

    def server_connect(self, data):
        # Every connection mitmproxy opens passes here first; the name is looked up
        # and the connection opened only after this returns without an error.
        host, port, *_ = data.server.address
        if (host.lower(), port) in self.reach:
            return
        data.server.error = f"{host}:{port} is not an address the person approved"
        if (host.lower(), port) not in self.blocked:
            self.blocked.add((host.lower(), port))
            say("blocked", {"host": host.lower(), "port": port})

    def response(self, flow):
        self.exchange(flow)

    def error(self, flow):
        if flow.response is None:
            self.exchange(flow)

    def exchange(self, flow):
        request = {"method": flow.request.method, "url": flow.request.url}
        request |= message(flow.request, self.limit)
        response = None
        if flow.response is not None:
            response = {"status": flow.response.status_code}
            response |= message(flow.response, self.limit)
        exchange = {"request": request, "response": response}
        say("exchange", {"at": flow.request.timestamp_start, "exchange": exchange})


addons = [Capture()]
