"""HomeSing MCP exporter. Python 3.11+, standard library only."""
import json
import os
import time
import urllib.request as http
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from homesing import collect_homesing


class NoRedirect(http.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def call(name):
    url = os.environ["MCP_URL"]
    target = urlsplit(url)
    if target.scheme not in ("https", "http") or not target.hostname or target.username or target.query or target.fragment:
        raise ValueError("invalid MCP_URL")
    token = Path(os.environ["MCP_AUTH_FILE"]).read_text().strip()
    if not token or len(token.splitlines()) != 1:
        raise ValueError("invalid authorization")
    args = {"include_plugins": True} if name == "router_status" else {}
    body = dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name=name, arguments=args))
    req = http.Request(url, json.dumps(body).encode(), headers={
        "Authorization": token, "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream"})
    client = http.build_opener(http.ProxyHandler({}), NoRedirect())
    with client.open(req, timeout=4) as resp:
        return json.loads(json.loads(resp.read(2**21))["result"]["content"][0]["text"])


def scrape():
    lines = []
    seen = set()

    def emit(key, value, **labels):
        if isinstance(value, (int, float)):
            if key == "homesing_crash_count":
                key = "homesing_crashes_total"
            if key not in seen:
                seen.add(key)
                kind = "counter" if key.endswith("_total") else "gauge"
                help_text = key.removeprefix("homesing_").replace("_", " ")
                lines.extend([f"# HELP {key} HomeSing {help_text}.", f"# TYPE {key} {kind}"])
            suffix = '{node="' + labels["node"] + '"}' if labels else ""
            lines.append(f"{key}{suffix} {float(value)}")

    try:
        collect_homesing(call("router_status"), emit)
    except Exception:
        lines.clear()
        emit("homesing_summary_ok", 0)
    try:
        ad = call("adblock_status")["adblock"]
        for key in ("blocked_today", "allowed_today", "blocklist_domains", "enabled", "capture_active"):
            emit("homesing_native_" + key, ad.get(key))
        emit("homesing_native_ok", 1)
    except Exception:
        emit("homesing_native_ok", 0)
    return ("\n".join(lines) + "\n").encode()


class Metrics(BaseHTTPRequestHandler):
    cached = b""
    until = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/metrics":
            self.send_error(404)
            return
        if time.monotonic() >= Metrics.until:
            Metrics.cached = scrape()
            Metrics.until = time.monotonic() + 10
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(self.cached)))
        self.end_headers()
        self.wfile.write(self.cached)


if __name__ == "__main__":
    HTTPServer((os.getenv("LISTEN", "127.0.0.1"), int(os.getenv("PORT", "9816"))), Metrics).serve_forever()
