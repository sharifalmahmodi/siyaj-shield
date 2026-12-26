"""Blocklist-enforcement benchmark (0.5.0), preregistered before measuring.

Legacy column: measured live on unmodified 0.4.0 (real threaded server +
SQLite, 2026-12-26): blocked quiet-example.com scored single 1.0 but
batch 0.5938, message-embedded 0.5938, subdomain login.quiet-example.com
0.735 (not blocked), feed-door engine 0.5938; parse_block accepted
evil#.com, evil;.com, localhost, -evil.com, evil-.com and the hosts
export carried the corrupt line verbatim.

Fixed column: measured live below against the current code — real HTTP
server, real feed ingest from a local feed server, controls included.
Writes docs/blocklist-enforcement.json.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from siyaj.brands import BRANDS          # noqa: E402
from siyaj.engine import Engine          # noqa: E402
from siyaj.request import RequestError, parse_block  # noqa: E402
from siyaj.server import make_handler    # noqa: E402
from siyaj.store import Store            # noqa: E402
from siyaj.worker import ingest_feed     # noqa: E402

LEGACY = {
    "single": 1.0, "batch": 0.5938, "message": 0.5938,
    "subdomain_single": 0.735, "feed_door": 0.5938,
    "invalid_hosts_accepted": ["evil#.com", "evil;.com", "localhost",
                               "-evil.com", "evil-.com"],
}


def main() -> int:
    tmp = tempfile.mktemp(suffix=".db")
    store = Store(tmp)
    store.seed_brands(BRANDS)
    engine = Engine.from_store(store)
    srv = ThreadingHTTPServer(("127.0.0.1", 0),
                              make_handler(store, engine, "tok"))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def post(path, body):
        req = urllib.request.Request(
            base + path, method="POST", data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer tok"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())

    post("/api/block", {"host": "quiet-example.com", "reason": "analyst"})
    fixed = {
        "single": post("/api/check/url",
                       {"url": "https://quiet-example.com/login"})["score"],
        "batch": post("/api/check/batch",
                      {"urls": ["https://quiet-example.com/login"]}
                      )["verdicts"][0]["score"],
        "message": post("/api/check/message",
                        {"text": "حدّث حسابك https://quiet-example.com/login"}
                        )["score"],
        "subdomain_single": post(
            "/api/check/url",
            {"url": "https://login.quiet-example.com/login"})["score"],
    }

    class Feed(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b"https://quiet-example.com/login\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    feed = ThreadingHTTPServer(("127.0.0.1", 0), Feed)
    threading.Thread(target=feed.serve_forever, daemon=True).start()
    out = ingest_feed(store, engine,
                      f"http://127.0.0.1:{feed.server_address[1]}/feed.txt")
    fixed["feed_high"] = out["high"]
    fixed["feed_recorded_score"] = store.recent_verdicts(1)[0]["score"]

    refused = []
    for h in LEGACY["invalid_hosts_accepted"]:
        try:
            parse_block({"host": h})
        except RequestError:
            refused.append(h)
    fixed["invalid_hosts_refused"] = refused

    # Controls: unblocked benign unchanged vs raw engine; blocking a
    # subdomain must not block parent/siblings; official stays exempt
    # until explicitly blocked, then the explicit block wins (declared).
    benign = "https://example.org/login"
    fixed["control_benign_api"] = post("/api/check/url", {"url": benign})["score"]
    fixed["control_benign_engine"] = engine.check_url(benign)["score"]
    store.block("login.only-sub.example", "analyst")
    fixed["control_parent_blocked"] = store.is_blocked("only-sub.example")
    fixed["control_sibling_blocked"] = store.is_blocked("mail.only-sub.example")
    fixed["control_sub_blocked"] = store.is_blocked("login.only-sub.example")
    fixed["control_deeper_blocked"] = store.is_blocked("x.login.only-sub.example")
    official = post("/api/check/url",
                    {"url": "https://www.alrajhibank.com.sa/login"})
    fixed["control_official_score"] = official["score"]
    post("/api/block", {"host": "alrajhibank.com.sa", "reason": "compromised"})
    fixed["explicit_official_block_score"] = post(
        "/api/check/url", {"url": "https://www.alrajhibank.com.sa/login"})["score"]

    srv.shutdown()
    feed.shutdown()
    os.unlink(tmp)
    result = {"legacy_0.4.0": LEGACY, "fixed": fixed,
              "note": "batch remains stateless (no verdict/incident rows) "
                      "but enforcement is identical; explicit analyst "
                      "block wins over official exemption (declared)"}
    out_path = os.path.join(os.path.dirname(__file__), "..", "docs",
                            "blocklist-enforcement.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=1)
    print(json.dumps(result, ensure_ascii=False, indent=1))
    ok = (all(fixed[k] == 1.0 for k in
              ("single", "batch", "message", "subdomain_single",
               "feed_recorded_score", "explicit_official_block_score"))
          and fixed["feed_high"] == 1
          and len(refused) == len(LEGACY["invalid_hosts_accepted"])
          and fixed["control_benign_api"] == fixed["control_benign_engine"]
          and not fixed["control_parent_blocked"]
          and not fixed["control_sibling_blocked"]
          and fixed["control_sub_blocked"]
          and fixed["control_deeper_blocked"]
          and fixed["control_official_score"] == 0.0)
    print("ALL BARS PASS" if ok else "BAR FAILURE")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
