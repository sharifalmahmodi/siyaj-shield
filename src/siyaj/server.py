"""HTTP API + Arabic RTL analyst console (stdlib only, self-hosted).

Auth: bearer token from SIYAJ_TOKEN; if unset, the server binds localhost
only and warns. Never expose an unauthenticated Siyaj to a network: the
console shows reported customer messages.
"""
from __future__ import annotations

import hmac
import html
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .brands import BRANDS
from .engine import Engine
from .request import (RequestError, parse_batch, parse_block,
                      parse_brand_payload, parse_check_message,
                      parse_check_url, parse_feed_job,
                      parse_incident_status, parse_json_body)
from .store import Store, apply_blocklist

CONSOLE = """<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>سياج — وحدة تحكم المحلل</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:2rem}}
.card{{background:#1e293b;border-radius:12px;padding:1rem 1.25rem;margin:1rem 0}}
h1{{color:#38bdf8}} table{{width:100%;border-collapse:collapse}}
td,th{{padding:.4rem .6rem;border-bottom:1px solid #334155;text-align:right}}
.high{{color:#f87171;font-weight:700}} .review{{color:#fbbf24}} .low{{color:#34d399}}
code{{direction:ltr;unicode-bidi:embed}}</style></head><body>
<h1>🛡 سياج Siyaj — حماية العلامات العربية من الانتحال</h1>
<div class="card"><b>المؤشرات:</b> {metrics}</div>
<div class="card"><h2>حوادث مفتوحة</h2><table><tr><th>النطاق</th><th>العلامة</th><th>الدرجة</th><th>الحالة</th></tr>{incidents}</table></div>
<div class="card"><h2>أحدث الأحكام</h2><table><tr><th>المدخل</th><th>النوع</th><th>الدرجة</th><th>النطاق</th><th>العلامة</th></tr>{verdicts}</table></div>
</body></html>"""


def make_handler(store: Store, engine: Engine, token: str | None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet; audit log is the record
            pass

        def _send(self, code, body, ctype="application/json"):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _auth(self):
            if not token:
                return True
            return hmac.compare_digest(
                self.headers.get("Authorization") or "", f"Bearer {token}")

        def _json_body(self):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise RequestError("body", "invalid Content-Length") from None
            if n < 0 or n > 16 * 1024 * 1024:
                raise RequestError("body", "request body too large")
            return parse_json_body(self.rfile.read(n) if n else b"")

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/health":
                return self._send(200, json.dumps({"ok": True, "ts": time.time()}))
            if not self._auth():
                return self._send(401, json.dumps({"error": "unauthorized"}))
            if path == "/":
                m = store.metrics()
                metrics = " · ".join(f"{k}: {v}" for k, v in m.items())
                inc = "".join(
                    f"<tr><td><code>{html.escape(i['host'])}</code></td>"
                    f"<td>{html.escape(i['brand'] or '')}</td>"
                    f"<td class='high'>{i['score']:.2f}</td><td>{i['status']}</td></tr>"
                    for i in store.list_incidents("open")) or "<tr><td colspan=4>لا حوادث</td></tr>"
                ver = "".join(
                    f"<tr><td><code>{html.escape((v['input'] or '')[:60])}</code></td>"
                    f"<td>{v['kind']}</td><td>{v['score']:.2f}</td>"
                    f"<td class='{v['band']}'>{v['band']}</td>"
                    f"<td>{html.escape(v['brand'] or '')}</td></tr>"
                    for v in store.recent_verdicts(20))
                return self._send(200, CONSOLE.format(metrics=metrics, incidents=inc,
                                                      verdicts=ver), "text/html")
            if path == "/api/metrics":
                return self._send(200, json.dumps(store.metrics()))
            if path == "/api/brands":
                return self._send(200, json.dumps(store.list_brands(), ensure_ascii=False))
            if path == "/api/incidents":
                return self._send(200, json.dumps(store.list_incidents(), ensure_ascii=False))
            if path == "/api/blocklist":
                fmt = parse_qs(urlparse(self.path).query).get("format", ["hosts"])[0]
                if fmt not in ("hosts", "rpz", "json"):
                    return self._send(400, json.dumps(
                        {"error": "format: must be hosts, rpz or json",
                         "field": "format"}))
                return self._send(200, store.export_blocklist(fmt), "text/plain")
            return self._send(404, json.dumps({"error": "not found"}))

        def do_POST(self):
            if not self._auth():
                return self._send(401, json.dumps({"error": "unauthorized"}))
            path = urlparse(self.path).path
            try:
                body = self._json_body()
                if path == "/api/check/url":
                    url = parse_check_url(body)
                    verdict = apply_blocklist(store, engine.check_url(url))
                    host = verdict["host"]
                    store.record_verdict(url, "url", verdict["score"],
                                         verdict["band"], verdict["brand"],
                                         verdict["position"], verdict, "api")
                    if verdict["band"] == "high" and (not verdict["official"]
                                                   or verdict["blocked"]):
                        store.open_incident(host, verdict["brand"], verdict["score"])
                    return self._send(200, json.dumps(verdict, ensure_ascii=False))
                if path == "/api/check/message":
                    text = parse_check_message(body)
                    verdict = engine.check_message(text)
                    for uv in verdict["url_verdicts"]:
                        apply_blocklist(store, uv)
                    worst = max([v["score"] for v in verdict["url_verdicts"]],
                                default=0.0)
                    if worst > verdict["score"]:
                        verdict["score"] = worst
                        verdict["band"] = ("high" if worst >= 0.75 else
                                           "review" if worst >= 0.45 else "low")
                    store.record_verdict(text[:500], "message", verdict["score"],
                                         verdict["band"], None, None, verdict, "api")
                    return self._send(200, json.dumps(verdict, ensure_ascii=False))
                if path == "/api/check/batch":
                    # Batch stays stateless (no verdict/incident rows,
                    # declared) but blocklist enforcement is identical
                    # to the single-check door (0.5.0).
                    out = [apply_blocklist(store, engine.check_url(u))
                           for u in parse_batch(body)]
                    return self._send(200, json.dumps({"verdicts": out}, ensure_ascii=False))
                if path == "/api/brands":
                    brand = parse_brand_payload(body)
                    bid = store.add_brand(brand["name_en"], brand["name_ar"],
                                          brand["domains"], brand["tokens"],
                                          brand["variants"])
                    # Live immediately: reload so the new brand is scored
                    # against without a restart (0.4.0).
                    count = engine.reload_from_store(store)
                    store.audit("api", "brand.add", brand["name_en"])
                    return self._send(201, json.dumps(
                        {"id": bid, "brands": count, "live": True}))
                if path == "/api/block":
                    host, reason = parse_block(body)
                    store.block(host, reason)
                    store.audit("api", "block", host)
                    return self._send(200, json.dumps({"blocked": host}))
                if path == "/api/incidents/status":
                    req = parse_incident_status(body)
                    if not store.set_incident(req["id"], req["status"],
                                              req["assignee"], req["note"]):
                        return self._send(404, json.dumps(
                            {"error": "id: no such incident", "field": "id"}))
                    store.audit("api", "incident.status", str(req["id"]))
                    return self._send(200, json.dumps({"ok": True}))
                if path == "/api/jobs/feed":
                    jid = store.enqueue("feed", {"url": parse_feed_job(body)})
                    return self._send(202, json.dumps({"job": jid}))
            except RequestError as exc:
                return self._send(400, json.dumps(
                    {"error": str(exc), "field": exc.field}, ensure_ascii=False))
            return self._send(404, json.dumps({"error": "not found"}))

    return Handler


def serve(host="127.0.0.1", port=8790, db="siyaj.db"):
    token = os.environ.get("SIYAJ_TOKEN")
    if not token and host not in ("127.0.0.1", "localhost"):
        raise SystemExit("SIYAJ_TOKEN must be set before binding a non-localhost address")
    store = Store(db)
    store.seed_brands(BRANDS)
    engine = Engine.from_store(store)
    server = ThreadingHTTPServer((host, port), make_handler(store, engine, token))
    print(f"Siyaj console http://{host}:{port}/  (auth={'on' if token else 'OFF-localhost'})")
    server.serve_forever()
