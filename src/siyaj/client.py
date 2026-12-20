"""Python SDK for a running Siyaj server (stdlib only)."""
from __future__ import annotations

import json
import os
import urllib.request


class SiyajClient:
    def __init__(self, base_url="http://127.0.0.1:8790", token=None):
        self.base = base_url.rstrip("/")
        self.token = token or os.environ.get("SIYAJ_TOKEN")

    def _call(self, method, path, body=None):
        req = urllib.request.Request(
            self.base + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())

    def check_url(self, url):
        return self._call("POST", "/api/check/url", {"url": url})

    def check_message(self, text):
        return self._call("POST", "/api/check/message", {"text": text})

    def check_batch(self, urls):
        return self._call("POST", "/api/check/batch", {"urls": urls})["verdicts"]

    def metrics(self):
        return self._call("GET", "/api/metrics")

    def incidents(self):
        return self._call("GET", "/api/incidents")

    def block(self, host, reason="analyst"):
        return self._call("POST", "/api/block", {"host": host, "reason": reason})
