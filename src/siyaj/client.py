"""Python SDK for a running Siyaj server (stdlib only)."""
from __future__ import annotations

import json
import os
import urllib.error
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
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read().decode()).get("error", "")
            except Exception:
                detail = ""
            raise ValueError(f"siyaj server refused ({exc.code}): {detail}") from None

    def check_url(self, url):
        if not isinstance(url, str) or not url.strip():
            raise ValueError("url: must be a non-empty string")
        return self._call("POST", "/api/check/url", {"url": url})

    def check_message(self, text):
        if not isinstance(text, str) or not text.strip():
            raise ValueError("text: must be a non-empty string")
        return self._call("POST", "/api/check/message", {"text": text})

    def check_batch(self, urls):
        if isinstance(urls, str) or not isinstance(urls, (list, tuple)) \
                or not urls or len(urls) > 1000 \
                or not all(isinstance(u, str) for u in urls):
            raise ValueError("urls: must be a list of 1-1000 URL strings")
        return self._call("POST", "/api/check/batch",
                          {"urls": list(urls)})["verdicts"]

    def metrics(self):
        return self._call("GET", "/api/metrics")

    def incidents(self):
        return self._call("GET", "/api/incidents")

    def block(self, host, reason="analyst"):
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host: must be a non-empty string")
        return self._call("POST", "/api/block", {"host": host, "reason": reason})
