"""Background worker: threat-feed ingestion and queue processing.

Feeds are fetched from operator-configured URLs only (default: OpenPhish
free feed). Feed URLs are scored, never visited. Respect each feed's
terms; Siyaj does not redistribute feed contents.
"""
from __future__ import annotations

import time
import urllib.request

from .engine import Engine
from .request import RequestError
from .store import Store, apply_blocklist

DEFAULT_FEED = "https://openphish.com/feed.txt"


def ingest_feed(store: Store, engine: Engine, url: str = DEFAULT_FEED,
                limit: int = 5000) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "siyaj/0.5"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        lines = resp.read().decode("utf-8", "replace").splitlines()
    urls = [l.strip() for l in lines if l.strip().startswith("http")][:limit]
    high = review = skipped = 0
    for u in urls:
        try:
            v = apply_blocklist(store, engine.check_url(u))
        except RequestError:
            # One malformed feed line (e.g. invalid port) is counted and
            # skipped; before 0.4.0 it raised and killed the whole ingest.
            skipped += 1
            continue
        store.record_verdict(u, "url", v["score"], v["band"], v["brand"],
                             v["position"], v, "feed")
        if v["band"] == "high":
            high += 1
            store.open_incident(v["host"], v["brand"], v["score"])
        elif v["band"] == "review":
            review += 1
    store.audit("worker", "feed.ingest", f"{url} n={len(urls)} high={high}")
    return {"feed": url, "urls": len(urls), "high": high, "review": review,
            "skipped_malformed": skipped}


def run_worker(db="siyaj.db", once=False, poll_seconds=5):
    store = Store(db)
    engine = Engine.from_store(store)
    while True:
        job = store.next_job()
        if job:
            try:
                payload = job["payload"] if isinstance(job["payload"], dict) else {}
                if job["kind"] == "feed":
                    result = ingest_feed(store, engine,
                                         payload.get("url") or DEFAULT_FEED)
                else:
                    raise ValueError(f"unknown job {job['kind']}")
            except Exception as exc:  # job fails by name, never stuck running
                store.fail_job(job["id"], f"{type(exc).__name__}: {exc}")
                print(f"job {job['id']} {job['kind']}: failed {exc}")
            else:
                store.finish_job(job["id"], result)
                print(f"job {job['id']} {job['kind']}: {result}")
        elif once:
            return
        else:
            time.sleep(poll_seconds)
