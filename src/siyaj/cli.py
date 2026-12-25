"""Siyaj command line: check, serve, worker, feed, blocklist, brands."""
from __future__ import annotations

import argparse
import json
import sys

from .brands import BRANDS
from .engine import Engine
from .report import warning_sheet
from .request import RequestError
from .store import Store


def main(argv=None):
    ap = argparse.ArgumentParser(prog="siyaj", description="Siyaj — Arab brand impersonation shield")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check-url"); p.add_argument("url"); p.add_argument("--sheet", action="store_true")
    p = sub.add_parser("check-message"); p.add_argument("text")
    p = sub.add_parser("serve"); p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8790); p.add_argument("--db", default="siyaj.db")
    p = sub.add_parser("worker"); p.add_argument("--db", default="siyaj.db")
    p.add_argument("--once", action="store_true")
    p = sub.add_parser("feed"); p.add_argument("--db", default="siyaj.db")
    p.add_argument("--url", default="")
    p = sub.add_parser("blocklist"); p.add_argument("--db", default="siyaj.db")
    p.add_argument("--format", choices=["hosts", "rpz", "json"], default="hosts")
    sub.add_parser("brands")

    args = ap.parse_args(argv)
    try:
        return _run(args)
    except RequestError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3


def _run(args):
    if args.cmd == "check-url":
        verdict = Engine().check_url(args.url)
        print(warning_sheet(verdict) if args.sheet
              else json.dumps(verdict, ensure_ascii=False, indent=1))
    elif args.cmd == "check-message":
        print(json.dumps(Engine().check_message(args.text), ensure_ascii=False, indent=1))
    elif args.cmd == "serve":
        from .server import serve
        serve(args.host, args.port, args.db)
    elif args.cmd == "worker":
        from .worker import run_worker
        run_worker(args.db, once=args.once)
    elif args.cmd == "feed":
        from .worker import DEFAULT_FEED, ingest_feed
        store = Store(args.db); store.seed_brands(BRANDS)
        print(json.dumps(ingest_feed(store, Engine.from_store(store),
                                     args.url or DEFAULT_FEED), indent=1))
    elif args.cmd == "blocklist":
        sys.stdout.write(Store(args.db).export_blocklist(args.format))
    elif args.cmd == "brands":
        for b in BRANDS:
            print(f"{b.name_en} | {b.name_ar} | {', '.join(b.domains)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
