"""Siyaj command line: check, serve, worker, feed, blocklist, brands."""
from __future__ import annotations

import argparse
import json
import sys

from .brands import BRANDS
from .engine import Engine
from .report import warning_sheet
from .request import RequestError
from .store import Store, apply_blocklist


def main(argv=None):
    ap = argparse.ArgumentParser(prog="siyaj", description="Siyaj — Arab brand impersonation shield")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check-url"); p.add_argument("url"); p.add_argument("--sheet", action="store_true")
    p.add_argument("--db", default="", help="apply this Siyaj DB's local blocklist")
    p = sub.add_parser("check-message"); p.add_argument("text")
    p.add_argument("--db", default="", help="apply this Siyaj DB's local blocklist")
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
    if args.cmd in ("check-url", "check-message") and args.db:
        import os
        if not os.path.exists(args.db):
            print(f"refused: db: no such Siyaj database {args.db!r}",
                  file=sys.stderr)
            return 3
        store = Store(args.db)
        engine = Engine.from_store(store) if store.list_brands() else Engine()
    if args.cmd == "check-url":
        verdict = Engine().check_url(args.url) if not args.db else \
            apply_blocklist(store, engine.check_url(args.url))
        print(warning_sheet(verdict) if args.sheet
              else json.dumps(verdict, ensure_ascii=False, indent=1))
    elif args.cmd == "check-message":
        if not args.db:
            verdict = Engine().check_message(args.text)
        else:
            verdict = engine.check_message(args.text)
            for uv in verdict["url_verdicts"]:
                apply_blocklist(store, uv)
            worst = max([v["score"] for v in verdict["url_verdicts"]],
                        default=0.0)
            if worst > verdict["score"]:
                verdict["score"] = worst
                verdict["band"] = ("high" if worst >= 0.75 else
                                   "review" if worst >= 0.45 else "low")
        print(json.dumps(verdict, ensure_ascii=False, indent=1))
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
