"""SQLite persistence: brands, verdicts, incidents, blocklist, audit log.

Self-hosted by design: a bank or ministry runs Siyaj inside its own
network; reported customer messages never leave the building.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time

from .request import INCIDENT_STATUSES, RequestError, validate_brand_fields

SCHEMA = """
CREATE TABLE IF NOT EXISTS brands (
  id INTEGER PRIMARY KEY, name_en TEXT, name_ar TEXT,
  domains TEXT, tokens TEXT, variants TEXT, created REAL);
CREATE TABLE IF NOT EXISTS verdicts (
  id INTEGER PRIMARY KEY, ts REAL, input TEXT, kind TEXT, score REAL,
  band TEXT, brand TEXT, position TEXT, detail TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY, ts REAL, host TEXT, brand TEXT, score REAL,
  status TEXT DEFAULT 'open', assignee TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS blocklist (
  host TEXT PRIMARY KEY, reason TEXT, added REAL, expires REAL);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY, ts REAL, kind TEXT, payload TEXT,
  status TEXT DEFAULT 'pending', result TEXT);
"""


class Store:
    def __init__(self, path: str = "siyaj.db"):
        self._lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self._lock:
            self.db.executescript(SCHEMA)
            self.db.commit()

    def _write(self, sql, params=()):
        with self._lock:
            cur = self.db.execute(sql, params)
            self.db.commit()
            return cur.lastrowid

    def _read(self, sql, params=()):
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, params).fetchall()]

    # brands -------------------------------------------------------------
    def seed_brands(self, brands):
        if self._read("SELECT COUNT(*) c FROM brands")[0]["c"]:
            return 0
        for b in brands:
            self.add_brand(b.name_en, b.name_ar, b.domains, b.tokens, b.variants)
        return len(brands)

    def add_brand(self, name_en, name_ar, domains, tokens, variants):
        # Validated + normalized at the store door too (0.4.0), so no
        # caller can persist a registry entry that silently never matches
        # or exempts by substring. Duplicate names/domains are refused:
        # an official domain claimed by two brands is ambiguous whitelist.
        brand = validate_brand_fields(name_en, name_ar, domains, tokens,
                                      variants)
        for row in self.list_brands():
            if row["name_en"].lower() == brand["name_en"].lower():
                raise RequestError("name_en", "brand already registered")
            clash = set(row["domains"]) & set(brand["domains"])
            if clash:
                raise RequestError(
                    "domains", f"{sorted(clash)[0]} already registered "
                               f"to {row['name_en']}")
        return self._write(
            "INSERT INTO brands(name_en,name_ar,domains,tokens,variants,created)"
            " VALUES(?,?,?,?,?,?)",
            (brand["name_en"], brand["name_ar"], json.dumps(brand["domains"]),
             json.dumps(brand["tokens"]), json.dumps(brand["variants"]),
             time.time()))

    def list_brands(self):
        rows = self._read("SELECT * FROM brands ORDER BY name_en")
        for r in rows:
            for k in ("domains", "tokens", "variants"):
                r[k] = json.loads(r[k])
        return rows

    # verdicts / incidents ----------------------------------------------
    def record_verdict(self, inp, kind, score, band, brand, position, detail, source):
        return self._write(
            "INSERT INTO verdicts(ts,input,kind,score,band,brand,position,detail,source)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (time.time(), inp, kind, score, band, brand, position,
             json.dumps(detail, ensure_ascii=False), source))

    def recent_verdicts(self, limit=50):
        return self._read("SELECT * FROM verdicts ORDER BY id DESC LIMIT ?", (limit,))

    def open_incident(self, host, brand, score):
        existing = self._read(
            "SELECT id FROM incidents WHERE host=? AND status='open'", (host,))
        if existing:
            return existing[0]["id"]
        return self._write(
            "INSERT INTO incidents(ts,host,brand,score) VALUES(?,?,?,?)",
            (time.time(), host, brand, score))

    def list_incidents(self, status=None):
        if status:
            return self._read("SELECT * FROM incidents WHERE status=? ORDER BY score DESC", (status,))
        return self._read("SELECT * FROM incidents ORDER BY id DESC LIMIT 200")

    def set_incident(self, incident_id, status, assignee=None, note=None):
        if status not in INCIDENT_STATUSES:
            raise RequestError("status", "must be one of "
                                         + ", ".join(INCIDENT_STATUSES))
        with self._lock:
            cur = self.db.execute(
                "UPDATE incidents SET status=?, assignee=COALESCE(?,assignee),"
                " note=COALESCE(?,note) WHERE id=?",
                (status, assignee, note, incident_id))
            self.db.commit()
            return cur.rowcount

    # blocklist ----------------------------------------------------------
    def block(self, host, reason, ttl_days=90):
        host = host.strip().lower().rstrip(".")
        now = time.time()
        self._write("INSERT OR REPLACE INTO blocklist(host,reason,added,expires)"
                    " VALUES(?,?,?,?)", (host, reason, now, now + ttl_days * 86400))

    def is_blocked(self, host):
        host = host.strip().lower().rstrip(".")
        rows = self._read("SELECT host FROM blocklist WHERE host=? AND expires>?",
                          (host, time.time()))
        return bool(rows)

    def export_blocklist(self, fmt="hosts"):
        rows = self._read("SELECT host,reason FROM blocklist WHERE expires>? ORDER BY host",
                          (time.time(),))
        if fmt == "json":
            return json.dumps(rows, ensure_ascii=False, indent=1)
        if fmt == "rpz":
            lines = ["; Siyaj RPZ export"]
            lines += [f"{r['host']} CNAME ." for r in rows]
            lines += [f"*.{r['host']} CNAME ." for r in rows]
            return "\n".join(lines) + "\n"
        return "\n".join(f"0.0.0.0 {r['host']}" for r in rows) + ("\n" if rows else "")

    # jobs / audit / metrics --------------------------------------------
    def enqueue(self, kind, payload):
        return self._write("INSERT INTO jobs(ts,kind,payload) VALUES(?,?,?)",
                           (time.time(), kind, json.dumps(payload, ensure_ascii=False)))

    def next_job(self):
        rows = self._read("SELECT * FROM jobs WHERE status='pending' ORDER BY id LIMIT 1")
        if not rows:
            return None
        job = rows[0]
        self._write("UPDATE jobs SET status='running' WHERE id=?", (job["id"],))
        job["payload"] = json.loads(job["payload"])
        return job

    def finish_job(self, job_id, result):
        self._write("UPDATE jobs SET status='done', result=? WHERE id=?",
                    (json.dumps(result, ensure_ascii=False), job_id))

    def fail_job(self, job_id, error):
        self._write("UPDATE jobs SET status='failed', result=? WHERE id=?",
                    (json.dumps({"error": str(error)}, ensure_ascii=False),
                     job_id))

    def audit(self, actor, action, detail=""):
        self._write("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
                    (time.time(), actor, action, detail))

    def metrics(self):
        def one(sql):
            return self._read(sql)[0]["c"]
        return {
            "brands": one("SELECT COUNT(*) c FROM brands"),
            "verdicts": one("SELECT COUNT(*) c FROM verdicts"),
            "verdicts_high": one("SELECT COUNT(*) c FROM verdicts WHERE band='high'"),
            "incidents_open": one("SELECT COUNT(*) c FROM incidents WHERE status='open'"),
            "blocklist": one("SELECT COUNT(*) c FROM blocklist"),
            "jobs_pending": one("SELECT COUNT(*) c FROM jobs WHERE status='pending'"),
        }
