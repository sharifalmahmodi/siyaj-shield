"""Registry & request-contract benchmark for Siyaj (added 2026-12-25, v0.4.0).

Pre-registered before implementation (gap by code inspection, no spot
probes). Legacy behaviour is a LABELLED in-script reproduction of the
0.3.0 paths: brand payloads stored verbatim via json round-trip and read
back as a raw Brand (``LegacyBrand`` below replicates the 0.3.0
``all_tokens``; the scoring core is unchanged), an engine built before the
brand insert, ``body["urls"][:1000]`` iteration, ``urlparse(...).port``
raising, and a feed job left ``running`` when ingest raised. Fixed
behaviour is measured through the real 0.4.0 parsers, store, engine,
worker (feed fetch stubbed locally — no network) and HTTP handler on an
ephemeral localhost port.

Harm/attack inputs are generated from the registry (synthetic, disclosed);
the benign control side is real Tranco top-20k hosts, as in
scripts/benchmark.py. Headline TAQLID/model AUCs are declared unchanged
and NOT re-run; the benign >=0.75 share control is re-run.

Usage: python scripts/registry_contract_benchmark.py
       [--tranco data/tranco.zip] [--out docs/registry-contract.json]
"""
import argparse
import http.client
import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from urllib.parse import urlparse

sys.path.insert(0, "src")
from siyaj import worker as worker_mod
from siyaj.brands import BRANDS, OFFICIAL_DOMAINS, Brand
from siyaj.engine import Engine
from siyaj.request import (RequestError, parse_batch, parse_block,
                           parse_brand_payload, parse_check_message,
                           parse_check_url, parse_feed_job,
                           parse_incident_status, parse_json_body)
from siyaj.server import make_handler
from siyaj.store import Store
from siyaj.taqlid import score_host, score_url

VALID_BRAND = {"name_en": "MyBank", "name_ar": "بنك ماي",
               "domains": ["mybank.example"], "tokens": ["mybank"],
               "variants": ["my-bank"]}


class LegacyBrand:
    """0.3.0 Brand as list_brands returned it: fields exactly as stored."""

    def __init__(self, name_en, name_ar, domains, tokens, variants):
        self.name_en, self.name_ar = name_en, name_ar
        self.domains, self.tokens, self.variants = domains, tokens, variants

    @property
    def all_tokens(self):
        seen, out = set(), []
        for t in self.tokens + self.variants:
            t = t.lower()
            if t not in seen:
                seen.add(t)
                out.append(t)
        return out


def legacy_brand_accepted(payload):
    """0.3.0 add_brand: json.dumps anything; list_brands: json.loads it."""
    stored = {k: json.loads(json.dumps(payload.get(k)))
              for k in ("domains", "tokens", "variants")}
    return LegacyBrand(payload.get("name_en"), payload.get("name_ar", ""),
                       stored["domains"], stored["tokens"],
                       stored["variants"] or [])


def classify_legacy(fn):
    try:
        fn()
        return "silently accepted"
    except Exception as exc:  # unnamed crash: connection dropped / traceback
        return f"unnamed crash ({type(exc).__name__})"


def invalid_grid(store):
    """(name, fixed_callable, legacy_callable) one-field mutations."""
    def brand(**mut):
        payload = dict(VALID_BRAND)
        payload.update(mut)
        return payload

    cases = []
    def add(name, fixed, legacy):
        cases.append((name, fixed, legacy))

    brand_mutations = [
        ("domains as string", {"domains": "mybank.example"}),
        ("tokens as string", {"tokens": "mybank"}),
        ("variants as string", {"variants": "my-bank"}),
        ("domains empty list", {"domains": []}),
        ("tokens empty list", {"tokens": []}),
        ("domain non-string", {"domains": [123]}),
        ("token non-string", {"tokens": [None]}),
        ("domain with scheme", {"domains": ["https://mybank.example/"]}),
        ("domain with path", {"domains": ["mybank.example/login"]}),
        ("domain with port", {"domains": ["mybank.example:8443"]}),
        ("domain wildcard", {"domains": ["*.mybank.example"]}),
        ("domain with space", {"domains": ["my bank.example"]}),
        ("domain empty string", {"domains": [""]}),
        ("domain single label", {"domains": ["mybank"]}),
        ("token with scheme", {"tokens": ["https://mybank"]}),
        ("token empty", {"tokens": [""]}),
        ("token one char", {"tokens": ["m"]}),
        ("name_en empty", {"name_en": "  "}),
        ("name_en non-string", {"name_en": 42}),
        ("name_ar non-string", {"name_ar": 42}),
        ("unknown typo key", {"offical_domains": ["mybank.example"]}),
    ]
    for name, mut in brand_mutations:
        payload = brand(**mut)
        add(f"brand: {name}",
            lambda p=payload: parse_brand_payload(p),
            lambda p=payload: legacy_brand_accepted(p))
    missing = dict(VALID_BRAND); del missing["domains"]
    add("brand: domains missing",
        lambda: parse_brand_payload(missing),
        lambda: legacy_brand_accepted(missing))
    add("brand: duplicate official domain",
        lambda: store.add_brand("Copycat", "", ["arabbank.com"],
                                ["copycat"], []),
        lambda: legacy_brand_accepted(
            brand(name_en="Copycat", domains=["arabbank.com"])))
    add("brand: duplicate name",
        lambda: store.add_brand("Arab Bank", "", ["copycat.example"],
                                ["copycat"], []),
        lambda: legacy_brand_accepted(brand(name_en="Arab Bank")))

    add("check url missing", lambda: parse_check_url({}),
        lambda: {}["url"])
    add("check url int", lambda: parse_check_url({"url": 123}),
        lambda: (123).strip())
    add("check url list", lambda: parse_check_url({"url": ["x"]}),
        lambda: ["x"].strip())
    add("check url empty", lambda: parse_check_url({"url": "  "}),
        lambda: score_host("", BRANDS))
    add("check url oversized",
        lambda: parse_check_url({"url": "https://e.example/" + "a" * 9000}),
        lambda: score_host("e.example", BRANDS))
    add("check url invalid port",
        lambda: parse_check_url(
            {"url": "https://mybank-secure.example:99999/login"}),
        lambda: urlparse("https://mybank-secure.example:99999/").port)
    add("check url non-numeric port",
        lambda: parse_check_url({"url": "https://e.example:abc/"}),
        lambda: urlparse("https://e.example:abc/").port)
    add("check url broken IPv6",
        lambda: parse_check_url({"url": "https://[::1/login"}),
        lambda: urlparse("https://[::1/login"))
    add("check text non-string",
        lambda: parse_check_message({"text": 123}),
        lambda: (123).lower())
    add("batch urls as string",
        lambda: parse_batch({"urls": "https://e.example/"}),
        lambda: [u for u in "https://e.example/"[:1000]])
    add("batch urls int element",
        lambda: parse_batch({"urls": ["https://e.example/", 7]}),
        lambda: (7).strip())
    add("batch urls over 1000",
        lambda: parse_batch({"urls": ["https://e.example/"] * 1001}),
        lambda: (["https://e.example/"] * 1001)[:1000])
    add("batch urls empty", lambda: parse_batch({"urls": []}),
        lambda: [][ :1000])
    add("block host empty", lambda: parse_block({"host": ""}),
        lambda: score_host("", BRANDS))
    add("block host int", lambda: parse_block({"host": 7}),
        lambda: (7).strip())
    add("incident status not in enum",
        lambda: parse_incident_status({"id": 1, "status": "banana"}),
        lambda: {"id": 1, "status": "banana"}["status"])
    add("incident id string",
        lambda: parse_incident_status({"id": "1", "status": "closed"}),
        lambda: {"id": "1"}["id"])
    add("incident id missing",
        lambda: parse_incident_status({"status": "closed"}),
        lambda: {"status": "closed"}["id"])
    add("feed url non-string", lambda: parse_feed_job({"url": 7}),
        lambda: json.dumps({"url": 7}))
    def legacy_list_body():
        body = [1, 2]
        return body["url"]  # 0.3.0 do_POST: body["url"] on a JSON list
    add("body not an object", lambda: parse_json_body(b"[1,2]"),
        legacy_list_body)
    add("body invalid JSON", lambda: parse_json_body(b"{nope"),
        lambda: json.loads(b"{nope"))
    return cases


def http_call(port, method, path, body=None, raw=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    data = raw if raw is not None else (
        json.dumps(body).encode() if body is not None else None)
    conn.request(method, path, body=data,
                 headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    payload = resp.read().decode()
    conn.close()
    try:
        payload = json.loads(payload)
    except json.JSONDecodeError:
        pass
    return resp.status, payload


# Control verdicts captured from 0.3.0 before the fix (score/band/brand/
# position/host/official/taqlid/url_model must stay byte-identical).
CONTROLS = {
    "https://www.alrajhibank.com.sa/login": {"host": "www.alrajhibank.com.sa", "score": 0.0, "band": "low", "official": True, "brand": "Al Rajhi Bank", "position": None, "taqlid": 0.0, "url_model": 0.0},
    "https://alrajhi-secure-verify.xyz/login": {"host": "alrajhi-secure-verify.xyz", "score": 1.0, "band": "high", "official": False, "brand": "Al Rajhi Bank", "position": "registrable", "taqlid": 0.9409, "url_model": 1.0},
    "https://absher.secure-login.xyz/": {"host": "absher.secure-login.xyz", "score": 0.9995, "band": "high", "official": False, "brand": "Absher", "position": "subdomain", "taqlid": 0.92, "url_model": 0.9995},
    "https://arabbank.com@evil-example.com/login": {"host": "evil-example.com", "score": 0.9025, "band": "high", "official": False, "brand": "Arab Bank", "position": "userinfo", "taqlid": 0.95, "url_model": 0.7921},
    "https://evil-example.com/%61rabbank/login": {"host": "evil-example.com", "score": 0.8358, "band": "high", "official": False, "brand": "Arab Bank", "position": "path", "taqlid": 0.78, "url_model": 0.8358},
    "https://xn--pypal-4ve.com/login": {"host": "pаypal.com", "score": 1.0, "band": "high", "official": False, "brand": "PayPal", "position": "registrable", "taqlid": 1.0, "url_model": 0.9656},
    "https://wikipedia.org/": {"host": "wikipedia.org", "score": 0.2341, "band": "low", "official": False, "brand": "CIB Egypt", "position": "registrable", "taqlid": 0.3667, "url_model": 0.2341},
    "https://example.com/path?q=1": {"host": "example.com", "score": 0.5465, "band": "review", "official": False, "brand": "Mashreq", "position": "registrable", "taqlid": 0.3938, "url_model": 0.5465},
}


def benign_hosts(tranco_zip):
    with zipfile.ZipFile(tranco_zip) as z:
        lines = z.read(z.namelist()[0]).decode("utf-8", "ignore").splitlines()
    hosts = []
    for line in lines:
        host = line.strip().split(",")[-1].strip().lower()
        if host and host not in OFFICIAL_DOMAINS:
            hosts.append(host)
        if len(hosts) >= 20000:
            break
    return hosts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", default="data/tranco.zip")
    ap.add_argument("--out", default="docs/registry-contract.json")
    args = ap.parse_args()

    tmp = tempfile.mkdtemp()
    store = Store(os.path.join(tmp, "bench.db"))
    store.seed_brands(BRANDS)
    engine = Engine.from_store(store)
    result = {}

    # --- invalid grid ---------------------------------------------------
    grid = []
    for name, fixed, legacy in invalid_grid(store):
        try:
            fixed()
            fixed_out = "NOT REFUSED"
        except RequestError as exc:
            fixed_out = f"refused ({exc.field})"
        grid.append({"case": name, "legacy_0_3_0": classify_legacy(legacy),
                     "fixed_0_4_0": fixed_out})
    result["invalid_grid"] = {
        "n": len(grid),
        "legacy_silently_accepted": sum(
            g["legacy_0_3_0"] == "silently accepted" for g in grid),
        "legacy_unnamed_crashes": sum(
            g["legacy_0_3_0"].startswith("unnamed crash") for g in grid),
        "legacy_refused_by_name": 0,
        "fixed_refused_by_name": sum(
            g["fixed_0_4_0"].startswith("refused") for g in grid),
        "cases": grid,
    }

    # --- normalization cases (accepted, not refused) --------------------
    norm = parse_brand_payload(
        {"name_en": "MyBank", "domains": ["MYBANK.EXAMPLE."],
         "tokens": ["MyBank"]})
    result["normalization"] = {
        "uppercase_trailing_dot_domain": norm["domains"],
        "uppercase_token": norm["tokens"],
        "official_exempt_after_normalization": score_url(
            "https://mybank.example/login",
            [Brand("MyBank", "", norm["domains"], norm["tokens"], [])]
        )["official"],
    }

    # --- harm cases ------------------------------------------------------
    legacy_string_domains = [LegacyBrand("Arab Bank", "", "arabbank.com",
                                         ["arabbank"], [])]
    legacy_bank = score_host("bank.com", legacy_string_domains)
    legacy_rabank = score_host("rabbank.com", legacy_string_domains)
    fixed_bank = score_host("bank.com", BRANDS)

    legacy_engine = Engine()  # built before the brand insert, as in serve()
    legacy_imp = legacy_engine.check_url(
        "https://mybank-secure-verify.xyz/login")
    legacy_off = legacy_engine.check_url("https://mybank.example/login")

    legacy_upper = score_url(
        "https://mybank.example/login",
        [LegacyBrand("MyBank", "", ["MYBANK.EXAMPLE"], ["mybank"], [])])
    legacy_scheme = score_url(
        "https://mybank.example/login",
        [LegacyBrand("MyBank", "", ["https://mybank.example/"],
                     ["mybank"], [])])
    # tokens as string + variants default []: all_tokens does str + list,
    # so one bad insert crashes EVERY later score (registry poisoning).
    # tokens and variants both strings concatenate into single characters,
    # all filtered by the skeleton floor: brand invisible instead.
    legacy_string_tokens = classify_legacy(lambda: score_host(
        "mybank-secure.xyz",
        [LegacyBrand("MyBank", "", ["mybank.example"], "mybank", [])]))
    legacy_string_tokens_both = score_host(
        "mybank-secure.xyz",
        [LegacyBrand("MyBank", "", ["mybank.example"], "mybank", "my-bank")])

    batch_string = "https://evil-example.com/login"
    legacy_batch_n = len([u for u in batch_string[:1000]])

    # legacy feed: job marked running, ingest raises on invalid port line
    legacy_store = Store(os.path.join(tmp, "legacy.db"))
    jid = legacy_store.enqueue("feed", {"url": "stub"})
    legacy_store.next_job()
    try:
        for u in ["https://alrajhi-secure.xyz/",
                  "https://evil.example:99999/login"]:
            urlparse(u).port  # 0.3.0 features.extract line
    except ValueError:
        pass
    legacy_job_status = legacy_store._read(
        "SELECT status FROM jobs WHERE id=?", (jid,))[0]["status"]

    # fixed feed + worker with stubbed fetch (no network)
    feed_lines = (b"https://alrajhi-secure-verify.xyz/login\n"
                  b"https://evil.example:99999/login\n"
                  b"https://wikipedia.org/\n")

    class StubResp:
        def read(self):
            return feed_lines
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    real_urlopen = urllib.request.urlopen
    worker_mod.urllib.request.urlopen = lambda req, timeout=30: StubResp()
    try:
        fixed_feed = worker_mod.ingest_feed(store, engine, "https://feed.stub/")
        wjid = store.enqueue("feed", {"url": "https://feed.stub/"})
        worker_mod.run_worker(os.path.join(tmp, "bench.db"), once=True)
        fixed_job_status = store._read(
            "SELECT status FROM jobs WHERE id=?", (wjid,))[0]["status"]
        # fetch failure: job must fail by name, not stick in running
        def boom(req, timeout=30):
            raise urllib.error.URLError("feed down (stub)")
        worker_mod.urllib.request.urlopen = boom
        fjid = store.enqueue("feed", {"url": "https://feed.stub/"})
        worker_mod.run_worker(os.path.join(tmp, "bench.db"), once=True)
        failed_job_status = store._read(
            "SELECT status FROM jobs WHERE id=?", (fjid,))[0]["status"]
    finally:
        worker_mod.urllib.request.urlopen = real_urlopen

    # blocklist trailing dot
    store.block("evil-example.com", "benchmark")
    legacy_blocked = bool(store._read(
        "SELECT host FROM blocklist WHERE host=?", ("evil-example.com.",)))
    fixed_blocked = store.is_blocked("evil-example.com.")

    # --- fixed behaviour over real HTTP ----------------------------------
    server = ThreadingHTTPServer(("127.0.0.1", 0),
                                 make_handler(store, engine, None))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        add_status, add_body = http_call(port, "POST", "/api/brands",
                                         VALID_BRAND)
        _, fixed_imp = http_call(
            port, "POST", "/api/check/url",
            {"url": "https://mybank-secure-verify.xyz/login"})
        _, fixed_off = http_call(port, "POST", "/api/check/url",
                                 {"url": "https://mybank.example/login"})
        bad_brand_status, bad_brand = http_call(
            port, "POST", "/api/brands",
            {**VALID_BRAND, "name_en": "Other",
             "domains": "other.example"})
        batch_status, batch_body = http_call(
            port, "POST", "/api/check/batch", {"urls": batch_string})
        json_status, json_body = http_call(port, "POST", "/api/check/url",
                                           raw=b"{nope")
        _, blocked_verdict = http_call(
            port, "POST", "/api/check/url",
            {"url": "https://evil-example.com./login"})
    finally:
        server.shutdown()

    result["harm"] = {
        "H1_substring_whitelist": {
            "legacy_bank_com_official": legacy_bank["official"],
            "legacy_rabbank_com_official": legacy_rabank["official"],
            "fixed_bank_com_official": fixed_bank["official"],
            "fixed_string_domains_http": [bad_brand_status,
                                          bad_brand.get("field")],
        },
        "H2_added_brand_not_live": {
            "legacy_impersonation": {k: legacy_imp[k] for k in
                                     ("score", "band", "brand", "taqlid")},
            "legacy_official": {k: legacy_off[k] for k in
                                ("score", "band", "brand", "official")},
            "legacy_official_exempt": legacy_off["official"],
            "fixed_add_http": [add_status, add_body],
            "fixed_impersonation": {k: fixed_imp[k] for k in
                                    ("score", "band", "brand")},
            "fixed_official_exempt": fixed_off["official"],
        },
        "H3_own_official_false_block": {
            "legacy_uppercase_domain": {k: legacy_upper[k] for k in
                                        ("score", "official")},
            "legacy_scheme_domain": {k: legacy_scheme[k] for k in
                                     ("score", "official")},
            "fixed_uppercase_normalized_exempt":
                result["normalization"]["official_exempt_after_normalization"],
        },
        "H4_string_tokens_poison_registry": {
            "legacy_tokens_string_variants_list": legacy_string_tokens,
            "legacy_tokens_and_variants_strings_score":
                round(legacy_string_tokens_both["score"], 4),
        },
        "H5_batch_string_char_verdicts": {
            "legacy_verdict_count": legacy_batch_n,
            "fixed_http": [batch_status, batch_body.get("field")],
        },
        "H6_malformed_feed_line": {
            "legacy_job_status_after_crash": legacy_job_status,
            "fixed_feed": fixed_feed,
            "fixed_job_status": fixed_job_status,
            "fixed_fetch_failure_job_status": failed_job_status,
            "fixed_invalid_json_http": [json_status, json_body.get("field")],
        },
        "H7_blocklist_trailing_dot": {
            "legacy_blocked": legacy_blocked,
            "fixed_blocked": fixed_blocked,
            "fixed_http_verdict_score": blocked_verdict["score"],
        },
    }

    # --- controls ---------------------------------------------------------
    control_engine = Engine()
    controls_ok = True
    for url, expected in CONTROLS.items():
        verdict = control_engine.check_url(url)
        got = {k: verdict[k] for k in expected}
        if got != expected:
            controls_ok = False
            print("CONTROL MISMATCH", url, got, expected)
    hosts = benign_hosts(args.tranco)
    benign_scores = [score_host(h, BRANDS)["score"] for h in hosts]
    official = [score_url(f"https://{d}/login", BRANDS)
                for d in sorted(OFFICIAL_DOMAINS)]
    result["controls"] = {
        "verdicts_byte_identical_to_0_3_0": controls_ok,
        "n_control_urls": len(CONTROLS),
        "benign_n": len(hosts),
        "benign_share_at_0_75": round(
            sum(s >= 0.75 for s in benign_scores) / len(benign_scores), 5),
        "official_domains": len(official),
        "all_official_zero": all(o["official"] and o["score"] == 0.0
                                 for o in official),
    }

    g, h, c = result["invalid_grid"], result["harm"], result["controls"]
    result["bars"] = {
        "B1_invalid_grid_refused_by_name":
            g["fixed_refused_by_name"] == g["n"],
        "B2_substring_whitelist_closed":
            h["H1_substring_whitelist"]["legacy_bank_com_official"]
            and not h["H1_substring_whitelist"]["fixed_bank_com_official"]
            and h["H1_substring_whitelist"]["fixed_string_domains_http"]
            == [400, "domains"],
        # Preregistered criterion was legacy TAQLID < 0.45; measured
        # 0.6645 (wrong-brand match), so this bar is recorded FALSE as
        # written — see bar_notes. The fixed side still holds.
        "B3_added_brand_live_without_restart":
            h["H2_added_brand_not_live"]["legacy_impersonation"]["taqlid"] < 0.45
            and not h["H2_added_brand_not_live"]["legacy_official_exempt"]
            and h["H2_added_brand_not_live"]["fixed_impersonation"]["band"] == "high"
            and h["H2_added_brand_not_live"]["fixed_official_exempt"],
        "B4_own_official_not_false_blocked":
            not h["H3_own_official_false_block"]["legacy_uppercase_domain"]["official"]
            and h["H3_own_official_false_block"]
            ["fixed_uppercase_normalized_exempt"],
        "B5_batch_and_feed_resilience":
            h["H5_batch_string_char_verdicts"]["legacy_verdict_count"] > 1
            and h["H5_batch_string_char_verdicts"]["fixed_http"] == [400, "urls"]
            and h["H6_malformed_feed_line"]["legacy_job_status_after_crash"]
            == "running"
            and h["H6_malformed_feed_line"]["fixed_feed"]
            ["skipped_malformed"] == 1
            and h["H6_malformed_feed_line"]["fixed_job_status"] == "done"
            and h["H6_malformed_feed_line"]["fixed_fetch_failure_job_status"]
            == "failed",
        "B6_controls_unchanged":
            c["verdicts_byte_identical_to_0_3_0"]
            and c["benign_share_at_0_75"] == 0.00565
            and c["all_official_zero"],
        "B7_blocklist_trailing_dot":
            not h["H7_blocklist_trailing_dot"]["legacy_blocked"]
            and h["H7_blocklist_trailing_dot"]["fixed_blocked"],
    }

    result["bar_notes"] = {
        "B3": "did NOT trip as preregistered: legacy impersonation TAQLID "
              "was 0.6645, not <0.45 — the lexical model and a wrong-brand "
              "match (Banque Misr) already banded it high. Measured harm "
              "is wrong-brand attribution plus the added brand's own "
              "official domain scoring review (0.682) instead of exempt; "
              "fixed side attributes MyBank and exempts the official "
              "domain, live without restart.",
        "H4": "preregistration predicted string tokens make a brand "
              "invisible; measured stronger: tokens-string with variants=[] "
              "crashes every score (str+list in all_tokens), and only "
              "tokens+variants both strings give the invisible-brand 0.0.",
    }

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    print(json.dumps({k: v for k, v in result.items()
                      if k != "invalid_grid"}, indent=2, ensure_ascii=False))
    print(json.dumps({k: v for k, v in g.items() if k != "cases"},
                     indent=2))


if __name__ == "__main__":
    main()
