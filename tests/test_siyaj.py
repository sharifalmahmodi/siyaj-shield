import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from siyaj.brands import BRANDS, Brand
from siyaj.request import (RequestError, parse_batch, parse_block,
                           parse_brand_payload, parse_check_url)
from siyaj.engine import Engine
from siyaj.features import FEATURE_NAMES, extract
from siyaj.message import normalize_ar, score_message
from siyaj.report import warning_sheet
from siyaj.store import Store, apply_blocklist
from siyaj.taqlid import (registrable_domain, score_host, score_url,
                          skeleton, strip_lures, weighted_distance)


class TestTaqlid(unittest.TestCase):
    def test_skeleton_homoglyphs(self):
        self.assertEqual(skeleton("a1rajhi"), skeleton("alrajhi"))
        self.assertEqual(skeleton("rnashreq"), skeleton("mashreq"))
        self.assertEqual(skeleton("paypa1"), skeleton("paypal"))

    def test_weighted_distance_confusable_cheaper(self):
        self.assertLess(weighted_distance("alrajhi", "alrajhy"),
                        weighted_distance("alrajhi", "alrajhz"))

    def test_transposition_cheap(self):
        self.assertLess(weighted_distance("absher", "absehr"), 1.0)

    def test_strip_lures(self):
        core, n = strip_lures("alrajhi-secure")
        self.assertEqual(core, "alrajhi"); self.assertEqual(n, 1)
        core, n = strip_lures("login-absher-verify")
        self.assertEqual(core, "absher"); self.assertEqual(n, 2)

    def test_registrable_arab_cctld(self):
        self.assertEqual(registrable_domain("login.alrajhibank.com.sa"),
                         "alrajhibank.com.sa")
        self.assertEqual(registrable_domain("a.b.example.com"), "example.com")

    def test_official_exempt(self):
        r = score_host("login.alrajhibank.com.sa", BRANDS)
        self.assertTrue(r["official"]); self.assertEqual(r["score"], 0.0)

    def test_lure_impersonation_high(self):
        r = score_host("alrajhi-secure-login.xyz", BRANDS)
        self.assertGreater(r["score"], 0.85)
        self.assertEqual(r["brand"], "Al Rajhi Bank")

    def test_transliteration_variant(self):
        r = score_host("elrajhi-verify.top", BRANDS)
        self.assertGreater(r["score"], 0.8)

    def test_subdomain_parking(self):
        r = score_host("absher.secure-login.xyz", BRANDS)
        self.assertEqual(r["position"], "subdomain")
        self.assertGreater(r["score"], 0.85)

    def test_unrelated_domain_low(self):
        r = score_host("wikipedia.org", BRANDS)
        self.assertLess(r["score"], 0.6)

    def test_short_token_no_false_positive(self):
        # 'du'/'stc' must not match every short label
        self.assertLessEqual(score_host("dune.com", BRANDS)["score"], 0.6)

    def test_path_brand(self):
        r = score_url("https://secure-update.xyz/alrajhi/login", BRANDS)
        self.assertGreaterEqual(r["score"], 0.78)


class TestEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = Engine()

    def test_official_low(self):
        v = self.engine.check_url("https://www.alrajhibank.com.sa/login")
        self.assertEqual(v["band"], "low"); self.assertTrue(v["official"])

    def test_impersonation_high(self):
        v = self.engine.check_url("https://alrajhi-secure-verify.xyz/login")
        self.assertEqual(v["band"], "high")
        self.assertIn("الراجحي", v["brand_ar"])

    def test_reasons_bilingual(self):
        v = self.engine.check_url("https://absher-login-update.top/")
        self.assertTrue(v["reasons_ar"] and v["reasons_en"])

    def test_features_complete(self):
        f = extract("https://example.com/path?q=1", {"score": 0.5, "position": None})
        self.assertEqual(set(f), set(FEATURE_NAMES))

    def test_message_scoring(self):
        v = self.engine.check_message(
            "عميلنا العزيز سيتم إيقاف حسابك فوراً، حدّث بياناتك وشارك رمز التحقق "
            "https://alrajhi-secure.xyz")
        self.assertEqual(v["band"], "high")
        self.assertTrue(v["message"]["hits"])

    def test_message_benign_low(self):
        v = self.engine.check_message("موعدنا غداً الساعة الخامسة إن شاء الله")
        self.assertEqual(v["band"], "low")


class TestMessage(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_ar("إيقافُ الحساب"), "ايقاف الحساب")

    def test_lexicon_unvalidated_flag(self):
        self.assertFalse(score_message("عاجل")["validated"])


class TestStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.store = Store(self.tmp.name)

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_seed_and_brands(self):
        self.assertEqual(self.store.seed_brands(BRANDS), len(BRANDS))
        self.assertEqual(self.store.seed_brands(BRANDS), 0)
        self.assertEqual(len(self.store.list_brands()), len(BRANDS))

    def test_verdict_incident_blocklist(self):
        self.store.record_verdict("https://x.xyz", "url", 0.9, "high",
                                  "Al Rajhi Bank", "registrable", {}, "test")
        iid = self.store.open_incident("x.xyz", "Al Rajhi Bank", 0.9)
        self.assertEqual(self.store.open_incident("x.xyz", "Al Rajhi Bank", 0.9), iid)
        self.store.block("x.xyz", "confirmed")
        self.assertTrue(self.store.is_blocked("x.xyz"))
        self.assertIn("0.0.0.0 x.xyz", self.store.export_blocklist("hosts"))
        self.assertIn("x.xyz CNAME .", self.store.export_blocklist("rpz"))
        self.assertEqual(json.loads(self.store.export_blocklist("json"))[0]["host"], "x.xyz")
        self.store.set_incident(iid, "closed", "analyst1", "takedown sent")
        self.assertEqual(self.store.list_incidents("open"), [])

    def test_jobs_and_metrics(self):
        jid = self.store.enqueue("feed", {"url": ""})
        job = self.store.next_job()
        self.assertEqual(job["id"], jid)
        self.store.finish_job(jid, {"urls": 3})
        self.assertEqual(self.store.metrics()["jobs_pending"], 0)


class TestReport(unittest.TestCase):
    def test_warning_sheet_arabic(self):
        v = Engine().check_url("https://alrajhi-secure.xyz/login")
        sheet = warning_sheet(v)
        self.assertIn("سياج", sheet)
        self.assertIn("رمز التحقق", sheet)


class TestIdnHomograph(unittest.TestCase):
    """IDN homographs: Unicode and punycode forms must score alike."""

    def test_cyrillic_lookalike_scores_full(self):
        # pаypal with Cyrillic а (U+0430)
        r = score_host("p\u0430ypal.com", BRANDS)
        self.assertGreaterEqual(r["score"], 0.99)
        self.assertEqual(r["brand"], "PayPal")

    def test_punycode_form_matches_unicode(self):
        uni = score_host("p\u0430ypal.com", BRANDS)["score"]
        puny = score_host("xn--pypal-4ve.com", BRANDS)["score"]
        self.assertAlmostEqual(uni, puny, places=6)
        self.assertGreaterEqual(puny, 0.99)

    def test_greek_lookalike_and_url_form(self):
        # αrαbbank with Greek alpha (U+03B1)
        r = score_url("https://\u03b1r\u03b1bbank.com/login", BRANDS)
        self.assertGreaterEqual(r["score"], 0.99)

    def test_official_domain_still_exempt(self):
        r = score_host("paypal.com", BRANDS)
        self.assertEqual(r["score"], 0.0)
        self.assertTrue(r["official"])

    def test_invalid_punycode_does_not_crash(self):
        r = score_host("xn--!!!.com", BRANDS)
        self.assertGreaterEqual(r["score"], 0.0)


class TestUrlFormDeception(unittest.TestCase):
    def test_official_domain_in_userinfo(self):
        r = score_url("https://arabbank.com@evil-example.com/login", BRANDS)
        self.assertEqual(r["host"], "evil-example.com")
        self.assertEqual(r["position"], "userinfo")
        self.assertEqual(r["brand"], "Arab Bank")
        self.assertGreaterEqual(r["score"], 0.95)

    def test_brand_token_in_userinfo_password(self):
        r = score_url("https://user:arabbank@evil-example.com/", BRANDS)
        self.assertEqual(r["position"], "userinfo")
        self.assertGreaterEqual(r["score"], 0.90)

    def test_schemeless_userinfo_host_parsed(self):
        r = score_url("arabbank.com@evil-example.com/login", BRANDS)
        self.assertEqual(r["host"], "evil-example.com")
        self.assertEqual(r["position"], "userinfo")
        self.assertGreaterEqual(r["score"], 0.95)

    def test_percent_encoded_path_brand(self):
        plain = score_url("https://evil-example.com/arabbank/login", BRANDS)
        enc = score_url("https://evil-example.com/%61rabbank/login", BRANDS)
        dbl = score_url("https://evil-example.com/%2561rabbank/login", BRANDS)
        self.assertEqual(enc["score"], plain["score"])
        self.assertEqual(dbl["score"], plain["score"])
        self.assertEqual(enc["position"], "path")

    def test_official_url_still_exempt(self):
        r = score_url("https://arabbank.com/login", BRANDS)
        self.assertTrue(r["official"])
        self.assertEqual(r["score"], 0.0)

    def test_ip_host_forms(self):
        for url in ("http://2130706433/login", "http://0x7f000001/login",
                    "http://0177.0.0.1/login", "http://127.1/login",
                    "http://[::1]/login", "http://192.168.1.1/login"):
            self.assertEqual(extract(url)["has_ip_host"], 1.0, url)
        self.assertEqual(
            extract("https://example.com/login")["has_ip_host"], 0.0)
        self.assertEqual(
            extract("https://123.example.com/")["has_ip_host"], 0.0)


class TestRegistryContract(unittest.TestCase):
    """0.4.0: registry/request contract (docs/registry-contract.json)."""

    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.store = Store(self.tmp.name)
        self.store.seed_brands(BRANDS)

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_string_domains_refused_no_substring_whitelist(self):
        with self.assertRaises(RequestError) as ctx:
            parse_brand_payload({"name_en": "X", "domains": "arabbank.com",
                                 "tokens": ["xbank"]})
        self.assertEqual(ctx.exception.field, "domains")
        self.assertFalse(score_host("bank.com", BRANDS)["official"])
        with self.assertRaises(TypeError):
            Brand("X", "", "arabbank.com", ["xbank"], [])

    def test_uppercase_domain_normalized_scheme_refused(self):
        brand = parse_brand_payload(
            {"name_en": "MyBank", "domains": ["MYBANK.EXAMPLE."],
             "tokens": ["MyBank"]})
        self.assertEqual(brand["domains"], ["mybank.example"])
        r = score_url("https://mybank.example/login",
                      [Brand("MyBank", "", brand["domains"],
                             brand["tokens"], [])])
        self.assertTrue(r["official"]); self.assertEqual(r["score"], 0.0)
        with self.assertRaises(RequestError) as ctx:
            parse_brand_payload(
                {"name_en": "MyBank",
                 "domains": ["https://mybank.example/"],
                 "tokens": ["mybank"]})
        self.assertEqual(ctx.exception.field, "domains")

    def test_added_brand_live_after_reload(self):
        engine = Engine.from_store(self.store)
        self.store.add_brand("MyBank", "", ["mybank.example"],
                             ["mybank"], [])
        engine.reload_from_store(self.store)
        v = engine.check_url("https://mybank-secure-verify.xyz/login")
        self.assertEqual(v["band"], "high"); self.assertEqual(v["brand"], "MyBank")
        self.assertTrue(engine.check_url(
            "https://mybank.example/login")["official"])

    def test_duplicate_domain_and_name_refused(self):
        with self.assertRaises(RequestError) as ctx:
            self.store.add_brand("Copycat", "", ["arabbank.com"],
                                 ["copycat"], [])
        self.assertEqual(ctx.exception.field, "domains")
        with self.assertRaises(RequestError) as ctx:
            self.store.add_brand("Arab Bank", "", ["copycat.example"],
                                 ["copycat"], [])
        self.assertEqual(ctx.exception.field, "name_en")

    def test_batch_string_and_invalid_port_refused_by_name(self):
        with self.assertRaises(RequestError) as ctx:
            parse_batch({"urls": "https://evil-example.com/login"})
        self.assertEqual(ctx.exception.field, "urls")
        with self.assertRaises(RequestError) as ctx:
            parse_check_url({"url": "https://e.example:99999/login"})
        self.assertEqual(ctx.exception.field, "url")
        from siyaj.cli import main as cli_main
        self.assertEqual(
            cli_main(["check-url", "https://e.example:99999/login"]), 3)

    def test_feed_skips_malformed_and_job_fails_by_name(self):
        import urllib.error
        import urllib.request
        from siyaj import worker as worker_mod
        lines = (b"https://alrajhi-secure-verify.xyz/login\n"
                 b"https://evil.example:99999/login\n")

        class Stub:
            def read(self):
                return lines
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        real = urllib.request.urlopen
        try:
            urllib.request.urlopen = lambda req, timeout=30: Stub()
            out = worker_mod.ingest_feed(
                self.store, Engine.from_store(self.store),
                "https://feed.stub/")
            self.assertEqual(out["skipped_malformed"], 1)
            self.assertEqual(out["high"], 1)

            def boom(req, timeout=30):
                raise urllib.error.URLError("down")
            urllib.request.urlopen = boom
            jid = self.store.enqueue("feed", {"url": "https://feed.stub/"})
            worker_mod.run_worker(self.tmp.name, once=True)
            status = self.store._read(
                "SELECT status FROM jobs WHERE id=?", (jid,))[0]["status"]
            self.assertEqual(status, "failed")
        finally:
            urllib.request.urlopen = real

    def test_blocklist_trailing_dot_cannot_bypass(self):
        self.store.block("evil-example.com", "test")
        self.assertTrue(self.store.is_blocked("evil-example.com."))
        self.assertTrue(self.store.is_blocked("EVIL-EXAMPLE.COM"))

    def test_registry_switch_scores_new_tokens(self):
        a = [Brand("Alpha", "", ["alpha.example"], ["alphabank"], [])]
        b = [Brand("Beta", "", ["beta.example"], ["betabank"], [])]
        self.assertEqual(
            score_host("alphabank-secure.xyz", a)["brand"], "Alpha")
        self.assertEqual(
            score_host("betabank-secure.xyz", b)["brand"], "Beta")


class TestBlocklistEnforcement(unittest.TestCase):
    """0.5.0: a blocked host must stay blocked through every door."""

    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.store = Store(self.tmp.name)
        self.store.seed_brands(BRANDS)
        self.engine = Engine.from_store(self.store)

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_subdomain_of_blocked_host_is_blocked(self):
        self.store.block("quiet-example.com", "analyst")
        self.assertTrue(self.store.is_blocked("login.quiet-example.com"))
        self.assertTrue(self.store.is_blocked("a.b.quiet-example.com"))
        v = apply_blocklist(self.store,
                            self.engine.check_url("https://login.quiet-example.com/"))
        self.assertEqual((v["score"], v["band"], v["blocked"]), (1.0, "high", True))

    def test_blocked_subdomain_does_not_widen(self):
        self.store.block("login.only-sub.example", "analyst")
        self.assertFalse(self.store.is_blocked("only-sub.example"))
        self.assertFalse(self.store.is_blocked("mail.only-sub.example"))
        self.assertTrue(self.store.is_blocked("x.login.only-sub.example"))

    def test_invalid_block_hosts_refused_by_name(self):
        for h in ("evil#.com", "evil;.com", "localhost", "-evil.com",
                  "evil-.com", "evil..com"):
            with self.assertRaises(RequestError) as cm:
                parse_block({"host": h})
            self.assertEqual(cm.exception.field, "host")
            with self.assertRaises(RequestError):
                self.store.block(h, "x")
        self.assertEqual(parse_block({"host": "127.0.0.1"})[0], "127.0.0.1")
        self.assertEqual(parse_block({"host": "https://Evil-Example.com/x"})[0],
                         "evil-example.com")

    def test_explicit_block_wins_over_official_exemption(self):
        v = apply_blocklist(self.store, self.engine.check_url(
            "https://www.alrajhibank.com.sa/login"))
        self.assertEqual(v["score"], 0.0)
        self.store.block("alrajhibank.com.sa", "compromised")
        v = apply_blocklist(self.store, self.engine.check_url(
            "https://www.alrajhibank.com.sa/login"))
        self.assertEqual((v["score"], v["blocked"], v["official"]),
                         (1.0, True, True))


if __name__ == "__main__":
    unittest.main()
