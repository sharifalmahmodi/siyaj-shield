# Changelog

## 0.3.0 — 2026-12-24
- URL-form deception: brand in URL userinfo
  (`https://arabbank.com@evil.example/login`, schemeless form, or brand
  token as userinfo password) now scores 0.95/0.90 with
  `position="userinfo"` instead of ~0.42 against the wrong brand;
  schemeless authorities parse the way a browser would. Path brand
  matching percent-decodes (twice) first, so `%61rabbank` scores like
  `arabbank`; the path/userinfo token-length floor uses the raw token
  length (skeleton-folded `tabby`/`touch` were silently excluded).
  `has_ip_host` now also detects integer/hex/octal/short/IPv6 IP hosts.
  Pre-registered benchmark (`scripts/url_form_benchmark.py`,
  `docs/url-form.json`): 176 generated attacks, recall @0.75 from
  0%/0%/82%/13.2% to 100% in all four families; benign ≥0.75 share
  unchanged at 0.565% (20,000 Tranco hosts); all 50 official domains
  stay exempt. 6 new tests (35 total).

## 0.2.0 — 2026-12-23
- IDN homograph robustness: punycode (xn--) labels are IDNA-decoded before
  scoring and Cyrillic/Greek/Armenian lookalikes fold to Latin in the
  TAQLID skeleton, so Unicode and punycode forms of the same impersonation
  score identically. Pre-registered benchmark
  (`scripts/idn_benchmark.py`, `docs/idn-robustness.json`): recall @1% FPR
  on 82 generated lookalike attacks vs 19,993 Tranco benign rose from
  75.6% (Unicode) / 1.2% (punycode) to 100% / 100%; benign ≥0.75 share
  unchanged (0.565%). 5 new tests (29 total).

## 0.1.0 — 2026-12-20
- First release: TAQLID cross-script impersonation scoring (50-brand Arab
  registry), adapted lexical phishing model with TAQLID features, Arabic
  scam-message lexicon layer, SQLite store (brands/verdicts/incidents/
  blocklist/audit/jobs), HTTP API + Arabic RTL analyst console with token
  auth, feed-ingestion worker, Python SDK, CLI, Arabic warning sheet,
  Docker/compose, benchmarks and ADRs.
- Measured: TAQLID AUC 0.989 on impersonation benchmark vs 0.744 plain
  Levenshtein; lexical model AUC 0.868 → 0.874 with TAQLID features.
