# Changelog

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
