# Changelog

## 0.1.0 — 2026-12-20
- First release: TAQLID cross-script impersonation scoring (50-brand Arab
  registry), adapted lexical phishing model with TAQLID features, Arabic
  scam-message lexicon layer, SQLite store (brands/verdicts/incidents/
  blocklist/audit/jobs), HTTP API + Arabic RTL analyst console with token
  auth, feed-ingestion worker, Python SDK, CLI, Arabic warning sheet,
  Docker/compose, benchmarks and ADRs.
- Measured: TAQLID AUC 0.989 on impersonation benchmark vs 0.744 plain
  Levenshtein; lexical model AUC 0.868 → 0.874 with TAQLID features.
