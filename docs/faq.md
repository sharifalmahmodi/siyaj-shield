# FAQ

**Does Siyaj visit the suspect link?** Never. Scoring is offline from the
URL string, brand registry and message text (ADR 0001).

**What must I do before trusting it?** Verify/add your own brands with
*all* their official domains. The top false positives in our benchmark are
real same-brand domains in other countries missing from the registry.

**Is the Arabic message score a trained model?** No — a transparent
weighted lexicon, flagged `validated: false`. Calibrate it on your own
reported-message archive (ADR 0003).

**Can it block at the DNS layer?** It exports hosts/RPZ/JSON blocklists
with expiry; your resolver/proxy enforces them.

**What data leaves my network?** None. Self-hosted, zero dependencies.
Feed ingestion fetches only operator-configured feed URLs.

**A low verdict means safe?** No. Absence of evidence, not a guarantee.
Customer education remains primary: the bank never asks for your OTP.

**How do I add a brand?** `POST /api/brands` with name, official domains,
Latin tokens and transliteration variants — or edit `src/siyaj/brands.py`.
