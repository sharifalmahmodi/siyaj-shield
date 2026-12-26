# Siyaj سياج — Arab brand-impersonation shield

**TAQLID scores how strongly a domain impersonates an Arab brand across
scripts — AUC 0.998 vs 0.744 for plain Levenshtein on 517 generated
impersonations against 19,993 real benign domains.** Self-hosted platform
for banks, wallets, telecoms and government services whose customers are
mass-targeted by fake-brand SMS/WhatsApp phishing. Zero dependencies.

![Live verdicts](docs/screenshots/01-verdicts.png)

## Why

Arab brands have many legitimate Latin spellings (الراجحي = alrajhi /
alrajhy / elrajhi / rajhi). Attackers exploit that ambiguity plus lure
words (`alrajhi-secure`, `login-absher`), homoglyphs (`a1rajhi`,
`rnashreq`) and subdomain parking (`absher.secure-login.xyz`). Generic
typosquat tools assume one canonical spelling and miss most of it.
Group-IB reports Middle East SIM-swap fraud starting exactly this way;
BioCatch 2026 surveys find most UAE/Saudi banking leaders reporting rising
fraud losses, half of Saudi respondents losing >$10M/year.

## Measured results (rerunnable, docs/benchmarks.md)

| Check | Result |
|---|---|
| TAQLID impersonation benchmark (517 attacks / 19,993 Tranco benign) | **AUC 0.998, recall 98.1% @1% FPR** (Levenshtein 0.744/42.7%, Jaro–Winkler 0.767/59.6%) |
| Lexical phishing model, 11,430 labeled URLs | AUC 0.868 → **0.874** after adding TAQLID features |
| Live OpenPhish feed, 300 URLs | engine high 50.0%, high+review 76.3% |
| IDN homograph robustness (82 generated Cyrillic/Greek lookalike attacks, Unicode + punycode forms / 19,993 Tranco benign) | recall @1% FPR **1.2% → 100%** punycode, 75.6% → **100%** Unicode after IDNA decoding + lookalike folding (0.2.0); benign ≥0.75 share unchanged 0.565% |
| URL-form deception (176 generated userinfo / schemeless-userinfo / percent-encoded-path attacks / 20,000 Tranco benign) | recall @0.75 **0% → 100%** userinfo, 13.2% → **100%** percent-encoded path after userinfo scoring + percent-decoding (0.3.0); benign ≥0.75 share unchanged 0.565%; integer/hex/octal/IPv6 IP hosts now detected |
| Registry & request contract (45-case invalid grid + harm cases, generated; 20,000 Tranco benign control) | legacy **33 silently accepted + 12 unnamed crashes, 0 refused by name** → fixed **45/45 refused by field name**; string-`domains` substring whitelist (`bank.com` exempt) closed; added brand live without restart; benign ≥0.75 share unchanged 0.565% (0.4.0) |
| Blocklist enforcement (blocked host through single/batch/message/subdomain/feed doors) | legacy **1.0 / 0.594 / 0.594 / 0.735 / 0.594** (batch, message, subdomain and feed bypassed the analyst block) → fixed **1.0 on every door**; blocked host covers subdomains, never the reverse; export-corrupting hosts refused by name (0.5.0) |
| Speed | ≈18 ms/URL pure Python, threaded API, batch ≤1,000 |

Honest limits, up front: attack domains in the benchmark are generated
(benign side and labeled corpus are real); the Arabic message layer is a
transparent lexicon, **not** a validated classifier; top false positives
are real same-brand domains in other countries — list *all* official
domains of your brands before production.

![Benchmark](docs/screenshots/02-benchmark.png)

![IDN homograph check — real engine output, PIL rendering](docs/screenshots/04-idn-homograph.png)

![URL-form deception check — real engine output, PIL rendering](docs/screenshots/05-url-form.png)

![Registry contract check — real benchmark output, PIL rendering](docs/screenshots/06-registry-contract.png)

![Blocklist enforcement check — real benchmark output, PIL rendering](docs/screenshots/07-blocklist-enforcement.png)

## The system (not a single tool)

TAQLID engine · 50-brand Arab registry (banks/wallets/telecom/government,
extensible via API) · adapted lexical phishing model · Arabic scam-message
lexicon · SQLite store (brands, verdicts, incidents, expiring blocklist,
audit, job queue) · HTTP API + Arabic RTL analyst console with token auth ·
threat-feed worker · Python SDK · CLI · Arabic customer-warning sheet ·
Docker/compose. Suspect URLs are **never fetched** (ADR 0001).

![Arabic warning sheet](docs/screenshots/03-arabic-warning.png)

## Quick start

```bash
pip install .
siyaj check-url https://alrajhi-secure-verify.xyz/login
siyaj check-url https://alrajhi-secure.xyz/login --sheet   # Arabic warning
siyaj check-message "عميلنا العزيز سيتم إيقاف حسابك، حدّث بياناتك https://alrajhi-secure.xyz"
SIYAJ_TOKEN=change-me siyaj serve --port 8790              # console + API
docker compose up -d                                       # api + worker
```

## TAQLID — the original algorithm

**TAQLID** (تقليد, "imitation"; Transliteration-Aware Quantified Lookalike
Impersonation Distance), designed from scratch by **Sharif Ahmed Mohammed
Musaed AL-MAHMODI** for the Arabic transliteration-ambiguity constraint
combination generic tools do not solve: skeleton folding (homoglyph +
phonetic), lure-token stripping at every intermediate form,
transliteration-variant matching, confusable-pair weighted
Damerau–Levenshtein, and a position term (registrable/subdomain/path),
with absolute official-domain exemption. Formulation, provenance table,
ablations and defense explanation: [docs/algorithms.md](docs/algorithms.md).
AI-assisted implementation, disclosed; design and measurements are the
author's responsibility.

## Docs

[Architecture](docs/architecture.md) · [Algorithms](docs/algorithms.md) ·
[Benchmarks](docs/benchmarks.md) · [Prior art & market](docs/prior-art-and-market.md) ·
[Operations & safety](docs/operations-and-safety.md) ·
[CLI/API](docs/cli-reference.md) · [FAQ](docs/faq.md) ·
[Scorecard](docs/scorecard-and-harsh-judge.md) · ADRs in `docs/adr/`

## Data & licenses

Training corpus pirocheto/phishing-url (CC BY 4.0, not bundled); benign
universe Tranco; live check OpenPhish free feed (terms respected, not
redistributed). Code MIT. No customer data leaves your network: Siyaj is
self-hosted by design.
