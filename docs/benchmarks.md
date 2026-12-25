# Benchmarks — measured 20 Dec 2026, rerunnable

Scripts: `scripts/fetch_data.py`, `scripts/train.py`, `scripts/benchmark.py`.
Raw results: `docs/evaluation.json`.

## 1. TAQLID impersonation benchmark

517 generated attack domains (9 families from the 50-brand registry) vs
19,993 real benign domains (Tranco top-20k, official domains removed).
Generated attacks are synthetic and disclosed; the benign side is real.

| Scorer | AUC | AP | Recall @1% FPR |
|---|---:|---:|---:|
| **TAQLID** | **0.998** | **0.885** | **98.1%** |
| Levenshtein, canonical token | 0.744 | 0.372 | 42.7% |
| Levenshtein, same variant set | 0.808 | 0.439 | 46.0% |
| Jaro–Winkler, canonical token | 0.767 | 0.480 | 59.6% |

Recall by attack family @1% FPR: homoglyph 100%, lure 100%,
subdomain-lure 100%, transliteration 100%, transliteration-lure 100%,
typo-delete ≥91%, subdomain 84.1% (weakest — brand in subdomain of a
plausible host), typo families 83–91%.

Error analysis: highest-scoring benign domains are real same-brand domains
in other countries (vodafone.de/.it/.pt, orange.fr/.pl, zain.com,
telegram.me, paypal.me, tabii.com) — registry completeness, not distance
failure. Operators must list all official domains. Weakest attacks are
heavy typos of short tokens.

## 2. Adapted lexical model (before/after)

pirocheto/phishing-url (CC BY 4.0): 7,658 train / 3,772 test, balanced.
Features recomputed from the URL string only.

| Model | Test AUC | Test AP |
|---|---:|---:|
| Lexical logistic regression (known method) | 0.868 | 0.874 |
| + TAQLID features (adapted) | **0.874** | **0.879** |

Modest gain, printed as-is: the global corpus rarely impersonates Arab
brands, which is exactly the slice TAQLID exists for (benchmark 1).

## 3. Live feed check

OpenPhish free feed, 300 live phishing URLs fetched 20 Dec 2026:
lexical model recall 73.0% @0.5; full engine bands — high 150 (50.0%),
review 79 (26.3%), low 71 (23.7%). High+review = 76.3% would reach an
analyst or a warning. The feed is global, not Arab-targeted; Arab-brand
impersonations in it are the TAQLID slice.

## 4. Performance (pure Python, single thread, this VM)

- TAQLID host scoring ≈7 ms against the 50-brand registry.
- Full engine ≈18 ms/URL, ≈56 URLs/s single-threaded; API is threaded
  and batch endpoint accepts ≤1,000 URLs. Registry growth is linear;
  length-pruning keeps benign domains cheap.

## 6. IDN homograph robustness (0.2.0, 23 Dec 2026)

Pre-registered before implementation; script `scripts/idn_benchmark.py`,
raw results `docs/idn-robustness.json`. 82 generated attacks (1–2
Cyrillic/Greek lookalike substitutions in registry brand tokens, synthetic
and disclosed), each scored in Unicode and punycode forms, vs the same
19,993 real Tranco benign domains. Before 0.2.0 the skeleton stripped
non-Latin letters and punycode was never decoded: recall @1% FPR was
75.6% (Unicode) and **1.2%** (punycode, AUC 0.655) — the form feeds and
logs actually carry was effectively invisible. After IDNA decoding plus
Cyrillic/Greek/Armenian lookalike folding in the skeleton: recall @1% FPR
**100% in both forms**, AUC 0.999, max Unicode/punycode score difference
0.0, and the benign share scoring ≥0.75 unchanged at 0.565% (no new false
positives on the benign set). Generated attacks remain a proxy; real
campaign recall still needs a pilot archive (below).

## 5. What is NOT measured

- Arabic message lexicon: no labeled corpus — unvalidated by design.
- Real Arab-targeted campaign recall: needs a pilot archive from a bank/
  telecom; generated attacks are a proxy, labelled as such.
- Takedown outcomes, customer-loss reduction: operational, not claimed.

## 7. Registry & request contract (0.4.0, 25 Dec 2026)

Pre-registered before implementation (gap by code inspection, no spot
probes); script `scripts/registry_contract_benchmark.py`, raw results
`docs/registry-contract.json`. Legacy behaviour is a labelled in-script
reproduction of the 0.3.0 paths; fixed behaviour runs through the real
parsers, store, engine, worker (feed fetch stubbed, no network) and HTTP
handler. Harm inputs are generated from the registry (disclosed); the
benign control is the real Tranco top-20k.

45-case invalid grid (one-field mutations of brand/check/batch/block/
incident/feed payloads): legacy **33 silently accepted + 12 unnamed
crashes, 0 refused by name**; fixed **45/45 refused by field name**
(HTTP 400 with `field`, CLI exit 3). Measured harms before: string
`domains="arabbank.com"` exempted `bank.com` and `rabbank.com` as
official (substring whitelist); string `tokens` crashed every later
score (`str + list` in `all_tokens`; both-strings form scored the
impersonation 0.0); a brand added via the API never reached the running
engine; an uppercase or scheme-form official domain scored 1.0 against
itself instead of exempt; batch `urls` as a string returned 30
per-character verdicts; one invalid-port feed line left the job
`running` forever; `evil-example.com.` bypassed the blocklist. After:
all refused/normalized by name, added brand live without restart and
correctly attributed with its official domain exempt, malformed feed
line counted `skipped_malformed`, fetch failure marks the job `failed`.

Declared honestly: preregistered bar B3 did **not** trip as written —
legacy impersonation TAQLID for the added brand was 0.6645, not <0.45,
because the lexical model and a wrong-brand match (Banque Misr) already
banded it high; the measured harm is wrong-brand attribution plus the
brand's own official domain scoring review (0.682) instead of exempt.
Controls: 8 verdicts byte-identical to 0.3.0, benign ≥0.75 share
unchanged at 0.565%, 50/50 official domains exempt. Headline TAQLID and
model AUCs declared unchanged, not re-run.
