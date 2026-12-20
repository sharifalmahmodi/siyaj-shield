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

## 5. What is NOT measured

- Arabic message lexicon: no labeled corpus — unvalidated by design.
- Real Arab-targeted campaign recall: needs a pilot archive from a bank/
  telecom; generated attacks are a proxy, labelled as such.
- Takedown outcomes, customer-loss reduction: operational, not claimed.
