# Algorithms — provenance, adaptation, and the original TAQLID

## Provenance table

| Component | Origin | What changed here |
|---|---|---|
| Lexical phishing logistic regression | Known literature (URL lexical features + logistic regression) | **Adapted**: features recomputed offline from the URL string only (never fetch), plus TAQLID impersonation features (score, subdomain position, brand×lure interaction, Arabic/Latin script mixing). Before/after measured below. |
| Weighted Damerau–Levenshtein | Known (edit distance with transposition) | Cost matrix redesigned for Arabic–Latin confusables inside TAQLID. |
| **TAQLID** | **Original, from scratch, by Sharif Ahmed Mohammed Musaed AL-MAHMODI** (AI-assisted implementation, disclosed) | See below. Name collision-checked 20 Dec 2026: TAQLID (تقليد, "imitation") appears in searched sources only as the religious term; no algorithm/product of that name found. |
| Arabic message lexicon | Original weights/categories | Transparent lexicon, labelled unvalidated (ADR 0003). |

## The unsolved sub-problem

Generic typosquat scoring assumes a brand has **one** correct Latin
spelling. Arab brands do not: الراجحي is alrajhi, alrajhy, elrajhi or
rajhi; الإنماء is alinma/alinmaa/enma; أبشر is absher/abshr. Attackers
exploit that ambiguity, add lure words (`alrajhi-secure`, `login-absher`),
fold homoglyphs (`a1rajhi`, `rnashreq`), and park the brand in a subdomain
or path of a foreign domain (`absher.secure-login.xyz`). No open tool was
found in searched sources that scores this combination for Arab brands;
enterprise brand-protection suites are closed and priced accordingly.
TAQLID targets exactly that constraint combination (Arabic transliteration
ambiguity × homoglyphs × lure tokens × position × self-hosting), not
typosquatting in general.

## TAQLID formulation

For candidate host `h` and brand `b` with token/variant set `T(b)`:

1. **Official exemption**: if registrable domain of `h` ∈ official domains
   of any brand, score 0.
2. **Skeleton folding** `S(·)`: homoglyph/leet folding (0→o, 1→l, rn→m,
   vv→w, cl→d), phonetic folds (ph→f, kh→x, sh→c, ou/oo→u, ee→i),
   punctuation removal, repeated-letter collapse.
3. **Lure-strip forms**: every intermediate form from raw label to fully
   lure-stripped core (secure/login/verify/update/account/…), each with a
   small penalty `0.97^n`. Intermediates matter: stripping can eat the
   brand itself (`arabbankonline → arabbank → arab`).
4. **Weighted Damerau–Levenshtein** between `S(form)` and `S(token)` for
   every token/variant, substitution cost 0.35 for confusable pairs
   (visual and Arabic–Latin phonetic: i/y, c/k/q, s/z, g/j, u/o, …),
   transposition 0.5, indel 1. Similarity `1 − d/max(len)`.
5. **Position term**: best match in the registrable label counts fully;
   brand token in a subdomain of a foreign domain counts ×0.92; in the
   URL path ×0.78 cap. Short tokens (≤3 chars: stc, du, nbe) count only
   near-exact, to avoid matching every short label.

Complexity `O(B·T·F·L²)` (brands × tokens × forms × label²); measured
≈7 ms/host in pure Python against the shipped 50-brand registry.

## Evidence (details in benchmarks.md)

- Impersonation benchmark — 517 generated attack domains (9 families)
  vs 19,993 real Tranco benign domains: **TAQLID AUC 0.998, recall 98.1%
  at 1% FPR** vs plain Levenshtein (canonical token) AUC 0.744 / 42.7%,
  Levenshtein given the same variant set 0.808 / 46.0%, Jaro–Winkler
  0.767 / 59.6%. (Final numbers after lure-form fix in benchmarks.md.)
- Adapted lexical model on 11,430 labeled URLs (pirocheto/phishing-url,
  CC BY 4.0): AUC 0.868 → **0.874** and AP 0.874 → 0.879 after adding
  TAQLID features. The gain is modest on a global corpus — expected,
  since most of it does not impersonate Arab brands; TAQLID's value is
  concentrated exactly where the corpus is thin.
- Live OpenPhish feed (300 URLs, 20 Dec 2026): lexical model recall
  73.0% at 0.5 threshold; full engine bands in benchmarks.md.

## Error analysis (printed, not hidden)

- Top benign false positives are **real same-brand domains in other
  countries** (vodafone.de, orange.fr, zain.com, telegram.me, paypal.me):
  the registry must list *all* official domains of a brand. This is the
  single most important operator task.
- Weakest attacks are heavy typos of short tokens (masrheq, riysdbank)
  and glued forms; recall by family is tabulated in benchmarks.md.
- Generated attacks are not observed attacks. A pilot on a real reported-
  message archive is the next validation step and is not claimed here.

## Defense explanation (for Sharif)

"Generic tools compare a domain to one spelling of a brand. Arab brands
have many legitimate Latin spellings, so I built TAQLID: it folds
homoglyphs, strips lure words like secure/login at every intermediate
stage, compares against all transliteration variants with an edit distance
whose costs encode Arabic–Latin confusions, and accounts for where the
brand token sits. On 517 generated impersonations against 20k real benign
domains it reaches AUC 0.998 where plain Levenshtein reaches 0.744 — and
even giving Levenshtein my variant list only reaches 0.808, so the gain is
the distance design, not just the data."
