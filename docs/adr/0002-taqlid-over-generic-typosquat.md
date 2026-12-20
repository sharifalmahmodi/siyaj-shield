# ADR 0002 — TAQLID instead of generic typosquat distance

Status: accepted.

Generic tools (dnstwist-style generation, plain Levenshtein/Jaro against a
canonical brand string) assume one correct Latin spelling. Arab brands
have many legitimate Latin spellings of the same Arabic name, and attackers
exploit exactly that ambiguity plus lure words and subdomain parking.
TAQLID scores against the variant set with skeleton folding, confusable-
pair costs, lure stripping and a position term. Measured against plain
Levenshtein and Jaro-Winkler in docs/benchmarks.md; the variant-aware
Levenshtein baseline is included so the registry's contribution is not
confused with the distance's contribution.
