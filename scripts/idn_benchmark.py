"""IDN homograph robustness benchmark for TAQLID (added 2026-12-23).

Attacks are generated deterministically from the brand registry: one (and,
where possible, two) Latin letters of a brand token are replaced with
Cyrillic/Greek lookalikes. Each attack is scored in BOTH its Unicode form
(e.g. pаypal.com with Cyrillic а) and its punycode form (xn--pypal-4ve.com),
because a real victim sees the Unicode rendering while logs/feeds often
carry punycode. Generated attacks are synthetic and disclosed; the benign
side is real (Tranco top-20k, official registry domains removed), the same
benign set as scripts/benchmark.py.

Usage: python scripts/idn_benchmark.py [--tranco data/tranco.zip]
       [--out docs/idn-robustness.json]
Requires the Tranco zip from scripts/fetch_data.py. No sklearn needed:
AUC is the Mann-Whitney rank statistic.
"""
import argparse
import json
import sys
import zipfile

sys.path.insert(0, "src")
from siyaj.brands import BRANDS, OFFICIAL_DOMAINS
from siyaj.taqlid import score_host

# Latin letter -> visually confusable Cyrillic/Greek lookalike
LOOKALIKE = {
    "a": "а", "b": "Ь", "c": "с", "d": "ԁ", "e": "е", "g": "ց",
    "h": "һ", "i": "і", "j": "ј", "k": "к", "l": "ӏ", "m": "м",
    "n": "ո", "o": "о", "p": "р", "s": "ѕ", "t": "т", "u": "ս",
    "v": "ν", "w": "ա", "x": "х", "y": "у", "z": "ᴢ",
}


def idn_attacks():
    """Deterministic (unicode_host, punycode_host, n_subs) list."""
    out, seen = [], set()
    for brand in BRANDS:
        for tok in brand.tokens:
            t = tok.replace("-", "")
            if len(t) < 4:
                continue
            idx = [i for i, ch in enumerate(t) if ch in LOOKALIKE]
            if not idx:
                continue
            variants = [[idx[0]]]
            if len(idx) >= 2:
                variants.append(idx[:2])
            for subs in variants:
                label = "".join(
                    LOOKALIKE[ch] if i in subs else ch for i, ch in enumerate(t)
                )
                host = label + ".com"
                if host in seen:
                    continue
                seen.add(host)
                try:
                    puny = label.encode("idna").decode("ascii") + ".com"
                except (UnicodeError, ValueError):
                    continue
                out.append((host, puny, len(subs)))
    return out


def auc(pos, neg):
    """Mann-Whitney AUC with tie handling."""
    ranked = sorted([(s, 1) for s in pos] + [(s, 0) for s in neg])
    ranks, i = {}, 0
    # average ranks for ties, 1-based
    rank_of = [0.0] * len(ranked)
    while i < len(ranked):
        j = i
        while j + 1 < len(ranked) and ranked[j + 1][0] == ranked[i][0]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            rank_of[k] = avg
        i = j + 1
    sum_pos = sum(r for r, (_, y) in zip(rank_of, ranked) if y == 1)
    n_pos, n_neg = len(pos), len(neg)
    return (sum_pos - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", default="data/tranco.zip")
    ap.add_argument("--out", default="docs/idn-robustness.json")
    args = ap.parse_args()

    atk = idn_attacks()
    z = zipfile.ZipFile(args.tranco)
    benign = [l.split(",")[1] for l in
              z.read("top-1m.csv").decode().splitlines()[:20000]]
    benign = [d for d in benign if d not in OFFICIAL_DOMAINS]

    benign_scores = [score_host(d, BRANDS)["score"] for d in benign]
    sb = sorted(benign_scores, reverse=True)
    thr_1pct = sb[int(0.01 * len(sb))]

    result = {
        "n_attacks": len(atk),
        "n_benign": len(benign),
        "benign_threshold_1pct_fpr": thr_1pct,
        "benign_share_ge_0.75": sum(1 for s in benign_scores if s >= 0.75)
        / len(benign_scores),
        "forms": {},
    }
    per_form_scores = {}
    for form, col in (("unicode", 0), ("punycode", 1)):
        scores = [score_host(a[col], BRANDS)["score"] for a in atk]
        per_form_scores[form] = scores
        result["forms"][form] = {
            "auc": auc(scores, benign_scores),
            "recall_at_1pct_fpr": sum(1 for s in scores if s > thr_1pct)
            / len(scores),
            "share_ge_0.90": sum(1 for s in scores if s >= 0.90) / len(scores),
            "share_ge_0.75": sum(1 for s in scores if s >= 0.75) / len(scores),
            "mean_score": sum(scores) / len(scores),
            "min_score": min(scores),
        }
        for n_subs in (1, 2):
            sub = [s for s, a in zip(scores, atk) if a[2] == n_subs]
            if sub:
                result["forms"][form][f"recall_1pct_{n_subs}sub"] = (
                    sum(1 for s in sub if s > thr_1pct) / len(sub))
                result["forms"][form][f"n_{n_subs}sub"] = len(sub)
    result["max_unicode_punycode_score_diff"] = max(
        abs(u - p) for u, p in zip(per_form_scores["unicode"],
                                   per_form_scores["punycode"]))
    result["lowest_unicode_attacks"] = sorted(
        zip(per_form_scores["unicode"], [a[0] for a in atk]))[:10]
    print(json.dumps(result, indent=1, ensure_ascii=False))
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, ensure_ascii=False)
    print("saved", args.out)


if __name__ == "__main__":
    main()
