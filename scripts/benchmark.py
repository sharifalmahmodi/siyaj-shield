"""Impersonation benchmark: TAQLID vs Levenshtein / Jaro-Winkler baselines.

Attacks are generated from brand tokens by documented families (typo,
homoglyph, lure, subdomain, transliteration) — synthetic attacks, disclosed.
Benign side is real: Tranco top-20k domains. Requires data/tranco.zip
(scripts/fetch_data.py) and scikit-learn for AUC/AP.
"""
import json, random, sys, zipfile
sys.path.insert(0, "src")
from collections import Counter
from sklearn.metrics import roc_auc_score, average_precision_score
from siyaj.brands import BRANDS, OFFICIAL_DOMAINS
from siyaj.taqlid import score_host

rng = random.Random(42)

# ---- impersonation benchmark ----
def lev(a, b):
    if len(a) < len(b): a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j-1] + 1, prev[j-1] + (ca != cb)))
        prev = cur
    return prev[-1]

def jaro(s1, s2):
    if s1 == s2: return 1.0
    l1, l2 = len(s1), len(s2)
    if not l1 or not l2: return 0.0
    md = max(l1, l2) // 2 - 1
    m1, m2, matches = [0]*l1, [0]*l2, 0
    for i in range(l1):
        for j in range(max(0, i-md), min(l2, i+md+1)):
            if not m2[j] and s1[i] == s2[j]:
                m1[i] = m2[j] = 1; matches += 1; break
    if not matches: return 0.0
    t, k = 0, 0
    for i in range(l1):
        if m1[i]:
            while not m2[k]: k += 1
            t += s1[i] != s2[k]; k += 1
    return (matches/l1 + matches/l2 + (matches - t//2)/matches) / 3

def jw(a, b):
    j = jaro(a, b)
    prefix = 0
    for x, y in zip(a, b):
        if x == y and prefix < 4: prefix += 1
        else: break
    return j + prefix * 0.1 * (1 - j)

KB = {"a":"sq","s":"adw","d":"sf","f":"dg","g":"fh","h":"gj","j":"hk","k":"jl",
      "q":"wa","w":"qe","e":"wr","r":"et","t":"ry","y":"tu","u":"yi","i":"uo",
      "o":"ip","p":"o","z":"xa","x":"zc","c":"xv","v":"cb","b":"vn","n":"bm","m":"n"}

def attacks():
    out = []  # (host, family)
    tlds = ["com", "net", "xyz", "top", "site", "online", "info", "click"]
    for b in BRANDS:
        for tok in b.tokens:
            if len(tok) < 4: continue
            t = tok.replace("-", "")
            # typo family
            i = rng.randrange(1, len(t))
            out.append((t[:i] + t[i+1:] + "." + rng.choice(tlds), "typo-delete"))
            i = rng.randrange(len(t) - 1)
            out.append((t[:i] + t[i+1] + t[i] + t[i+2:] + "." + rng.choice(tlds), "typo-swap"))
            i = rng.randrange(len(t))
            if t[i] in KB:
                out.append((t[:i] + rng.choice(KB[t[i]]) + t[i+1:] + "." + rng.choice(tlds), "typo-keyboard"))
            # homoglyph family
            h = t.replace("o", "0").replace("l", "1").replace("m", "rn").replace("w", "vv")
            if h != t: out.append((h + "." + rng.choice(tlds), "homoglyph"))
            # lure family
            out.append((f"{t}-secure.{rng.choice(tlds)}", "lure"))
            out.append((f"login-{t}-verify.{rng.choice(tlds)}", "lure"))
            out.append((f"{t}online-{rng.choice(['account','update','support'])}.{rng.choice(tlds)}", "lure"))
            # subdomain family
            out.append((f"{t}.secure-{rng.choice(['login','verify','account'])}.{rng.choice(tlds)}", "subdomain"))
            out.append((f"{t}-login.{rng.choice(['xyz','top','click'])}", "subdomain-lure"))
        for v in b.variants:
            vv = v.replace("-", "")
            if len(vv) >= 4 and vv not in b.tokens:
                out.append((f"{vv}.{rng.choice(tlds)}", "transliteration"))
                out.append((f"{vv}-secure.{rng.choice(tlds)}", "transliteration-lure"))
    # dedupe, drop official
    seen, res = set(), []
    for h, fam in out:
        if h not in seen and h not in OFFICIAL_DOMAINS:
            seen.add(h); res.append((h, fam))
    return res

atk = attacks()
z = zipfile.ZipFile("data/tranco.zip")
benign = [l.split(",")[1] for l in z.read("top-1m.csv").decode().splitlines()[:20000]]
benign = [d for d in benign if d not in OFFICIAL_DOMAINS]
print("attacks", len(atk), "benign", len(benign))
from collections import Counter
print(Counter(f for _, f in atk))

canon = [t.replace("-", "") for b in BRANDS for t in b.tokens if len(t) >= 4]
alltok = [t.replace("-", "") for b in BRANDS for t in b.all_tokens if len(t) >= 4]

def main_label(host):
    from siyaj.taqlid import registrable_domain
    return registrable_domain(host).split(".")[0].replace("-", "")

def base_lev(host, toks):
    lab = main_label(host)
    return max([1 - lev(lab, t) / max(len(lab), len(t)) for t in toks
                if min(len(lab), len(t)) / max(len(lab), len(t)) > 0.45] or [0.0])

def base_jw(host, toks):
    lab = main_label(host)
    return max([jw(lab, t) for t in toks
                if min(len(lab), len(t)) / max(len(lab), len(t)) > 0.45] or [0.0])

scorers = {
    "taqlid": lambda h: score_host(h, BRANDS)["score"],
    "levenshtein_canon": lambda h: base_lev(h, canon),
    "levenshtein_variants": lambda h: base_lev(h, alltok),
    "jaro_winkler_canon": lambda h: base_jw(h, canon),
}
bench = {}
for name, fn in scorers.items():
    pa = [fn(h) for h, _ in atk]
    pb = [fn(h) for h in benign]
    y = [1]*len(pa) + [0]*len(pb)
    bench[name] = {"auc": roc_auc_score(y, pa + pb), "ap": average_precision_score(y, pa + pb)}
    # recall at FPR 0.1% and 1%
    sb = sorted(pb, reverse=True)
    for fpr in (0.001, 0.01):
        thr = sb[int(fpr * len(sb))]
        bench[name][f"recall_fpr_{fpr}"] = float(sum(1 for x in pa if x > thr) / len(pa))
        bench[name][f"thr_fpr_{fpr}"] = thr
    print(name, bench[name])
    if name == "taqlid":
        fam_recall = {}
        thr = bench[name]["thr_fpr_0.01"]
        for fam in sorted(set(f for _, f in atk)):
            vals = [p for p, (_, f) in zip(pa, atk) if f == fam]
            fam_recall[fam] = {"n": len(vals), "recall_at_fpr1pct": sum(1 for x in vals if x > thr)/len(vals)}
        bench["taqlid_by_family"] = fam_recall
        print(json.dumps(fam_recall, indent=1))
        # worst benign false positives
        fp = sorted(zip(pb, benign), reverse=True)[:15]
        print("top benign scores:", fp)
        bench["top_benign"] = fp
        missed = sorted(zip(pa, [h for h, _ in atk]))[:15]
        print("lowest attacks:", missed)

out = {"impersonation": bench, "n_attacks": len(atk), "n_benign": len(benign)}


json.dump(out, open("benchmark-results.json", "w"), indent=1)
print("saved")
