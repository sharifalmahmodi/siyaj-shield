"""Train the lexical URL model and export weights to src/siyaj/model.json.

Requires scikit-learn + pyarrow (training only; runtime is stdlib).
Adapted algorithm: classic lexical logistic regression for phishing URLs,
modified with TAQLID impersonation features (score, subdomain position,
brand x lure interaction, script mixing). The before/after ablation is in
docs/benchmarks.md.
"""
import json
import sys

sys.path.insert(0, "src")
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

from siyaj.brands import BRANDS
from siyaj.features import FEATURE_NAMES, extract
from siyaj.taqlid import score_url


def load(path):
    d = pd.read_parquet(path)
    return list(d.url), [1 if s == "phishing" else 0 for s in d.status]


def matrix(urls, with_taqlid=True):
    rows = []
    for u in urls:
        tq = score_url(u, BRANDS) if with_taqlid else None
        f = extract(u, tq)
        rows.append([f[k] for k in FEATURE_NAMES])
    return rows


if __name__ == "__main__":
    Xtr_urls, ytr = load("data/train.parquet")
    Xte_urls, yte = load("data/test.parquet")
    for name, wt in [("lexical_only", False), ("lexical_plus_taqlid", True)]:
        Xtr, Xte = matrix(Xtr_urls, wt), matrix(Xte_urls, wt)
        sc = StandardScaler().fit(Xtr)
        clf = LogisticRegression(max_iter=1000).fit(sc.transform(Xtr), ytr)
        p = clf.predict_proba(sc.transform(Xte))[:, 1]
        print(name, "AUC", round(roc_auc_score(yte, p), 4),
              "AP", round(average_precision_score(yte, p), 4))
        if wt:
            json.dump({"features": FEATURE_NAMES, "mean": sc.mean_.tolist(),
                       "scale": sc.scale_.tolist(), "coef": clf.coef_[0].tolist(),
                       "intercept": float(clf.intercept_[0])},
                      open("src/siyaj/model.json", "w"), indent=1)
            print("wrote src/siyaj/model.json")
