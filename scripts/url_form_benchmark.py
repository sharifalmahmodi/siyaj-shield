"""URL-form deception benchmark for TAQLID (added 2026-12-24, v0.3.0).

Attacks are generated deterministically from the brand registry (synthetic,
disclosed): the brand's official domain or token is placed where a victim
reads it as the destination but the browser does not go there — URL
userinfo (https://arabbank.com@evil.example/), schemeless userinfo, and a
percent-encoded brand token in the path. The benign side is real (Tranco
top-20k hosts as https URLs, official registry domains removed), the same
benign set as scripts/benchmark.py and scripts/idn_benchmark.py.

Usage: python scripts/url_form_benchmark.py [--tranco data/tranco.zip]
       [--out docs/url-form.json]
Requires the Tranco zip from scripts/fetch_data.py. No sklearn needed.
"""
import argparse
import json
import sys
import zipfile

sys.path.insert(0, "src")
from siyaj.brands import BRANDS, OFFICIAL_DOMAINS
from siyaj.features import extract
from siyaj.taqlid import score_host, score_url

EVIL = "evil-example.com"


def attacks():
    """Deterministic {family: [url, ...]} from the registry."""
    fam = {"userinfo_official_domain": [], "userinfo_token_password": [],
           "schemeless_userinfo": [], "percent_encoded_path": []}
    for brand in BRANDS:
        dom = brand.domains[0]
        fam["userinfo_official_domain"].append(f"https://{dom}@{EVIL}/login")
        fam["schemeless_userinfo"].append(f"{dom}@{EVIL}/login")
        for tok in brand.tokens:
            t = tok.replace("-", "")
            if len(t) < 5:
                continue
            fam["userinfo_token_password"].append(
                f"https://user:{t}@{EVIL}/login")
            fam["percent_encoded_path"].append(
                f"https://{EVIL}/%{ord(t[0]):02x}{t[1:]}/login")
    return fam


def benign_hosts(tranco_zip):
    with zipfile.ZipFile(tranco_zip) as z:
        name = z.namelist()[0]
        lines = z.read(name).decode("utf-8", "ignore").splitlines()
    hosts = []
    for line in lines:
        parts = line.strip().split(",")
        host = parts[-1].strip().lower()
        if host and host not in OFFICIAL_DOMAINS:
            hosts.append(host)
        if len(hosts) >= 20000:  # Tranco top-20k, as benchmark.py
            break
    return hosts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", default="data/tranco.zip")
    ap.add_argument("--out", default="docs/url-form.json")
    args = ap.parse_args()

    result = {"threshold": 0.75, "families": {}}
    for family, urls in attacks().items():
        scores = [score_url(u, BRANDS)["score"] for u in urls]
        result["families"][family] = {
            "n": len(urls),
            "recall_at_threshold": round(
                sum(s >= 0.75 for s in scores) / len(scores), 4),
            "mean_score": round(sum(scores) / len(scores), 4),
        }
    hosts = benign_hosts(args.tranco)
    # https://host/ has no userinfo and an empty path, so score_host is the
    # same computation score_url performs for these URLs.
    benign_scores = [score_host(h, BRANDS)["score"] for h in hosts]
    result["benign"] = {
        "n": len(hosts),
        "share_at_threshold": round(
            sum(s >= 0.75 for s in benign_scores) / len(benign_scores), 5),
    }
    official = [score_url(f"https://{d}/login", BRANDS) for d in
                sorted(OFFICIAL_DOMAINS)]
    result["official_domains"] = {
        "n": len(official),
        "all_official_zero": all(o["official"] and o["score"] == 0.0
                                 for o in official),
    }
    ip_forms = ["http://2130706433/login", "http://0x7f000001/login",
                "http://0177.0.0.1/login", "http://127.1/login",
                "http://[::1]/login", "http://192.168.1.1/login"]
    result["ip_host_forms"] = {
        u: extract(u)["has_ip_host"] for u in ip_forms}
    result["ip_host_forms"]["https://example.com/login"] = \
        extract("https://example.com/login")["has_ip_host"]
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
