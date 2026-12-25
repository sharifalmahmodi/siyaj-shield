"""Lexical URL features — computed from the string only.

Siyaj never fetches a suspect URL: fetching attacker infrastructure from a
bank's network is both a safety and a tipping-off problem. Every feature
here is derivable offline, which also makes scoring fast and reproducible.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse

from .taqlid import registrable_domain

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "rebrand.ly"}
SUSPICIOUS_TLD = {"xyz", "top", "click", "loan", "win", "zip", "mov", "gq",
                  "tk", "ml", "cf", "ga", "work", "party", "science", "cam",
                  "rest", "uno", "sbs", "cfd", "bond", "quest", "lol", "icu"}
PHISH_WORDS = ["login", "signin", "verify", "secure", "account", "update",
               "confirm", "banking", "wallet", "password", "otp", "bonus",
               "prize", "gift", "free", "unlock", "recover", "billing",
               "support", "activate", "suspend", "limited", "urgent"]

FEATURE_NAMES = [
    "len_url", "len_host", "n_dots_host", "n_hyphens_host", "n_digits_host_ratio",
    "n_subdomains", "has_ip_host", "has_at", "has_port", "is_https",
    "punycode", "shortener", "suspicious_tld", "phish_words", "entropy_host",
    "len_path", "n_slashes_path", "has_query", "digit_ratio_url",
    "vowel_ratio_host", "max_label_len", "taqlid_score", "taqlid_subdomain",
    "brand_lure_combo", "script_mixed_host",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_ip_host(host: str) -> bool:
    """Dotted quad plus the forms browsers also accept as IPs: single
    decimal/hex integer (2130706433, 0x7f000001), octal parts
    (0177.0.0.1), short forms (127.1) and IPv6 literals ([::1] reaches
    here without brackets via urlparse.hostname)."""
    if ":" in host:  # IPv6 literal
        return bool(re.fullmatch(r"[0-9a-f:]+", host))
    if re.fullmatch(r"0x[0-9a-f]+", host):
        return True
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return False
    for part in parts:
        if re.fullmatch(r"0x[0-9a-f]+", part):
            continue
        if not part.isdigit():
            return False
    return True


def extract(url: str, taqlid: dict | None = None) -> dict:
    s = url.strip()
    if "://" not in s:
        s = "http://" + s
    p = urlparse(s)
    try:
        port = p.port
    except ValueError:  # invalid/out-of-range port: feature, not a crash
        port = -1
    host = (p.hostname or "").lower()
    reg = registrable_domain(host)
    labels = host.split(".") if host else []
    reg_labels = reg.split(".")
    main = reg_labels[0] if reg_labels else ""
    tld = labels[-1] if labels else ""
    letters = [c for c in main if c.isalpha()]
    vowels = sum(1 for c in letters if c in "aeiou")
    tq = (taqlid or {}).get("score", 0.0)
    f = {
        "len_url": len(url),
        "len_host": len(host),
        "n_dots_host": host.count("."),
        "n_hyphens_host": host.count("-"),
        "n_digits_host_ratio": (sum(c.isdigit() for c in host) / len(host)) if host else 0.0,
        "n_subdomains": max(0, len(labels) - len(reg_labels)),
        "has_ip_host": 1.0 if _is_ip_host(host) else 0.0,
        "has_at": 1.0 if "@" in url.split("://", 1)[-1].split("/")[0] else 0.0,
        "has_port": 1.0 if port else 0.0,
        "is_https": 1.0 if p.scheme == "https" else 0.0,
        "punycode": 1.0 if "xn--" in host else 0.0,
        "shortener": 1.0 if reg in SHORTENERS else 0.0,
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLD else 0.0,
        "phish_words": float(sum(1 for w in PHISH_WORDS if w in url.lower())),
        "entropy_host": _entropy(main),
        "len_path": len(p.path),
        "n_slashes_path": p.path.count("/"),
        "has_query": 1.0 if p.query else 0.0,
        "digit_ratio_url": (sum(c.isdigit() for c in url) / len(url)) if url else 0.0,
        "vowel_ratio_host": (vowels / len(letters)) if letters else 0.0,
        "max_label_len": max((len(l) for l in labels), default=0),
        "taqlid_score": float(tq),
        "taqlid_subdomain": 1.0 if (taqlid or {}).get("position") == "subdomain" else 0.0,
        "brand_lure_combo": float(tq) * min(3.0, sum(1 for w in PHISH_WORDS if w in url.lower())),
        "script_mixed_host": 1.0 if (any("\u0600" <= c <= "\u06ff" for c in host)
                                     and any(c.isascii() and c.isalpha() for c in host)) else 0.0,
    }
    return {k: float(f[k]) for k in FEATURE_NAMES}
