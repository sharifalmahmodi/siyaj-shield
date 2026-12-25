"""TAQLID — Transliteration-Aware Quantified Lookalike Impersonation Distance.

Original algorithm by Sharif Ahmed Mohammed Musaed AL-MAHMODI (AI-assisted
implementation, disclosed). Designed for a sub-problem generic typosquat
tools do not solve: scoring how strongly a candidate domain impersonates
an *Arab* brand, where the same Arabic name legitimately appears in many
Latin spellings (al-/el-, ة a/ah, ي i/y/ee, خ kh/x, ش sh, ج j/g), attackers
add lure words (secure/login/verify/update), fold homoglyphs (rn->m,
0->o, 1->l), and park the brand token in a subdomain or path of a foreign
registrable domain.

TAQLID(candidate, brand) in [0, 1], higher = stronger impersonation:

1. Skeleton folding of candidate labels and brand tokens (homoglyph and
   leet folding, hyphen removal, repeated-letter collapse).
2. Weighted Damerau-Levenshtein between folded candidate label and every
   folded brand token/variant, with substitution costs lowered for
   confusable pairs (visual: o/0 l/1 rn/m vv/w cl/d; phonetic Arabic-Latin:
   i/y, c/k/q, s/z, g/j, ph/f, ou/u, ee/i) and cheap transposition.
3. Lure-token stripping: trust words attached to the brand token
   (alrajhi-secure, login-absher) are removed at a small penalty instead
   of counting as full edit distance — attackers add them precisely to
   look official.
4. Position term: brand token found in subdomain/path while the
   registrable domain is not official raises the score; an official
   registrable domain scores 0 (exemption) regardless of subdomains.

Complexity: O(B * T * L^2) for B brands, T tokens/brand, label length L;
with the shipped registry this is microseconds-to-milliseconds per URL in
pure Python (measured in docs/benchmarks.md).
"""
from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote, urlparse

LURE_WORDS = {
    "secure", "login", "signin", "sign", "verify", "verification", "update",
    "account", "accounts", "online", "banking", "bank", "pay", "payment",
    "wallet", "support", "help", "service", "services", "official", "auth",
    "confirm", "activate", "unlock", "recover", "billing", "customer",
    "portal", "app", "mobile", "web", "eg", "sa", "ae", "qa", "kw", "jo",
    "lb", "ma", "dz", "iq", "ye", "gov", "net", "com", "org", "info", "site",
    "today", "now", "free", "bonus", "gift", "prize", "offer", "promo",
    "reward", "rewards", "cashback", "refund", "alert", "notice",
}

_LURES_BY_LEN = sorted(LURE_WORDS, key=len, reverse=True)
_HOMOGLYPH = {"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "8": "b",
              "@": "a", "$": "s", "!": "i", "|": "l"}
_MULTI = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("ph", "f"), ("ou", "u"),
          ("ee", "i"), ("oo", "u"), ("kh", "x"), ("sh", "c"), ("th", "t"),
          ("dh", "d"), ("gh", "g"), ("ck", "k"), ("qu", "q")]
_CONFUSABLE = [set(p) for p in
               [("i", "y"), ("c", "k"), ("c", "q"), ("k", "q"), ("s", "z"),
                ("g", "j"), ("u", "o"), ("a", "e"), ("b", "p"), ("f", "v"),
                ("m", "n"), ("d", "t"), ("x", "h"), ("c", "s"), ("j", "y")]]


# Cyrillic/Greek/Armenian letters that render like Latin ones (IDN
# homograph attacks). Keys are lowercase; skeleton() lowercases first.
# Folding them to Latin makes pаypal (Cyrillic а) skeletonise to paypal
# instead of dropping the letter. Measured in docs/benchmarks.md §6.
_LOOKALIKE_FOLD = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "ѕ": "s", "і": "i", "ј": "j", "һ": "h", "ԁ": "d", "ӏ": "l",
    "ь": "b", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w",
    "β": "b", "η": "n", "ո": "n", "ս": "u", "ց": "g", "ա": "w",
    "օ": "o", "ᴢ": "z",
}


def decode_idn(host: str) -> str:
    """Decode punycode (xn--) labels to Unicode; keep failures as-is.

    Feeds and logs carry the punycode form of an IDN homograph while the
    victim sees the Unicode rendering — both must score identically.
    """
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def skeleton(text: str) -> str:
    """Fold a label to its visual/phonetic skeleton."""
    t = unicodedata.normalize("NFKD", text.lower())
    t = "".join(c for c in t if not unicodedata.combining(c))
    t = "".join(_LOOKALIKE_FOLD.get(c, c) for c in t)
    t = "".join(_HOMOGLYPH.get(c, c) for c in t)
    for a, b in _MULTI:
        t = t.replace(a, b)
    t = re.sub(r"[^a-z0-9]", "", t)
    t = re.sub(r"(.)\1+", r"\1", t)  # collapse repeats: allah->alah
    return t


def _sub_cost(a: str, b: str) -> float:
    if a == b:
        return 0.0
    for pair in _CONFUSABLE:
        if a in pair and b in pair:
            return 0.35
    return 1.0


def weighted_distance(a: str, b: str) -> float:
    """Weighted Damerau-Levenshtein (optimal string alignment)."""
    la, lb = len(a), len(b)
    if la == 0:
        return float(lb)
    if lb == 0:
        return float(la)
    prev2 = None
    prev = [float(j) for j in range(lb + 1)]
    for i in range(1, la + 1):
        cur = [float(i)] + [0.0] * lb
        for j in range(1, lb + 1):
            cur[j] = min(
                prev[j] + 1.0,                       # deletion
                cur[j - 1] + 1.0,                    # insertion
                prev[j - 1] + _sub_cost(a[i - 1], b[j - 1]),
            )
            if (prev2 is not None and i > 1 and j > 1
                    and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]):
                cur[j] = min(cur[j], prev2[j - 2] + 0.5)  # transposition
        prev2, prev = prev, cur
    return prev[lb]


def similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return max(0.0, 1.0 - weighted_distance(a, b) / max(len(a), len(b)))


def strip_lure_forms(label: str) -> list:
    """All forms from raw label to fully lure-stripped core.

    Every intermediate is kept: stripping can eat part of the brand
    itself (arabbankonline -> arabbank -> arab), and the right stopping
    point depends on the brand being compared.
    """
    forms = [(label.lower(), 0)]
    core, n = strip_lures(label)
    # rebuild intermediates by stripping one lure at a time from the
    # hyphen-cleaned label
    parts = [p for p in re.split(r"[-_]", label.lower()) if p]
    kept = [p for p in parts if p not in LURE_WORDS]
    cur, cnt = ("".join(kept) if kept else label.lower()), len(parts) - len(kept)
    if cur != label.lower():
        forms.append((cur, cnt))
    while True:
        nxt = None
        for w in _LURES_BY_LEN:
            if len(cur) - len(w) >= 4 and cur.startswith(w):
                nxt = cur[len(w):]; break
            if len(cur) - len(w) >= 4 and cur.endswith(w):
                nxt = cur[:-len(w)]; break
        if nxt is None:
            break
        cur, cnt = nxt, cnt + 1
        forms.append((cur, cnt))
    return forms


def strip_lures(label: str) -> tuple[str, int]:
    """Remove lure words glued to a label; return (core, n_lures)."""
    parts = [p for p in re.split(r"[-_]", label.lower()) if p]
    n = 0
    if len(parts) > 1:
        kept = [p for p in parts if p not in LURE_WORDS]
        if kept:
            label = "".join(kept)
            n = len(parts) - len(kept)
    core = label.lower()
    changed = True
    while changed:
        changed = False
        for w in _LURES_BY_LEN:
            if len(core) - len(w) >= 4 and core.startswith(w):
                core, n, changed = core[len(w):], n + 1, True
            elif len(core) - len(w) >= 4 and core.endswith(w):
                core, n, changed = core[:-len(w)], n + 1, True
    return core, n


# Second-level public suffixes common in Arab ccTLDs (co/com/gov/... .xx)
_SLD = {"co", "com", "gov", "org", "net", "edu", "ac", "sch", "mil"}


def registrable_domain(host: str) -> str:
    labels = [l for l in host.lower().strip(".").split(".") if l]
    if len(labels) >= 3 and labels[-2] in _SLD and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return host.lower()


def _parse(url_or_host: str):
    """urlparse with a scheme assumed when missing, so schemeless
    userinfo (arabbank.com@evil.example/login) parses its authority the
    way a browser would instead of treating userinfo as part of the host."""
    s = url_or_host.strip()
    if "://" not in s:
        s = "https://" + s
    return urlparse(s)


def host_of(url_or_host: str) -> str:
    # Trailing dot is DNS-insignificant; keep it out of the host identity
    # so blocklist/incident matching cannot be bypassed with "evil.com.".
    return decode_idn((_parse(url_or_host).hostname or "").lower()).rstrip(".")


_TOKEN_CACHE: dict = {}


def _brand_token_skeletons(brands):
    # Content key, not id(brands): a freed registry list's id can be
    # reused by a different registry, which would silently score against
    # the previous registry's tokens (0.4.0).
    key = tuple((b.name_en, tuple(b.all_tokens)) for b in brands)
    if len(_TOKEN_CACHE) > 8:
        _TOKEN_CACHE.clear()
    if key not in _TOKEN_CACHE:
        _TOKEN_CACHE[key] = [
            (brand, token, skeleton(token))
            for brand in brands for token in brand.all_tokens
            if len(skeleton(token)) >= 3
        ]
    return _TOKEN_CACHE[key]


def score_host(host: str, brands) -> dict:
    """Best TAQLID impersonation match for a host against the registry."""
    host = decode_idn(host.lower().strip("."))
    reg = registrable_domain(host)
    labels = host.split(".")
    reg_labels = reg.split(".")
    sub_labels = labels[:len(labels) - len(reg_labels)] if len(labels) > len(reg_labels) else []
    main_label = reg_labels[0] if reg_labels else ""
    best = {"score": 0.0, "brand": None, "brand_ar": None, "token": None,
            "position": None, "official": False, "registrable": reg}
    for brand in brands:
        if reg in brand.domains:
            return {**best, "score": 0.0, "brand": brand.name_en,
                    "brand_ar": brand.name_ar, "official": True}
    candidates = [(skeleton(form), n) for form, n in strip_lure_forms(main_label)]
    for brand, token, skel_tok in _brand_token_skeletons(brands):
        if True:
            score = 0.0
            for skel_core, n_l in candidates:
                # prune: similarity cannot exceed min/max length ratio
                if min(len(skel_core), len(skel_tok)) / max(len(skel_core), len(skel_tok), 1) < 0.45:
                    continue
                sim = similarity(skel_core, skel_tok)
                # short tokens (stc, du, nbe) only count near-exact
                if len(token) <= 3 and sim < 0.99:
                    sim = 0.0
                score = max(score, sim * (0.97 ** n_l))
            if score > best["score"]:
                best.update(score=score, brand=brand.name_en,
                            brand_ar=brand.name_ar, token=token,
                            position="registrable")
            # brand token parked in a subdomain of a foreign domain
            for sub in sub_labels:
                sub_core, _ = strip_lures(sub)
                s_sim = similarity(skeleton(sub_core), skel_tok)
                if len(token) <= 3 and s_sim < 0.99:
                    s_sim = 0.0
                s_score = s_sim * 0.92
                if s_score > best["score"]:
                    best.update(score=s_score, brand=brand.name_en,
                                brand_ar=brand.name_ar, token=token,
                                position="subdomain")
    return best


def _decoded_skeleton(text: str) -> str:
    """Skeleton after percent-decoding (twice, for double encoding), so
    %61rabbank and %2561rabbank fold to the same skeleton as arabbank."""
    for _ in range(2):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return skeleton(text.lower())


def score_url(url: str, brands) -> dict:
    host = host_of(url)
    result = score_host(host, brands)
    if not result["official"]:
        parsed = _parse(url)
        # Brand in userinfo (https://arabbank.com@evil.example/): the
        # victim reads the brand as the destination while the browser
        # goes to the foreign host — deliberate deception, scored above
        # the path signal. Official-domain userinfo is the strongest
        # form; a bare brand token in userinfo/password is next.
        userinfo = ""
        if parsed.username or parsed.password:
            userinfo = ":".join(p for p in (parsed.username,
                                            parsed.password) if p)
        if userinfo:
            ui_skel = _decoded_skeleton(userinfo)
            for brand in brands:
                cand = None
                if any(_decoded_skeleton(d) in ui_skel
                       for d in brand.domains):
                    cand = 0.95
                elif any(len(t.replace("-", "")) >= 5
                         and skeleton(t) in ui_skel
                         for t in brand.all_tokens):
                    cand = 0.90
                if cand is not None and cand > result["score"]:
                    result.update(score=cand, brand=brand.name_en,
                                  brand_ar=brand.name_ar,
                                  token=brand.tokens[0],
                                  position="userinfo")
        # brand token in path of a foreign domain: weaker but real signal
        path_skel = _decoded_skeleton(parsed.path)
        for brand in brands:
            for token in brand.all_tokens:
                skel_tok = skeleton(token)
                if len(token.replace("-", "")) >= 5 and skel_tok in path_skel:
                    cand = 0.78
                    if cand > result["score"]:
                        result.update(score=cand, brand=brand.name_en,
                                      brand_ar=brand.name_ar, token=token,
                                      position="path")
    result["host"] = host
    return result
