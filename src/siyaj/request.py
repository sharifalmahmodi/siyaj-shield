"""Strict input contract for every Siyaj door (API, CLI, SDK, store, worker).

Added in 0.4.0 after measuring what the 0.3.0 doors did with malformed
input (docs/registry-contract.json): brand payloads were stored unvalidated
(a string ``domains`` turned the official-domain exemption into a substring
test; string ``tokens`` made a brand invisible), missing/non-string fields
crashed unnamed, a string ``urls`` was iterated character by character, and
an invalid-port URL raised ValueError out of scoring and killed the feed
worker. Every parser here either returns a normalized value or raises
``RequestError`` naming the field — never a silent coercion, never an
unnamed crash. Valid operator input that merely needs DNS normalization
(uppercase or trailing-dot official domain) is normalized, not refused.
"""
from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlparse

MAX_URL_LEN = 8192
MAX_TEXT_LEN = 20000
MAX_BATCH = 1000

INCIDENT_STATUSES = ("open", "closed")


class RequestError(ValueError):
    """Input refused by name: ``field`` says which field, str() why."""

    def __init__(self, field: str, message: str):
        self.field = field
        super().__init__(f"{field}: {message}")


def _object(body, allowed, required):
    if not isinstance(body, dict):
        raise RequestError("body", "must be a JSON object")
    for key in body:
        if key not in allowed:
            raise RequestError(key, "unknown field")
    for key in required:
        if key not in body:
            raise RequestError(key, "is required")
    return body


def _string(value, field, max_len, allow_empty=False):
    if not isinstance(value, str):
        raise RequestError(field, "must be a string")
    if not allow_empty and not value.strip():
        raise RequestError(field, "must not be empty")
    if len(value) > max_len:
        raise RequestError(field, f"must be at most {max_len} characters")
    return value


# --- brand registry --------------------------------------------------------

# Label: alphanumerics (Unicode) joined by hyphen runs; no leading/trailing
# hyphen, no underscore. (The pre-0.5.0 pattern forbade interior hyphens
# entirely, refusing hyphenated official/blocked hosts.)
_LABEL_RE = re.compile(r"[^\W_]+(?:-+[^\W_]+)*\Z", re.UNICODE)
_TOKEN_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")


def normalize_domain(value, field="domains") -> str:
    """Normalize an official domain, or refuse it by name.

    Case and a trailing dot are DNS-insignificant and normalized away.
    Anything that is not a bare registrable-looking domain (scheme, path,
    port, userinfo, wildcard, whitespace, single label) is refused: stored
    verbatim it would never match a registrable domain, so the exemption
    would silently never fire and the official domain would false-block.
    """
    if not isinstance(value, str):
        raise RequestError(field, "each domain must be a string")
    dom = value.strip().lower().rstrip(".")
    if not dom:
        raise RequestError(field, "domain must not be empty")
    if len(dom) > 253:
        raise RequestError(field, "domain is too long")
    if any(c in dom for c in " /:@*?#[]_") or "://" in dom:
        raise RequestError(
            field, f"{value!r} is not a bare domain "
                   "(no scheme, path, port, wildcard or spaces)")
    labels = dom.split(".")
    if len(labels) < 2:
        raise RequestError(field, f"{value!r} has no dot; "
                                  "an official domain needs a TLD")
    for label in labels:
        if not 1 <= len(label) <= 63 or not _LABEL_RE.fullmatch(label):
            raise RequestError(field, f"{value!r} has an invalid label")
    if labels[-1].isdigit():
        raise RequestError(field, f"{value!r} looks like an IP address, "
                                  "not a brand domain")
    return dom


def _string_list(value, field, max_items, allow_empty=False):
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise RequestError(field, "must be a list of strings")
    if not allow_empty and not value:
        raise RequestError(field, "must not be empty")
    if len(value) > max_items:
        raise RequestError(field, f"at most {max_items} entries")
    return list(value)


def _tokens(value, field, allow_empty=False):
    out = []
    for tok in _string_list(value, field, 50, allow_empty):
        if not isinstance(tok, str):
            raise RequestError(field, "each token must be a string")
        tok = tok.strip().lower()
        if not 2 <= len(tok) <= 63 or not _TOKEN_RE.fullmatch(tok):
            raise RequestError(
                field, f"{tok!r} is not a Latin brand token "
                       "(2-63 chars, letters/digits/hyphens)")
        if tok not in out:
            out.append(tok)
    return out


def validate_brand_fields(name_en, name_ar, domains, tokens, variants):
    """Normalize one brand registry entry or raise RequestError by field."""
    name_en = _string(name_en, "name_en", 200).strip()
    name_ar = _string(name_ar, "name_ar", 200, allow_empty=True).strip()
    doms = []
    for dom in _string_list(domains, "domains", 50):
        dom = normalize_domain(dom)
        if dom not in doms:
            doms.append(dom)
    return {
        "name_en": name_en,
        "name_ar": name_ar,
        "domains": doms,
        "tokens": _tokens(tokens, "tokens"),
        "variants": _tokens(variants, "variants", allow_empty=True),
    }


def parse_brand_payload(body) -> dict:
    _object(body, {"name_en", "name_ar", "domains", "tokens", "variants"},
            {"name_en", "domains", "tokens"})
    return validate_brand_fields(body["name_en"], body.get("name_ar", ""),
                                 body["domains"], body["tokens"],
                                 body.get("variants", []))


# --- check / batch / block / incident / feed -------------------------------

def validate_url(value, field="url") -> str:
    """A scorable URL/host string, or a refusal naming the field.

    Malformed authorities (invalid port, broken IPv6 brackets) are refused
    here instead of raising ValueError out of feature extraction.
    """
    url = _string(value, field, MAX_URL_LEN).strip()
    if any(c.isspace() or ord(c) < 0x20 for c in url):
        raise RequestError(field, "must not contain whitespace or controls")
    s = url if "://" in url else "https://" + url
    try:
        parsed = urlparse(s)
        _ = parsed.port  # raises ValueError on invalid/out-of-range port
    except ValueError as exc:
        raise RequestError(field, f"malformed URL authority ({exc})") from None
    if "://" in url and parsed.scheme not in ("http", "https"):
        raise RequestError(field, "scheme must be http or https")
    if not parsed.hostname:
        raise RequestError(field, "no host in URL")
    return url


def parse_check_url(body) -> str:
    _object(body, {"url"}, {"url"})
    return validate_url(body["url"])


def validate_text(value, field="text") -> str:
    return _string(value, field, MAX_TEXT_LEN)


def parse_check_message(body) -> str:
    _object(body, {"text"}, {"text"})
    return validate_text(body["text"])


def parse_batch(body) -> list:
    _object(body, {"urls"}, {"urls"})
    urls = body["urls"]
    if isinstance(urls, str) or not isinstance(urls, (list, tuple)):
        raise RequestError("urls", "must be a list of URL strings")
    if not urls:
        raise RequestError("urls", "must not be empty")
    if len(urls) > MAX_BATCH:
        raise RequestError("urls", f"at most {MAX_BATCH} URLs per batch; "
                                   "split the batch instead of truncating")
    return [validate_url(u, f"urls[{i}]") for i, u in enumerate(urls)]


def canonical_host(host) -> str:
    """Canonical form for blocklist storage/matching, or "" if unusable.

    Lowercase, trailing dot stripped, Unicode IDN labels IDNA-encoded to
    punycode so the Unicode and xn-- forms of one host match each other.
    """
    if not isinstance(host, str):
        return ""
    host = host.strip().lower().rstrip(".")
    if not host or any(c.isspace() or ord(c) < 0x20 for c in host):
        return ""
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    labels = []
    for label in host.split("."):
        if not label:
            return ""
        try:
            labels.append(label.encode("idna").decode("ascii"))
        except (UnicodeError, ValueError):
            return ""
    return ".".join(labels)


def validate_block_host(raw) -> str:
    """A blockable host (bare or full URL), normalized, or refusal by name.

    0.5.0: before, ``evil#.com`` / ``evil;.com`` / ``-evil.com`` /
    single-label hosts were stored verbatim and corrupted hosts/RPZ
    exports; a subdomain of a blocked host was not blocked at all.
    """
    raw = _string(raw, "host", MAX_URL_LEN).strip()
    from .taqlid import host_of
    host = canonical_host(host_of(raw) if any(c in raw for c in "/@") else raw)
    if not host:
        raise RequestError("host", "no valid host to block")
    try:
        ipaddress.ip_address(host)
        return host  # IP hosts block exactly, never by suffix
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2:
        raise RequestError("host", f"{raw!r} is a single label; "
                                   "block a registrable host or an IP")
    if len(host) > 253 or any(not 1 <= len(l) <= 63
                              or not _LABEL_RE.fullmatch(l) for l in labels):
        raise RequestError("host", f"{raw!r} is not a valid host")
    if labels[-1].isdigit():
        raise RequestError("host", f"{raw!r} looks like a malformed IP")
    return host


def parse_block(body) -> tuple:
    _object(body, {"host", "reason"}, {"host"})
    host = validate_block_host(body["host"])
    reason = _string(body.get("reason", "analyst"), "reason", 200)
    return host, reason


def parse_incident_status(body) -> dict:
    _object(body, {"id", "status", "assignee", "note"}, {"id", "status"})
    iid = body["id"]
    if isinstance(iid, bool) or not isinstance(iid, int) or iid < 1:
        raise RequestError("id", "must be a positive integer incident id")
    if body["status"] not in INCIDENT_STATUSES:
        raise RequestError("status", "must be one of "
                                     + ", ".join(INCIDENT_STATUSES))
    out = {"id": iid, "status": body["status"]}
    for key in ("assignee", "note"):
        val = body.get(key)
        out[key] = None if val is None else _string(val, key, 500,
                                                    allow_empty=True)
    return out


def parse_feed_job(body) -> str:
    _object(body, {"url"}, set())
    url = body.get("url", "")
    if url == "":
        return ""
    url = _string(url, "url", 2048).strip()
    if "://" not in url:
        raise RequestError("url", "feed URL must include http:// or https://")
    return validate_url(url)


def parse_json_body(raw: bytes) -> dict:
    if not raw:
        return {}
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RequestError("body", f"invalid JSON ({exc})") from None
    if not isinstance(body, dict):
        raise RequestError("body", "must be a JSON object")
    return body
