# ADR 0001 — Never fetch a suspect URL

Status: accepted.

Fetching a reported phishing URL from the defender's network (a) tips off
the attacker that the campaign is detected, (b) exposes the fetcher to
drive-by payloads and fingerprinting, (c) makes verdicts non-reproducible
(the page changes or cloaks). Siyaj therefore scores only the URL string,
the brand registry and the message text. Content-based signals (page
similarity, certificate transparency, WHOIS age) belong in a separate,
isolated enrichment service the operator may add — never in the core path.
