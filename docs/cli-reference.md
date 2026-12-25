# CLI and API reference

## CLI

```
siyaj check-url <url> [--sheet]     # verdict JSON, or Arabic warning sheet
siyaj check-message "<text>"        # message + embedded-URL verdict
siyaj brands                        # list shipped brand registry
siyaj serve [--host --port --db]    # API + Arabic console (SIYAJ_TOKEN)
siyaj worker [--db] [--once]        # process feed-ingestion job queue
siyaj feed [--db] [--url]           # ingest a threat feed now (default OpenPhish)
siyaj blocklist [--format hosts|rpz|json]
```

## API (bearer token when SIYAJ_TOKEN set)

| Method | Path | Body / result |
|---|---|---|
| GET | `/health` | `{ok, ts}` (no auth) |
| GET | `/` | Arabic RTL analyst console |
| GET | `/api/metrics` | counts |
| GET | `/api/brands` · POST `/api/brands` | registry read/add |
| GET | `/api/incidents` · POST `/api/incidents/status` | triage |
| GET | `/api/blocklist?format=hosts\|rpz\|json` | export |
| POST | `/api/check/url` | `{url}` → verdict (high band opens incident) |
| POST | `/api/check/message` | `{text}` → verdict |
| POST | `/api/check/batch` | `{urls:[...]}` (≤1000) |
| POST | `/api/block` | `{host, reason}` |
| POST | `/api/jobs/feed` | enqueue feed ingestion |

Verdict: `{score, band: high|review|low, brand, brand_ar, position,
taqlid, url_model, reasons_ar, reasons_en, official}` — evidence layers
reported separately, never blended silently.

## Input contract (0.4.0)

Every POST body is validated strictly: unknown/typo keys, missing or
non-string fields, string-instead-of-list `domains`/`tokens`/`urls`,
batches over 1,000, non-enum incident status (`open`/`closed`) and
malformed URL authorities (invalid port, broken IPv6) are refused with
HTTP 400 `{"error": "<field>: ...", "field": "<field>"}` — never a
silent coercion or a dropped connection. CLI `check-url`/`check-message`
exit 3 with the same named refusal. Brand domains are normalized
(case/trailing dot) and must be bare domains; duplicate brand names or
official domains are refused. A brand added via `POST /api/brands` is
live in the running engine immediately (`{"id", "brands", "live": true}`).
