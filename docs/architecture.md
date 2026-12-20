# Architecture

Siyaj is a self-hosted, zero-dependency Python platform. A bank, wallet,
telecom or ministry runs it inside its own network; reported customer
messages and verdicts never leave the building.

```
 SMS/WhatsApp report ─┐
 analyst / SOC ───────┤   ┌─────────────┐   ┌──────────────┐
 threat feeds ────────┼──▶│  API server │──▶│   Engine     │
 bank app / SDK ──────┘   │  + Arabic   │   │ TAQLID +     │
                          │  console    │   │ lexical model│
                          └──────┬──────┘   │ + msg lexicon│
                                 │          └──────┬───────┘
                          ┌──────▼──────┐          │
                          │   SQLite    │◀─────────┘
                          │ brands,     │
                          │ verdicts,   │   ┌──────────────┐
                          │ incidents,  │◀──│ feed worker  │
                          │ blocklist,  │   │ (queue)      │
                          │ audit, jobs │   └──────────────┘
                          └──────┬──────┘
                                 ▼
                    blocklist export (hosts / RPZ / JSON)
                    Arabic customer-warning sheet
```

## Layers

| Module | Role |
|---|---|
| `taqlid.py` | Original cross-script impersonation distance (see algorithms.md) |
| `brands.py` | Curated Arab brand registry; operators add their own via API/DB |
| `features.py` | Offline lexical URL features (suspect URLs are never fetched) |
| `engine.py` | TAQLID + logistic model + message lexicon → banded verdict with bilingual reasons |
| `message.py` | Arabic scam-message lexicon layer (transparent, unvalidated, labelled) |
| `store.py` | SQLite: brands, verdicts, incidents, blocklist, audit, job queue |
| `server.py` | HTTP API + Arabic RTL analyst console, bearer-token auth |
| `worker.py` | Threat-feed ingestion jobs (score feed URLs, never visit them) |
| `client.py` | Python SDK |
| `cli.py` / `report.py` | CLI and Arabic customer-warning sheet |

## Design decisions

- **Zero dependencies, stdlib only.** The target operator may have no
  package-index access and strict change control; `pip install` of one
  wheel, or even a copied source tree, is the whole deployment.
- **Never fetch a suspect URL.** Fetching attacker infrastructure from a
  bank network tips off the attacker and risks the fetcher. All scoring is
  lexical/registry-based and reproducible offline.
- **Official-domain exemption is absolute.** A false block of the real bank
  is the worst failure mode; registrable-domain match short-circuits to low.
- **Evidence is never blended silently.** TAQLID, lexical model and message
  lexicon are reported as separate numbers with reasons in Arabic and English.
- **SQLite first.** One institution, one node, auditable file. The store
  interface is small enough to port to Postgres when volume demands it.

## Deployment

`docker compose up` runs API + worker with a shared volume. Set
`SIYAJ_TOKEN` before binding anything but localhost — the server refuses
otherwise. Migration: schema is created idempotently; back up the SQLite
file. Rollback: previous image + same volume (schema is additive).
