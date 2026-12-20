# Operations and safety

## Runbook

1. **Deploy**: `docker compose up -d` with `SIYAJ_TOKEN` set in `.env`.
   Verify `GET /health`, open the console, confirm the seeded brand count.
2. **Add your brands first.** The shipped registry is a starting point.
   Verify every official domain; add your own brands, tokens and spelling
   variants via `POST /api/brands` before trusting verdicts.
3. **Feed ingestion**: schedule `siyaj feed` (or enqueue via
   `POST /api/jobs/feed`) at the cadence each feed's terms allow.
4. **Triage**: high-band verdicts open incidents automatically. Analyst
   confirms → `POST /api/block` → export blocklist to DNS/RPZ/proxy.
   Takedown requests to registrar/host are a human process; Siyaj prepares
   the evidence (verdict, reasons, timestamps), it does not send them.
5. **Customer warning**: `siyaj check-url <url> --sheet` prints the Arabic
   warning sheet for call-centre and social-media use.

## Safety rules

- Never visit a suspect URL from the corporate network to "check" it.
- The console displays reported customer messages: token auth on, TLS via
  your reverse proxy, access limited to the fraud team.
- Blocklist entries expire (default 90 days): phishing domains are
  recycled, and a stale block can hit a later legitimate owner.
- A `low` verdict is absence of evidence, not a guarantee of safety.
  Customer education ("the bank never asks for your OTP") remains primary.

## Failure modes and limits

- Attackers using URL shorteners or compromised legitimate sites score
  lower lexically; feed and report channels compensate.
- New brands/variants not in the registry are invisible to TAQLID until added.
- The lexical model is trained on a global corpus, not Arab-targeted
  campaigns specifically; TAQLID carries the Arab-brand signal.
- The Arabic message lexicon is unvalidated (ADR 0003).

## Observability

`GET /api/metrics` (brands, verdicts, high-band, open incidents, blocklist
size, pending jobs), audit table for brand/block/incident actions, worker
job results in the jobs table. Alert on: feed job failure, incident queue
growth, verdict volume anomaly.
