# Prior art and market

## The suffering, with sources

Arab users are mass-targeted by brand-impersonation phishing delivered by
SMS and WhatsApp: fake bank, wallet, telecom and government-service sites.

- Group-IB research reported by Infosecurity Magazine (Dec 2026): Middle
  East SIM-swap fraud begins with phishing sites imitating high-demand
  services (car insurance, domestic-worker hiring, government services),
  using bulk domain registration and typosquatting; 39% of cases involved
  multiple unauthorized transactions, losses $270–$5,400, some >$160,000.
- BioCatch 2026 banking surveys: 58% of UAE banking leaders report rising
  fraud losses and 62% estimate annual losses above $5M; in Saudi Arabia
  85% see fraud attempts rising and half lose over $10M a year; 95% of UAE
  respondents struggle to detect social-media micro-scams.
- Egypt: CAPMAS puts online fraud first among online crimes (27% in
  2024–25); compiled scam losses ≈ $448.6M/year (Scamstats).

## Existing alternatives

| Alternative | What it does | Gap Siyaj addresses |
|---|---|---|
| Enterprise brand protection (Bolster, ZeroFox, Group-IB) | Global monitoring + takedown | Priced for large enterprises; customer data leaves the institution |
| dnstwist and typosquat generators | Generate lookalike domains | Generation, not scoring/triage; one canonical spelling assumed |
| Email security with Arabic support (e.g. Himaya AI) | Mailbox phishing/BEC | Email channel; not SMS/WhatsApp link triage for banks |
| Consumer scam-checker apps | One user checks one message | No institution console, incidents, blocklist, feed, SDK |
| Generic URL classifiers | Lexical phishing probability | No Arab-brand registry, transliteration variants or position term |

## Claimed gap (searched sources, not a world-first claim)

No open, self-hostable platform was found that combines: cross-script
Arab-brand impersonation scoring (Arabic name → Latin variant set,
homoglyph folding, lure stripping, subdomain/path position), a lexical
phishing model, an Arabic scam-message layer, feed ingestion, incident
triage, blocklist export (hosts/RPZ/JSON), an Arabic RTL analyst console
and an SDK — runnable by a mid-size Arab bank, wallet, telecom or ministry
without sending customer reports to a foreign SaaS.

## Who pays, and for what

- **Primary**: fraud/brand-protection teams at Arab banks, wallets and
  telecoms — per-brand monitoring, analyst console, blocklist integration.
- **Secondary**: government digital-service owners (Absher-style portals),
  regulators running a national scam-reporting centre.
- **Pricing anchor**: enterprise brand protection is typically five-to-six
  figures USD/year; a self-hosted licence/support model at a fraction of
  that is the wedge. No revenue is claimed; this is a positioning argument.
- **Objections**: "our global vendor covers this" (ask for Arabic-variant
  recall numbers), "false positives will block partners" (official-domain
  exemption + review band + expiring blocks), "data residency" (self-hosted
  is the answer, not the problem).
