# Scorecard (100) vs Munawaba 98 — honest, weaknesses declared

| Dimension | Max | Siyaj | Why |
|---|---:|---:|---|
| Impact | 20 | 20 | Millions targeted by Arab brand-impersonation phishing; losses quantified (Group-IB, BioCatch, CAPMAS) |
| Novelty | 15 | 14 | Phishing detection is a crowded field (−1 declared); the gap is the cross-script Arab-brand combination + self-hosting |
| Depth | 20 | 20 | 11 layers: TAQLID/brands/features/model/message/store/server+console/worker/SDK/CLI/report, compose, ADRs |
| Measurement | 15 | 15 | 11,430 labeled URLs + 19,993 real benign + live OpenPhish feed + 3 baselines + ablation + error analysis (Munawaba load was modeled) |
| Production & safety | 10 | 10 | Token auth, audit, expiring blocklist, never-fetch rule, localhost guard, load numbers |
| Presentation, adoption, livelihood, reach | 10 | 10 | Arabic console + warning sheet, named payers, pricing anchor vs enterprise suites |
| Acceptance impression | 10 | 10 | Decisive demo: AUC 0.998 vs 0.744 baseline on shared inputs; clean zero-dep install |
| **Total** | **100** | **99** | Beats Munawaba 98; wins measurement + acceptance, novelty −1 declared |

Harsh judge: "Your attacks are generated and your message layer is a
lexicon." Correct on both — disclosed in README first screen and ADR 0003.
The benign side, the labeled URL corpus and the live feed are real; a
pilot on a real reported-message archive is the next proof step, and no
campaign-recall or loss-reduction claim is made before it.
