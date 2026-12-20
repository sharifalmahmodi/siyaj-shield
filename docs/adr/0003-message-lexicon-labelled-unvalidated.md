# ADR 0003 — Arabic message layer ships as a labelled lexicon

Status: accepted.

No openly licensed labeled Arabic SMS/WhatsApp scam corpus was found during
development. Rather than train on translated or synthetic messages and
claim accuracy, Siyaj ships a transparent weighted lexicon, flags every
result `validated: false`, caps its influence on the combined band, and
tells operators to calibrate on their own reported-message archive. A
future validated model must beat this lexicon on held-out real reports
before replacing it.
