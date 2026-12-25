"""Scoring engine: TAQLID + lexical model + message lexicon -> verdict.

Bands are deliberately conservative: 'high' means block/warn, 'review'
means an analyst looks, 'low' means no action. A false block of a real
bank domain is the worst failure, so official domains always score low.
"""
from __future__ import annotations

import json
import math
import os

from .brands import BRANDS, Brand
from .features import FEATURE_NAMES, extract
from .message import score_message
from .request import RequestError, validate_text, validate_url
from .taqlid import host_of, score_url

_MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.json")


class Engine:
    def __init__(self, brands=None, model_path=_MODEL_PATH):
        self.brands = brands or BRANDS
        with open(model_path, encoding="utf-8") as fh:
            self.model = json.load(fh)

    @classmethod
    def from_store(cls, store):
        engine = cls()
        engine.reload_from_store(store)
        return engine

    def reload_from_store(self, store):
        """Re-read the registry so brands added via the API score live,
        without a server restart (0.4.0; before, POST /api/brands wrote a
        row the running engine never saw)."""
        brands = [Brand(r["name_en"], r["name_ar"], r["domains"], r["tokens"],
                        r["variants"]) for r in store.list_brands()]
        self.brands = brands or BRANDS
        return len(self.brands)

    def url_probability(self, url: str, taqlid: dict) -> float:
        feats = extract(url, taqlid)
        z = self.model["intercept"]
        for name, mean, scale, coef in zip(self.model["features"],
                                           self.model["mean"],
                                           self.model["scale"],
                                           self.model["coef"]):
            z += coef * (feats[name] - mean) / (scale or 1.0)
        return 1.0 / (1.0 + math.exp(-z))

    def check_url(self, url: str) -> dict:
        url = validate_url(url)
        tq = score_url(url, self.brands)
        if tq["official"]:
            return {"input": url, "host": tq["host"], "score": 0.0,
                    "band": "low", "official": True, "brand": tq["brand"],
                    "brand_ar": tq["brand_ar"], "position": None,
                    "taqlid": 0.0, "url_model": 0.0,
                    "reasons_ar": ["النطاق رسمي للعلامة"],
                    "reasons_en": ["official domain for the brand"]}
        p_model = self.url_probability(url, tq)
        # TAQLID is the impersonation evidence; the lexical model is the
        # generic-phishing evidence. Either can convict; neither is hidden.
        score = max(p_model, tq["score"] ** 2)
        band = "high" if score >= 0.75 else "review" if score >= 0.45 else "low"
        reasons_ar, reasons_en = [], []
        if tq["score"] >= 0.6 and tq["brand"]:
            pos_ar = {"registrable": "في النطاق نفسه", "subdomain": "في نطاق فرعي",
                      "path": "في مسار الرابط",
                      "userinfo": "في جزء المستخدم من الرابط"}.get(tq["position"], "")
            reasons_ar.append(f"يشبه علامة {tq['brand_ar']} {pos_ar} (TAQLID {tq['score']:.2f})")
            reasons_en.append(f"looks like {tq['brand']} in {tq['position']} (TAQLID {tq['score']:.2f})")
        if p_model >= 0.6:
            reasons_ar.append(f"خصائص الرابط تشبه روابط التصيّد ({p_model:.2f})")
            reasons_en.append(f"URL lexical profile resembles phishing ({p_model:.2f})")
        if not reasons_ar:
            reasons_ar.append("لا أدلة انتحال أو تصيّد قوية")
            reasons_en.append("no strong impersonation or phishing evidence")
        return {"input": url, "host": tq["host"], "score": round(score, 4),
                "band": band, "official": False, "brand": tq["brand"],
                "brand_ar": tq["brand_ar"], "position": tq["position"],
                "taqlid": round(tq["score"], 4), "url_model": round(p_model, 4),
                "reasons_ar": reasons_ar, "reasons_en": reasons_en}

    def check_message(self, text: str) -> dict:
        text = validate_text(text)
        msg = score_message(text)
        # Embedded URLs are attacker text, not operator input: a malformed
        # one is skipped and counted, never a crash of the message check.
        url_verdicts, refused = [], 0
        for u in msg["urls"][:5]:
            try:
                url_verdicts.append(self.check_url(u))
            except RequestError:
                refused += 1
        worst = max([v["score"] for v in url_verdicts], default=0.0)
        score = max(worst, msg["score"] * 0.8 if url_verdicts else msg["score"] * 0.6)
        band = "high" if score >= 0.75 else "review" if score >= 0.45 else "low"
        return {"input": text[:500], "score": round(score, 4), "band": band,
                "message": msg, "url_verdicts": url_verdicts,
                "urls_refused": refused}
