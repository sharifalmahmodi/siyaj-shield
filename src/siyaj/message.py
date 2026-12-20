"""Arabic scam-message lexicon layer.

Transparent, auditable phrase categories for the SMS/WhatsApp lures that
deliver phishing links to Arab users. HONESTY: no openly licensed labeled
Arabic SMS corpus was found, so this layer is a lexicon with published
weights, NOT a validated classifier. It is reported as its own signal and
never blended silently into the URL model. Operators should calibrate it
on their own reported-message archive.
"""
from __future__ import annotations

import re

# category -> (weight, phrases in Arabic (dialects included) and Arabizi)
CATEGORIES = {
    "otp_request": (3.0, ["رمز التحقق", "كود التحقق", "رمز التأكيد", "الرمز السري",
                          "شارك الرمز", "أرسل الرمز", "otp", "verification code"]),
    "account_threat": (2.5, ["سيتم إيقاف حسابك", "تم تجميد حسابك", "حسابك موقوف",
                             "سيتم حظر", "إغلاق حسابك", "تم تعليق حسابك",
                             "account suspended", "account will be closed"]),
    "urgency": (1.5, ["عاجل", "فوراً", "فورا", "خلال 24 ساعة", "خلال ٢٤ ساعة",
                      "آخر فرصة", "ينتهي اليوم", "urgent", "immediately"]),
    "prize_lure": (2.0, ["مبروك ربحت", "لقد ربحت", "جائزة", "هدية مجانية",
                         "استلم هديتك", "كاش باك", "استرداد نقدي",
                         "you won", "claim your prize", "free gift"]),
    "bank_impersonation": (2.0, ["عميلنا العزيز", "عزيزي العميل", "إدارة البنك",
                                 "قسم الحماية", "فريق الأمان", "خدمة العملاء",
                                 "dear customer"]),
    "update_data": (2.5, ["حدّث بياناتك", "حدث بياناتك", "تحديث البيانات",
                          "أكد هويتك", "تحقق من هويتك", "استكمل بياناتك",
                          "update your information", "verify your identity"]),
    "delivery_lure": (1.5, ["طردك", "شحنتك", "رسوم التوصيل", "تعذر التوصيل",
                            "your parcel", "delivery fee"]),
    "job_investment": (1.5, ["ربح يومي", "دخل إضافي", "استثمار مضمون",
                            "مهام بسيطة", "اكسب من هاتفك", "daily profit"]),
}

_URL_RE = re.compile(r"https?://\S+|www\.\S+|\b[a-z0-9-]+\.(?:com|net|org|xyz|top|click|site|online|info|sa|eg|ae)\b\S*", re.I)


def normalize_ar(text: str) -> str:
    t = text.lower()
    t = re.sub(r"[\u064b-\u0652\u0640]", "", t)          # diacritics, tatweel
    t = t.translate(str.maketrans("إأآٱ", "اااا"))
    t = t.replace("ى", "ي").replace("ة", "ه")
    return re.sub(r"\s+", " ", t)


def score_message(text: str) -> dict:
    norm = normalize_ar(text)
    hits, raw = [], 0.0
    for cat, (weight, phrases) in CATEGORIES.items():
        for phrase in phrases:
            if normalize_ar(phrase) in norm:
                hits.append({"category": cat, "phrase": phrase, "weight": weight})
                raw += weight
                break
    urls = _URL_RE.findall(text)
    # squash to [0,1); a message alone never convicts without a URL verdict
    score = 1.0 - 1.0 / (1.0 + raw / 4.0)
    return {"score": round(score, 4), "raw_weight": raw, "hits": hits,
            "urls": urls, "validated": False,
            "note": "lexicon layer, not a validated classifier; calibrate locally"}
