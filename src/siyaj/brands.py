"""Curated registry of Arab brands most impersonated by phishing.

Each brand: display names (EN/AR), official registrable domains, and the
Latin tokens attackers imitate. ``variants`` are the spellings an Arabic
speaker plausibly produces when writing the Arabic name in Latin letters
(al-/el- prefix, ة as a/ah, ي as i/y/ee, خ as kh/x, ...). Operators MUST
verify and extend this list with their own brands before production use;
a wrong official domain here would whitelist the wrong site.
"""
from __future__ import annotations

# name_en, name_ar, official domains, latin tokens, transliteration variants
_RAW = [
    ("Al Rajhi Bank", "مصرف الراجحي", ["alrajhibank.com.sa"], ["alrajhi", "alrajhibank"], ["alrajhy", "elrajhi", "rajhi", "alraghi"]),
    ("Saudi National Bank", "البنك الأهلي السعودي", ["snb.com"], ["snb", "alahli"], ["alahly", "al-ahli", "snbalahli"]),
    ("Riyad Bank", "بنك الرياض", ["riyadbank.com"], ["riyadbank"], ["riyadhbank", "riadbank"]),
    ("Alinma Bank", "مصرف الإنماء", ["alinma.com"], ["alinma"], ["alinmaa", "al-inma", "enma"]),
    ("Bank Albilad", "بنك البلاد", ["bankalbilad.com"], ["albilad", "bankalbilad"], ["albelad", "bilad"]),
    ("STC", "الاتصالات السعودية", ["stc.com.sa"], ["stc"], ["stcpay"]),
    ("STC Pay", "اس تي سي باي", ["stcpay.com.sa"], ["stcpay"], ["stc-pay"]),
    ("Mobily", "موبايلي", ["mobily.com.sa"], ["mobily"], ["mobaili", "mubily"]),
    ("Zain Saudi", "زين السعودية", ["zain.sa"], ["zain"], ["zayn"]),
    ("Absher", "أبشر", ["absher.sa"], ["absher"], ["abshergov", "abshr"]),
    ("Tamara", "تمارا", ["tamara.co"], ["tamara"], ["tamarapay"]),
    ("Tabby", "تابي", ["tabby.ai"], ["tabby"], ["tabi", "tabbypay"]),
    ("National Bank of Egypt", "البنك الأهلي المصري", ["nbe.com.eg"], ["nbe"], ["nbeegypt", "alahli"]),
    ("Banque Misr", "بنك مصر", ["banquemisr.com"], ["banquemisr"], ["bankmisr", "banquemasr", "misrbank"]),
    ("CIB Egypt", "البنك التجاري الدولي", ["cibeg.com"], ["cib"], ["cibeg", "cibegypt"]),
    ("QNB Alahli Egypt", "قطر الوطني الأهلي", ["qnbalahli.com"], ["qnbalahli"], ["qnbalahly"]),
    ("Vodafone Egypt", "فودافون مصر", ["vodafone.com.eg"], ["vodafone"], ["vodafon"]),
    ("Orange Egypt", "أورانج مصر", ["orange.eg"], ["orange"], ["orangegypt"]),
    ("Fawry", "فوري", ["fawry.com"], ["fawry"], ["fawri", "fawrypay"]),
    ("InstaPay Egypt", "إنستاباي", ["instapay.eg"], ["instapay"], ["insta-pay", "instapayegypt"]),
    ("Emirates NBD", "الإمارات دبي الوطني", ["emiratesnbd.com"], ["emiratesnbd"], ["emirates-nbd", "nbd"]),
    ("ADCB", "بنك أبوظبي التجاري", ["adcb.com"], ["adcb"], ["adcbbank"]),
    ("Mashreq", "المشرق", ["mashreqbank.com"], ["mashreq"], ["mashreqbank", "almashreq"]),
    ("e& UAE", "اتصالات", ["etisalat.ae"], ["etisalat"], ["etisalatuae", "eand"]),
    ("du", "دو", ["du.ae"], ["du"], ["dutel"]),
    ("QNB Qatar", "قطر الوطني", ["qnb.com"], ["qnb"], ["qnbbank"]),
    ("Ooredoo Qatar", "أوريدو قطر", ["ooredoo.qa"], ["ooredoo"], ["ooredooqa"]),
    ("NBK Kuwait", "بنك الكويت الوطني", ["nbk.com"], ["nbk"], ["nbkkuwait", "watani"]),
    ("Kuwait Finance House", "بيت التمويل الكويتي", ["kfh.com"], ["kfh"], ["kfhkuwait", "baytaltamweel"]),
    ("Attijariwafa Bank", "التجاري وفا بنك", ["attijariwafabank.com"], ["attijariwafa"], ["attijari", "attijariwafabank"]),
    ("Bank of Africa Morocco", "بنك أفريقيا", ["bankofafrica.ma"], ["bankofafrica"], ["bmce"]),
    ("inwi", "إنوي", ["inwi.ma"], ["inwi"], ["inwima"]),
    ("Orange Morocco", "أورانج المغرب", ["orange.ma"], ["orange"], ["orangema"]),
    ("Djezzy", "جازي", ["djezzy.dz"], ["djezzy"], ["djazzy", "djezzi"]),
    ("Mobilis", "موبيليس", ["mobilis.dz"], ["mobilis"], ["mobilisdz"]),
    ("Arab Bank", "البنك العربي", ["arabbank.com"], ["arabbank"], ["arab-bank"]),
    ("Orange Jordan", "أورانج الأردن", ["orange.jo"], ["orange"], ["orangejo"]),
    ("Zain Jordan", "زين الأردن", ["zain.jo"], ["zain"], ["zayn"]),
    ("Umniah", "أمنية", ["umniah.com"], ["umniah"], ["omniah", "umnia"]),
    ("Alfa Lebanon", "ألفا", ["alfa.com.lb"], ["alfa"], ["alfalb"]),
    ("touch Lebanon", "تاتش", ["touch.com.lb"], ["touch"], ["touchlb"]),
    ("Asiacell", "آسيا سيل", ["asiacell.com"], ["asiacell"], ["asiacel"]),
    ("Korek Telecom", "كورك", ["korektel.com"], ["korek"], ["korektel"]),
    ("Aramex", "أرامكس", ["aramex.com"], ["aramex"], ["aramx"]),
    ("Noon", "نون", ["noon.com"], ["noon"], ["noonpay"]),
    ("PayPal", "باي بال", ["paypal.com"], ["paypal"], ["paypa1"]),
    ("Binance", "بينانس", ["binance.com"], ["binance"], ["binanse"]),
    ("WhatsApp", "واتساب", ["whatsapp.com"], ["whatsapp"], ["whatsap", "watsapp"]),
    ("Telegram", "تيليغرام", ["telegram.org"], ["telegram"], ["telegrarn"]),
    ("DHL", "دي إتش إل", ["dhl.com"], ["dhl"], ["dhlexpress"]),
]


class Brand:
    __slots__ = ("name_en", "name_ar", "domains", "tokens", "variants")

    def __init__(self, name_en, name_ar, domains, tokens, variants):
        # Type guard (0.4.0): a string domains/tokens would otherwise turn
        # the official exemption into a substring test / iterate as single
        # characters. Registry writes are validated in siyaj.request; this
        # keeps direct construction honest too.
        for field, value in (("domains", domains), ("tokens", tokens),
                             ("variants", variants)):
            if isinstance(value, str) or not isinstance(value, (list, tuple)) \
                    or not all(isinstance(v, str) for v in value):
                raise TypeError(f"Brand.{field} must be a list of strings")
        self.name_en, self.name_ar = name_en, name_ar
        self.domains = [d.strip().lower().rstrip(".") for d in domains]
        self.tokens, self.variants = list(tokens), list(variants)

    @property
    def all_tokens(self):
        seen, out = set(), []
        for t in self.tokens + self.variants:
            t = t.lower()
            if t not in seen:
                seen.add(t)
                out.append(t)
        return out

    def to_dict(self):
        return {"name_en": self.name_en, "name_ar": self.name_ar,
                "domains": self.domains, "tokens": self.tokens,
                "variants": self.variants}


BRANDS = [Brand(*row) for row in _RAW]
OFFICIAL_DOMAINS = {d for b in BRANDS for d in b.domains}
