"""Arabic customer-warning sheet for a verdict (printable text)."""
from __future__ import annotations


def warning_sheet(verdict: dict) -> str:
    band_ar = {"high": "خطر مرتفع — لا تفتح الرابط",
               "review": "مشبوه — يحتاج تحققًا",
               "low": "لا خطر واضح"}[verdict["band"]]
    lines = [
        "══════════════════════════════════════════",
        "  سياج Siyaj — تنبيه انتحال علامة",
        "══════════════════════════════════════════",
        f"  الحكم: {band_ar}",
        f"  الدرجة: {verdict['score']:.2f} / 1.00",
        f"  النطاق: {verdict.get('host', '')}",
    ]
    if verdict.get("brand_ar"):
        lines.append(f"  العلامة المنتحَلة المحتملة: {verdict['brand_ar']}")
    lines.append("  الأسباب:")
    lines += [f"   • {r}" for r in verdict.get("reasons_ar", [])]
    lines += [
        "  ماذا تفعل؟",
        "   • لا تدخل كلمة المرور أو رمز التحقق في هذا الرابط أبدًا.",
        "   • ادخل إلى حسابك من التطبيق الرسمي أو بكتابة العنوان بنفسك.",
        "   • البنك لا يطلب رمز التحقق عبر رسالة أو مكالمة.",
        "══════════════════════════════════════════",
    ]
    return "\n".join(lines)
