"""Check a URL and an Arabic scam message with the Siyaj engine."""
from siyaj import Engine
from siyaj.report import warning_sheet

engine = Engine()
for url in ["https://www.alrajhibank.com.sa/login",
            "https://alrajhi-secure-verify.xyz/login",
            "https://absher.secure-update.top/"]:
    verdict = engine.check_url(url)
    print(url, "->", verdict["band"], verdict["score"], verdict["reasons_en"])

print(warning_sheet(engine.check_url("https://elrajhi-login.top/")))

msg = ("عميلنا العزيز، سيتم إيقاف حسابك خلال 24 ساعة. حدّث بياناتك الآن: "
       "https://alrajhi-secure.xyz")
print(engine.check_message(msg)["band"])
