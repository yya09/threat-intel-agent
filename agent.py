import os
from datetime import datetime, timedelta, timezone
import requests
from google import genai

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MODEL_ID = "gemini-3.5-flash-lite"
def fetch_recent_kevs(max_items: int = 5) -> list[dict]:
    resp = requests.get(CISA_KEV_URL, timeout=30)
    resp.raise_for_status()
    vulns = resp.json().get("vulnerabilities", [])

    vulns.sort(key=lambda x: x.get("dateAdded", ""), reverse=True)

    cutoff = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%d")
    recent = [v for v in vulns if v.get("dateAdded", "") >= cutoff]

    return recent[:max_items] if recent else vulns[:max_items]

def summarize_with_gemini(vulns: list[dict]) -> str:
    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

    raw_text = "\n\n".join(
        f"- CVE: {v.get('cveID')}\n"
        f"  Vendor/Product: {v.get('vendorProject')} - {v.get('product')}\n"
        f"  Name: {v.get('vulnerabilityName')}\n"
        f"  Date Added: {v.get('dateAdded')} | Due Date: {v.get('dueDate')}\n"
        f"  Ransomware Use: {v.get('knownRansomwareCampaignUse', 'Unknown')}\n"
        f"  Description: {v.get('shortDescription')}"
        for v in vulns
    )

    prompt = f"""
أنت محلل أمن سيبراني (SOC / Threat Intel Analyst).
لخّص الثغرات التالية من كتالوج CISA KEV بشكل عملي ومختصر جداً باللغة العربية مع إبقاء المصطلحات التقنية بالإنجليزية.

لكل ثغرة اكتب:
1. رقم الـ CVE واسم الشركة/المنتج
2. وش المشكلة باختصار (سطر واحد)
3. هل تُستخدم في Ransomware؟
4. إجراء مقترح لفرق الـ SOC / Blue Team (سطر واحد)

لا تستخدم تنسيق Markdown معقد أو نجوم كثيرة، اكتب كنص مرتب وواضح مناسب لتيليجرام:

{raw_text}
"""
    response = client.models.generate_content(
        model=MODEL_ID,
        contents=prompt,
    )
    return response.text.strip()

def send_telegram(text: str) -> None:
    token = os.environ["TELEGRAM_BOT_TOKEN"]
    chat_id = os.environ["TELEGRAM_CHAT_ID"]
    url = f"https://api.telegram.org/bot{token}/sendMessage"

    chunks = [text[i:i + 4000] for i in range(0, len(text), 4000)]
    for chunk in chunks:
        resp = requests.post(
            url,
            json={"chat_id": chat_id, "text": chunk},
            timeout=30,
        )
        resp.raise_for_status()

def main() -> None:
    vulns = fetch_recent_kevs(max_items=5)
    summary = summarize_with_gemini(vulns)
    header = "🛡️ ملخص أحدث ثغرات CISA KEV اليوم:\n\n"
    send_telegram(header + summary)
    print("Digest sent successfully.")

if __name__ == "__main__":
    main()
