#  Threat Intel & CVE Digest Agent

An automated, zero-cost AI agent that monitors actively exploited vulnerabilities from the **CISA Known Exploited Vulnerabilities (KEV)** catalog, summarizes them in Arabic with actionable **SOC / Blue Team** recommendations using **Gemini API**, and delivers a daily digest to **Telegram** via **GitHub Actions**.

## Architecture
1. **Data Source:** CISA KEV JSON Feed (no API key required)
2. **AI Analysis:** Google Gemini API (`gemini-3.5-flash-lite`) via `google-genai` SDK
3. **Delivery:** Telegram Bot API
4. **Automation:** GitHub Actions (`cron` daily at 08:00 AM KSA + manual `workflow_dispatch`)

## Output Format
For each vulnerability, the agent reports:
- **CVE ID** and Vendor / Product
- Brief issue summary
- **Ransomware** campaign usage status
- Suggested action for **SOC / Blue Team** analysts

## Security Best Practices
- No hardcoded secrets in source code; all API keys and tokens are stored securely in **GitHub Repository Secrets** (`GEMINI_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`).

## Tech Stack
- Python 3.11
- `requests` & `google-genai`
- Telegram Bot API
- GitHub Actions
