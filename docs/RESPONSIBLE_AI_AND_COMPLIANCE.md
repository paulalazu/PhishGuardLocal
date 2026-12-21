# Responsible AI, Privacy & Compliance Card

## 1. Local Processing & Privacy Guarantee (GDPR & Moldovan Law No. 133/2011)

- **Zero External Network Calls:** The core API server binds strictly to loopback (`127.0.0.1:8765`). No email text, metadata, URL, or user identifier is transmitted to OpenAI, Anthropic, Google, or any cloud service.
- **Browser Extension Least Privilege:** `browser_extension/manifest.json` restricts `host_permissions` exclusively to `http://127.0.0.1:8765/*` and `http://localhost:8765/*`.
- **PII Redaction before Storage:** `anonymize_text()` masks email addresses (`a***@domain`), payment card sequences (`[CARD_REDACTED]`), and phone numbers (`[PHONE_REDACTED]`) before saving preview telemetry into `data/phishguard.db`.
- **No Hardcoded Credentials:** `backend/imap_gateway.py` reads credentials strictly from environment variables (`PHISHGUARD_IMAP_USER`, `PHISHGUARD_IMAP_PASS`).

## 2. Human-in-the-Loop Validation

- Automated verdicts **never silently delete** user mail.
- High-risk items (`risk_score ≥ 50`) are placed in the **Quarantine Queue** (`status = 'quarantined'`) awaiting explicit administrator/user action (`Release Safe` or `Confirm Threat`), with decisions recorded back into SQLite for continuous auditability.
- Ambiguous messages (`30–49`) trigger `WARN_USER` rather than hard blocking, reducing operational disruption.

## 3. Model & Dataset Provenance / Citations

| Asset | Source / License | Usage & Notes |
| :--- | :--- | :--- |
| `data/phishguard_dataset.jsonl` | Team-authored synthetic corpus (**CC BY 4.0**) | 180 trilingual emails (60 RO / 60 RU / 60 EN) using synthetic placeholder domains. No real personal emails or leaked data included. |
| `HeuristicBaselineDetector` | Original implementation (MIT) | 12 multilingual SpamAssassin-inspired regex rules. |
| `MultilingualTFIDFDetector` | Original pure-Python math (MIT) | Word unigram/bigram TF-IDF + L2 Logistic Regression (no external ML weights). |
| `PhishGuardHybridDetector` | Original implementation (MIT) | Combines Shannon entropy, Levenshtein brand spoof, header alignment, negation-aware semantics, and TF-IDF. |
| Optional QLoRA base model | `Qwen/Qwen2.5-1.5B-Instruct` (**Apache 2.0**) | Configured in `backend/train_qlora.py`; not bundled or benchmarked in this offline environment. |

## 4. Documented Prompts

**System Prompt (QLoRA / Ollama local SLM):**
> *"You are PhishGuard Local, an offline cybersecurity classifier for Moldovan schools and SMEs. Analyze emails in Romanian, Russian, or English strictly locally. Respond ONLY with valid JSON: `{"verdict": "PHISHING" | "SAFE", "risk_score": 0-100, "reason": "concise explanation"}`"*

## 5. Scientific Honesty & Limitations

1. **No Fabricated SLM Metrics:** Because no Ollama daemon or CUDA GPU was installed in the build environment, `benchmarks/results.json` explicitly reports `executed_in_this_environment: false` for the QLoRA 1B–3B SLM while providing turnkey scripts (`backend/train_qlora.py`, `backend/eval_ollama.py`) to run it later.
2. **Header Shortcut Neutralization:** Benchmarks neutralize SPF/DMARC to `pass` to prevent overly optimistic synthetic accuracy and rigorously test compromised-account phishing.
3. **Synthetic Corpus Limitation:** Real-world validation on anonymized institutional mail logs is required before production deployment (planned Logbook Entry #2–#3).
