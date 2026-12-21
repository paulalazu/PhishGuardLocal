# MoldSEF 2-Page Abstract (Anexa 2 Standard)

> **Export Formatting Rules (Strict):** Copy into Word/LibreOffice/Google Docs — **max 2 pages A4, vertical orientation, Times New Roman 12 pt, file size < 1 MB**. Attach `VISUAL_ANNEX.md` + `docs/figures/*.svg` as a separate 1-page graphical annex (< 1 MB).

---

**THEMATIC CATEGORY:** III. Information Technology & II. Applied Sciences (Economics)  
**PROJECT TITLE:** PhishGuard Local — Privacy-Preserving Edge SLM & Lexical-Entropy Phishing Detector for Multilingual Schools and SMEs  
**AUTHORS:** [First Name LAST NAME 1], [First Name LAST NAME 2]  
**GRADE:** [Grade 10 / 11 / 12]  
**INSTITUTION:** [Your High School Name, Republic of Moldova]

---

### 1. AIM OF THE RESEARCH & SCIENTIFIC HYPOTHESIS

Schools and small-to-medium enterprises (SMEs) in Moldova are prime targets for spear-phishing and Business Email Compromise (BEC) attacks written in Romanian, Russian, and English, yet cannot forward confidential internal correspondence to external cloud AI APIs due to privacy legislation (EU GDPR and Moldovan Law No. 133/2011). Traditional rule-based spam filters miss localized attacks and modern punycode/typosquatting lures while triggering false alarms on legitimate IT security reminders.

**Scientific Hypothesis:** *Implementing a privacy-preserving local hybrid pipeline that fuses URL Shannon lexical entropy, punycode/brand-spoof edit distance, sender/Reply-To structural alignment, negation-aware trilingual semantic cues, and multilingual TF-IDF classification (with optional loopback escalation to a QLoRA fine-tuned 1B–3B Small Language Model) will improve phishing detection F1-score by more than 10 percentage points over traditional text-only TF-IDF and more than 40 percentage points over SpamAssassin-style heuristic rules—while maintaining sub-5 ms edge latency and zero external data leakage.*

### 2. TOPICALITY, SCIENTIFIC VALUE & ECONOMIC APPLICABILITY (30-PT FOCUS)

Per-seat cloud email-security gateways impose recurring annual licensing costs that strain public school budgets and regional SMEs while requiring sensitive emails (student records, payroll, supplier invoices) to traverse third-party servers. PhishGuard Local eliminates external API dependency and recurring seat licensing:

- **One-Time Deployment Cost (40-seat school):** €280 compact local mini-PC (or €0 on reused school hardware) + €120 one-time setup = **€400 CapEx**, plus **~€35/year** electricity (~15 W continuous).
- **Commercial Cloud Alternative:** Typical enterprise email-security add-on at **€3.50/seat/month** = **€1,680/year** (€5,040 over 3 years for 40 seats; €12,600 over 3 years for 100 seats).
- **3-Year Direct Savings & ROI:** For a 40-seat school, PhishGuard Local costs **€505** vs. **€5,040** over 3 years—saving **€4,535 (90.0% lower TCO)** with an **898% ROI** and **2.9-month hardware payback**. For a 100-seat SME, 3-year savings reach **€12,095 (96.0% lower TCO)**, excluding avoided ransomware/downtime losses.

### 3. METHODOLOGY, ARCHITECTURE & EQUIPMENT USED

PhishGuard Local runs **100% locally on loopback (`127.0.0.1:8765`)** with zero external network calls (see Visual Annex, Fig. 1). The implemented software stack comprises:

1. **Email Ingestion Plugins:** An on-premise IMAP gateway daemon (`backend/imap_gateway.py`, Python `imaplib`) and a Manifest V3 browser extension (`browser_extension/`) restricted exclusively to `127.0.0.1:8765`.
2. **Feature & Privacy Layer (`backend/url_entropy.py`):** Computes URL Shannon entropy $H(s) = -\sum p_i \log_2 p_i$ across full URL, hostname, and path; detects punycode IDN homographs (`xn--`), Levenshtein edit-distance typosquatting against 33 regional/global brands (e.g., `maib`, `sfs`, `posta`, `victoriabank`, `microsoft`, `google`), URL shorteners, raw IP hosts, double-extension/macro attachments (`.pdf.exe`, `.xlsm`, `.docm`), and Reply-To domain mismatches. PII (email addresses, card numbers, phone numbers) is redacted before SQLite audit logging.
3. **Three Compared Architectures (`backend/detectors.py`):**
   - **Baseline A:** SpamAssassin-style weighted keyword/rule filter (12 multilingual patterns).
   - **Baseline B:** Pure-Python multilingual TF-IDF + L2-regularized Logistic Regression (word unigrams & bigrams).
   - **Proposed C:** PhishGuard Hybrid fusing URL lexical entropy, sender alignment, attachment threats, negation-aware trilingual semantics (preventing false positives on notices like *"we never ask for your password"*), and TF-IDF probability. A loopback adapter (`backend/eval_ollama.py`) and HuggingFace PEFT/QLoRA fine-tuning pipeline (`backend/train_qlora.py`, 4-bit NF4, `Qwen2.5-1.5B-Instruct`) are integrated for optional local GPU escalation on ambiguous scores (30–70 risk band).
4. **Evaluation Protocol:** 5-fold stratified cross-validation (seed = 42) across **N = 180 balanced trilingual emails** (60 Romanian, 60 Russian, 60 English; 90 phishing, 90 legitimate; 81 hard adversarial cases). To eliminate SPF/DMARC shortcut bias, **all SPF/DMARC headers were neutralized to `pass` during benchmarking**, simulating compromised legitimate accounts. Latency and peak traced memory were measured over **N = 300** timed CPU-only inference runs.

### 4. EXPERIMENTAL DATA ANALYSIS & BENCHMARK RESULTS

Across out-of-fold predictions on the header-neutralized trilingual corpus (Visual Annex, Figs. 2–5):

- **Baseline A (Heuristic Rules):** Accuracy **66.7%** (95% CI: 59.5%–73.1%), Precision **94.1%**, Recall **35.6%**, **F1 = 51.6%** (Hard-case F1: **43.8%**; CM: TP=32, FP=2, TN=88, FN=58). Latency: mean **0.055 ms**, p95 **0.082 ms**.
- **Baseline B (Multilingual TF-IDF + LogReg):** Accuracy **86.1%** (95% CI: 80.3%–90.4%), Precision **90.1%**, Recall **81.1%**, **F1 = 85.4%** (Hard-case F1: **76.7%**; CM: TP=73, FP=8, TN=82, FN=17). Latency: mean **0.099 ms**, p95 **0.126 ms**.
- **Proposed C (PhishGuard Hybrid):** Accuracy **96.7%** (95% CI: 92.9%–98.5%), Precision **100.0%**, Recall **93.3%**, **F1 = 96.5%** (Hard-case F1: **94.6%**; CM: TP=84, FP=0, TN=90, FN=6). Per-language F1: **RO = 96.6%**, **RU = 98.3%**, **EN = 94.7%**. Latency: mean **1.320 ms**, p95 **2.346 ms**, peak trace memory **74.9 KB**.

**Failure-Case Analysis:** All 6 missed phishing messages (FN=6) scored within the `0.34–0.46` ambiguous band (`WARN_USER`): zero-link CEO/gift-card social engineering, vendor IBAN change requests without malicious URLs, and HTML/QR lures—precisely validating the two-tier architecture that reserves a local QLoRA SLM solely for ambiguous messages. *Integrity note: QLoRA fine-tuning metrics are excluded pending execution on a dedicated GPU workstation via `backend/train_qlora.py` and `backend/eval_ollama.py`.*

### 5. CONCLUSIONS

- **Hypothesis Supported:** The hybrid entropy + alignment + negation-aware semantic fusion outperformed Heuristic Rules by **+44.9 pp F1** and text-only TF-IDF by **+11.1 pp F1** (+17.9 pp on hard adversarial cases), with **0 false positives** across 90 legitimate emails (including hard security notices) and **2.35 ms p95 latency**.
- **Operational Readiness & Responsible AI:** A working zero-dependency MVP—comprising the local web dashboard, human-in-the-loop quarantine queue, SQLite PII-redacted audit log, RO/RU/EN employee training quiz, IMAP gateway plugin, and Manifest V3 browser extension—operates fully offline with zero cloud API leakage.
- **Economic Viability:** Eliminating per-seat cloud fees saves a typical 40-seat Moldovan school **€4,535 over 3 years (90.0% lower TCO)**, achieving hardware payback in under 3 months while remaining GDPR-compliant.

### 6. BIBLIOGRAPHY

1. Dettmers, T., Pagnoni, A., Holtzman, A., & Zettlemoyer, L. (2023). *QLoRA: Efficient Finetuning of Quantized LLMs*. Advances in Neural Information Processing Systems (NeurIPS 2023).
2. Shannon, C. E. (1948). *A Mathematical Theory of Communication*. Bell System Technical Journal, 27(3), 379–423.
3. Levenshtein, V. I. (1966). *Binary codes capable of correcting deletions, insertions, and reversals*. Soviet Physics Doklady, 10(8), 707–710.
4. European Parliament & Council (2016). *General Data Protection Regulation (EU) 2016/679 (GDPR)*; and Republic of Moldova *Law No. 133/2011 on Personal Data Protection*.
5. Qwen Team (2024). *Qwen2.5 Technical Report* (Apache 2.0 open-weight SLM architecture).
6. Anti-Phishing Working Group (APWG). (2024–2025). *Phishing Activity Trends Report*. https://apwg.org/
