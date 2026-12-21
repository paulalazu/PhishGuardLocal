# Laboratory Logbook (Jurnalul de Evidență — Anexa 3 Standard)

**Project:** PhishGuard Local — Privacy-Preserving Edge SLM Phishing & Scam Detector  
**Team Roles:**
- **Student A (Tech, Architecture & AI Lead):** [First Name LAST NAME 1] — Backend, entropy/detection engines, IMAP gateway, browser extension, QLoRA script, automated benchmarks.
- **Student B (Research, UI/UX & Economics Lead):** [First Name LAST NAME 2] — Literature review, dataset validation, dashboard UX, security training quiz, statistical charts, economic ROI, abstract & A0 poster.

> **Stand Rule:** Update this table weekly during the 15-minute Sprint Review and bring a printed copy inside the mandatory stand folder.

| Entry # & Date | Sprint Goal / Hypothesis Tested | Student A Contribution (Tech & AI) | Student B Contribution (Research, UI & Econ) | Quantitative Results / Bugs / Observations | Next Step |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **#1** · 2026-12-21 | Project setup, trilingual corpus & baseline-vs-hybrid MVP benchmark | Built zero-dependency backend (`url_entropy.py`, `detectors.py`, `storage.py`, `server.py`), IMAP gateway, Manifest V3 extension, QLoRA training/eval scripts, and 5-fold CV harness (`run_benchmark.py`). | Compiled 180-email synthetic corpus (60 RO / 60 RU / 60 EN; 81 hard cases), built offline web dashboard + ROI calculator + RO/RU/EN training quiz, drafted 2-page Abstract, Visual Annex, and ROI model. | **Bug caught & fixed:** Initial CV gave TF-IDF 100% due to SPF/DMARC header shortcut leakage. Neutralized headers to `pass` and re-ran CV: Heuristic F1 = **51.6%**, TF-IDF F1 = **85.4%**, PhishGuard Hybrid F1 = **96.5%** (Hard F1: **94.6%**, FP = **0**, FN = **6**, mean latency **1.320 ms**). | Run `backend/train_qlora.py` + `backend/eval_ollama.py` on a GPU machine to benchmark fine-tuned `Qwen2.5-1.5B-Instruct` on the 6 ambiguous FN cases (`0.34–0.46` risk band). |
| **#2** · YYYY-MM-DD | *[Week 2: Expand dataset with anonymized real-world spam/ham & execute QLoRA GPU fine-tuning]* | *[Log LoRA training loss, VRAM usage, GGUF Q4_K_M quantization size, and Ollama latency]* | *[Review 5+ additional papers; validate false negatives with teacher/IT admin]* | *[Record exact before/after metrics vs. Hybrid baseline]* | *[Week 3: Classroom/SME pilot usability test]* |
| **#3** · YYYY-MM-DD | *[Week 3: Pilot field test & UI polish]* | *[Record bugs fixed from live Thunderbird/Gmail/IMAP testing]* | *[Collect SUS usability score from 10+ teachers/students]* | *[Log precision/recall on unseen test messages]* | *[Week 4: Print A0 poster & bilingual mock jury defense]* |

## Recorded Failure Cases (for Scientific Transparency)

The 6 out-of-fold false negatives produced by `PhishGuardHybridDetector` under neutralized SPF/DMARC headers (`benchmarks/predictions.csv`):

| ID | Lang | Difficulty | Category | Predicted Prob | Root Cause Observation | Mitigation Planned |
| :--- | :---: | :---: | :--- | :---: | :--- | :--- |
| `EN-P20` | EN | hard | `qr_phish` | 0.3456 | No URL in body; subtle MFA reset lure via HTML attachment | Escalate `0.30–0.70` band to local QLoRA SLM + HTML attachment parser |
| `RO-P23` | RO | hard | `social_eng` | 0.3871 | Zero-link Romanian gift-card favor lure from spoofed colleague | Escalate ambiguous social-eng intent to local QLoRA SLM |
| `RO-P17` | RO | hard | `bec_fraud` | 0.4303 | Polite Romanian bank-detail change notice without URL | Add IBAN-change context + SLM escalation |
| `RU-P18` | RU | hard | `bec_fraud` | 0.4325 | Polite Russian energy-supplier bank-detail change without URL | Add bank-detail change intent + SLM escalation |
| `EN-P09` | EN | hard | `social_eng` | 0.4347 | Zero-link gift card favor request mimicking principal | Escalate ambiguous score to local QLoRA SLM |
| `EN-P18` | EN | easy | `prize_scam` | 0.4587 | Shortener + free-ticket lure just below `0.50` threshold | Tune shortener + prize interaction weight or threshold sweep |
