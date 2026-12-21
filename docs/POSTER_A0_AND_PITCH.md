# A0 Poster Blueprint, Stand Checklist & Bilingual Pitch Script

## 1. Vertical A0 Poster Layout (841 × 1189 mm)

Use a dark-navy or clean white-slate high-contrast layout (minimum 28–32 pt body text, 90+ pt title). **No external company logos and no old medals!**

| Zone | Content | Visual Asset |
| :--- | :--- | :--- |
| **Header Banner** | **PhishGuard Local** — Privacy-Preserving Edge Phishing Detector for RO / RU / EN · Authors, Grade, School Logo ONLY | Shield icon |
| **Top-Left: Problem & Hypothesis** | Spear-phishing targets Moldovan schools/SMEs in RO/RU/EN; cloud AI violates privacy. Exact testable hypothesis formula. | Privacy lock badge |
| **Top-Right: Architecture** | Local trust boundary (`127.0.0.1:8765`), IMAP gateway, MV3 extension, PII masking, Hybrid Core, optional Ollama SLM hook. | `figures/architecture.svg` |
| **Middle: Scientific Benchmarks (Hero)** | Leak-free 5-fold CV ($N=180$, SPF/DMARC neutralized): **51.6% → 85.4% → 96.5% F1**, **0 False Positives**, **1.32 ms mean latency**. | `figures/benchmark_metrics.svg`, `figures/confusion_matrices.svg`, `figures/language_breakdown.svg` |
| **Bottom-Left: Latency & Error Analysis** | Sub-3 ms p95 edge gating; 6 ambiguous FN cases (`0.34–0.46` band) motivating local QLoRA SLM escalation. | `figures/latency_comparison.svg` |
| **Bottom-Right: Economic ROI (30 pts)** | **€4,535 saved (90.0%)** over 3 yrs for a 40-seat school · **2.9-mo payback** · **898% ROI** · Live QR code to GitHub repo (optional). | `figures/roi_breakeven.svg` |

## 2. Anexa 3 Stand Day Compliance Checklist

- [ ] **Poster:** 1 vertical A0 poster **OR** 2 horizontal A1 posters mounted one below the other.
- [ ] **Mandatory Table Folder:** Printed copies of (1) 2-Page Abstract (`ABSTRACT_ANEXA2.md`), (2) Full Research Paper / Docs, (3) Research Plan + Visual Annex, and (4) Printed Laboratory Logbook (`LAB_LOGBOOK_ANEXA3.md`).
- [ ] **Live Demo Laptop:** Fully charged, server running offline (`python3 -m backend.server`), browser open to `http://127.0.0.1:8765` (with Wi-Fi **OFF** to prove 100% air-gapped execution!).
- [ ] **Strict Prohibitions Verified:** NO previous medals/trophies/certificates on table; NO commercial company logos (school logo only); NO exposed wires or hazardous items.

## 3. 3-Minute Bilingual Pitch Script

### English (~3 minutes)

> **[0:00–0:35 — Hook & Problem]**  
> "Good morning, esteemed jury. Every day, schools and small businesses in Moldova receive spear-phishing emails in Romanian, Russian, and English pretending to be banks, tax authorities, or even their own principal. Enterprise cloud filters charge per user every month—and worse, they force schools to upload confidential student and payroll emails to external servers, conflicting with GDPR and Law 133/2011."
>
> **[0:35–1:15 — Hypothesis & Innovation]**  
> "We built **PhishGuard Local**: a 100% offline, air-gapped phishing gateway and browser extension. Right now my laptop Wi-Fi is turned off. Our hypothesis was that fusing URL Shannon lexical entropy, punycode and brand-spoofing edit distance, sender alignment, negation-aware trilingual semantics, and multilingual TF-IDF would dramatically outperform classic filters while remaining fast enough for cheap local hardware."
>
> **[1:15–1:55 — Live Demo]**  
> "Watch our live demo: when we scan this Romanian spear-phishing email with a mismatched Reply-To, PhishGuard flags it in under 2 milliseconds and shows explainable evidence cards—redacting personal data before logging. Meanwhile, a legitimate IT notice saying *'we never ask for your password'* clears cleanly with zero false alarm. Flagged emails pause in a human-in-the-loop quarantine queue, and teachers can practice spotting threats in our built-in RO/RU/EN training quiz."
>
> **[1:55–2:35 — Scientific Rigor]**  
> "To avoid shortcut bias, we neutralized SPF and DMARC headers across our 180-email trilingual corpus in 5-fold stratified cross-validation. Rule heuristics scored only **51.6% F1**; text-only TF-IDF reached **85.4%**; **PhishGuard Hybrid achieved 96.5% F1, 94.6% on hard adversarial cases, and zero false positives** at **1.32 ms mean latency**. And inspecting our 6 missed messages revealed zero-link social engineering in the 34–46% ambiguous band—which is why our architecture includes turnkey QLoRA scripts to escalate only ambiguous emails to a local 1B–3B Ollama SLM."
>
> **[2:35–3:00 — Economic ROI & Close]**  
> "For a 40-seat Moldovan school, PhishGuard Local replaces **€5,040** in 3-year cloud subscriptions with **€505** total—saving **90.0%** with a **2.9-month payback** and **898% ROI**, while keeping every byte inside the building. Thank you—we welcome your questions!"

### Română (~3 minute)

> **[0:00–0:35 — Problema]**  
> "Bună ziua, stimate juriu. Zilnic, școlile și IMM-urile din Moldova primesc atacuri de tip spear-phishing în română, rusă și engleză care imită bănci, Serviciul Fiscal sau chiar conducerea instituției. Soluțiile cloud comerciale implică abonamente lunare per utilizator și obligă școlile să trimită emailuri confidențiale pe servere externe, ceea ce contravine principiilor GDPR și Legii nr. 133/2011."
>
> **[0:35–1:15 — Ipoteza și Soluția]**  
> "Am creat **PhishGuard Local**: un gateway de securitate și o extensie de browser care funcționează **100% offline**, fără internet. Ipoteza noastră este că fuziunea dintre entropia Shannon a linkurilor, detecția domeniilor punycode/typosquatting, alinierea expeditorului, analiza semantică trilingvă conștientă de negații și TF-IDF multilingv depășește semnificativ filtrele clasice, la latențe de câteva milisecunde."
>
> **[1:15–1:55 — Demo Live]**  
> "În demo-ul live, scanarea unui email fraudulos în română durează sub 2 milisecunde și afișează dovezi clare, mascând datele personale înainte de salvare. Un mesaj legitim de la departamentul IT (*«nu solicităm niciodată parola»*) trece fără alarmă falsă. Mesajele suspecte intră în carantină pentru validare umană, iar angajații se pot antrena în simulatorul trilingv integrat."
>
> **[1:55–2:35 — Rezultate Științifice]**  
> "Pentru rigurozitate, am neutralizat antetele SPF/DMARC pe un set de 180 de emailuri trilingve în validare încrucișată cu 5 pliuri. Regulile heuristice au obținut **51,6% F1**, TF-IDF doar **85,4%**, iar **PhishGuard Hybrid a atins 96,5% F1 (94,6% pe cazurile dificile) și zero alarme false**, cu latență medie de **1,32 ms**. Cele 6 cazuri ratate sunt atacuri fără link în zona ambiguă 34–46%—exact motivul pentru care am integrat scripturi QLoRA pregătite pentru escaladare locală către un SLM Ollama 1B–3B."
>
> **[2:35–3:00 — Impact Economic și Concluzie]**  
> "Pentru o școală cu 40 de utilizatori, PhishGuard Local înlocuiește **5.040 EUR** în abonamente cloud pe 3 ani cu doar **505 EUR**—o economie de **90,0%**, amortizare în **2,9 luni** și **ROI de 898%**, păstrând toate datele local. Vă mulțumim și așteptăm întrebările dumneavoastră!"

## 4. Tough Jury Q&A Prep

1. **"Did you actually fine-tune and run the QLoRA 1B–3B SLM yet?"**  
   *Honest answer:* "Not on this CPU-only demo laptop—we never fabricate metrics. We built and verified the full turnkey pipeline (`train_qlora.py` + `eval_ollama.py` + `Modelfile` generator) and first benchmarked our fast sub-2 ms hybrid edge layer, proving it achieves 96.5% F1 and pinpointing the exact 6 ambiguous FN cases where a local GPU-tuned SLM should be escalated next."
2. **"Why did you neutralize SPF/DMARC in your benchmark?"**  
   *Strong answer:* "Because real attackers compromise legitimate accounts that *pass* SPF/DMARC, and leaving synthetic headers correlated creates label leakage (which gave TF-IDF an unrealistic 100%). Neutralizing headers made the test honest and scientifically rigorous."
3. **"How do you protect student/employee privacy inside your own app?"**  
   *Answer:* "Server binds strictly to `127.0.0.1`, browser extension has zero external host permissions, `anonymize_text()` redacts emails/cards/phones before SQLite logging, and IMAP credentials come only from environment variables."
4. **"What happens if your tool flags a legitimate email?"**  
   *Answer:* "We achieved 0 false positives on 90 legitimate emails including tricky IT password reminders. Even if one is flagged, it is never deleted automatically—it goes to the Human-in-the-Loop Quarantine Queue where an admin clicks *Release*."
