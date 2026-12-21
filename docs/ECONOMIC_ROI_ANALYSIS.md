# Economic Benefit & ROI Analysis (MoldSEF 30-Point Block)

**Target Market:** Moldovan public schools (typically 30–60 staff accounts), NGOs, and regional SMEs (50–250 seats) operating under tight IT budgets and strict personal data protection rules.

## 1. Unit Cost Breakdown (PhishGuard Local — On-Premise)

| Component | One-Time CapEx (EUR) | Annual OpEx (EUR/yr) | Notes |
| :--- | :---: | :---: | :--- |
| Compact Mini-PC / Edge Node (or reused lab PC) | €280 | — | Low-power x86/ARM machine (16 GB RAM for optional Q4_K_M SLM). **€0** if reusing existing school server. |
| Software & Open-Source Stack | €0 | €0 | Python 3, SQLite, IMAP/MV3 extension, optional Ollama + Qwen2.5-1.5B (Apache 2.0). |
| One-Time Setup & Staff Orientation | €120 | — | Initial IMAP configuration, quarantine policy, 1-hour training using built-in quiz. |
| Electricity (~15 W × 24/7 × 365 = ~131 kWh/yr) | — | ~€35 | Conservative estimate including UPS overhead in Republic of Moldova. |
| **Total First Year** | **€400** | **€35** | **€435 Year 1**; **€35/year ongoing**; **€505 3-year TCO**. |

## 2. Commercial Alternative Comparison (Per-Seat Cloud Subscriptions)

Commercial email-security add-ons typically price **€2.00–€6.00+ per user per month** depending on tier and vendor (reference categories: Microsoft Defender for Office 365 Plan 1/2, Cloudflare Area 1, Proofpoint Essentials, Mimecast). Using a conservative mid-range benchmark of **€3.50 / seat / month** (€42 / seat / year):

| Organization Profile | Seats | Cloud 1-Yr Cost | Cloud 3-Yr Cost | PhishGuard 3-Yr TCO | 3-Yr Direct Savings | Cost Reduction % | Payback | ROI (3-Yr) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Small School (Reference)** | **40** | **€1,680** | **€5,040** | **€505** | **€4,535** | **90.0%** | **2.9 mo** | **898%** |
| Medium SME | 100 | €4,200 | €12,600 | €505 | €12,095 | 96.0% | 1.2 mo | 2,395% |
| District / Multi-School Hub | 250 | €10,500 | €31,500 | €505 | €30,995 | 98.4% | 0.5 mo | 6,138% |

> **Formula Verification (40 seats, 3 years):**
> - $\text{Cloud}_{3\text{yr}} = 40 \times 3.50 \times 12 \times 3 = €5{,}040$
> - $\text{Local}_{3\text{yr}} = (€280 + €120) + (€35 \times 3) = €505$
> - $\text{Direct Savings} = €5{,}040 - €505 = €4{,}535$ (**90.0%**)
> - $\text{ROI}_{3\text{yr}} = \frac{4{,}535}{505} \times 100\% = 898.0\%$
> - $\text{Monthly Net Savings} = €140.00 - €2.92 = €137.08$ → $\text{Payback} = \frac{400}{137.08} = 2.9\text{ months}$

*(Note: Verify exact live vendor quotes before final MoldSEF printing and keep screenshots/URLs in your Research Plan folder!)*

## 3. Indirect Risk-Avoidance Value

Beyond direct software licensing savings, catching a single ransomware lure, credential theft, or fraudulent vendor IBAN change prevents:
- IT recovery & system rebuild downtime (typically 1–3 working days for a school or SME).
- Potential unauthorized bank transfers or data-breach regulatory notification expenses.
- Reputational damage and loss of trust from parents/students/clients.

## 4. Scalability Advantage

Unlike cloud SaaS licensing (which scales **linearly** with headcount), PhishGuard Local scales at **near-zero marginal cost per additional inbox** on the same on-premise LAN node (measured CPU latency: **1.32 ms mean / 2.35 ms p95** -> >400 emails/sec single-core throughput before optional SLM escalation).
