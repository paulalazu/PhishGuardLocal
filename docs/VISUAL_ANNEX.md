# Visual Annex — PhishGuard Local (Separate 1-Page Graphical Attachment)

Attach this annex separately from the 2-page text abstract (`ABSTRACT_ANEXA2.md`) per MoldSEF Anexa 2 guidelines (< 1 MB total).

## Figure Index

| Figure | File | Description |
| :--- | :--- | :--- |
| **Fig. 1** | [`figures/architecture.svg`](figures/architecture.svg) | Air-gapped system architecture inside the local trust boundary (`127.0.0.1:8765`), IMAP gateway, Manifest V3 browser extension, PII redaction, hybrid core, optional local Ollama SLM hook, and SQLite audit log. |
| **Fig. 2** | [`figures/benchmark_metrics.svg`](figures/benchmark_metrics.svg) | 5-fold stratified CV performance (Accuracy, Precision, Recall, F1-Score) comparing Heuristic Rules, Multilingual TF-IDF + LogReg, and PhishGuard Hybrid ($N = 180$, SPF/DMARC neutralized). |
| **Fig. 3** | [`figures/confusion_matrices.svg`](figures/confusion_matrices.svg) | Out-of-fold Confusion Matrices (TN, FP, FN, TP) and False Negative Rate (FNR) for all 3 architectures. |
| **Fig. 4** | [`figures/language_breakdown.svg`](figures/language_breakdown.svg) | F1-score breakdown by language (Romanian $n=60$, Russian $n=60$, English $n=60$) and Hard Adversarial subset ($n=81$). |
| **Fig. 5** | [`figures/latency_comparison.svg`](figures/latency_comparison.svg) | CPU-only inference latency (mean, p95, p99 in ms) across $N = 300$ timed runs. |
| **Fig. 6** | [`figures/roi_breakeven.svg`](figures/roi_breakeven.svg) | 3-year cumulative TCO comparison for a 40-seat Moldovan school (Commercial Cloud Gateway vs. PhishGuard Local). |

## Embedded Preview

![Fig. 1 — Air-Gapped System Architecture](figures/architecture.svg)

![Fig. 2 — Classification Metrics](figures/benchmark_metrics.svg)

![Fig. 3 — Confusion Matrices](figures/confusion_matrices.svg)

![Fig. 4 — Language & Hard Cases Breakdown](figures/language_breakdown.svg)

![Fig. 5 — Inference Latency](figures/latency_comparison.svg)

![Fig. 6 — 3-Year ROI Break-Even](figures/roi_breakeven.svg)

## Quantitative Summary Table ($N = 180$, 5-Fold Stratified CV)

| Architecture | Accuracy (95% CI) | Precision | Recall | F1-Score | Hard F1 | TP/FP/TN/FN | Mean / p95 Latency ($N=300$) | Peak Mem |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| A. Heuristic Rules | 66.7% (59.5–73.1%) | 94.1% | 35.6% | 51.6% | 43.8% | 32 / 2 / 88 / 58 | 0.055 / 0.082 ms | 19.6 KB |
| B. TF-IDF + LogReg | 86.1% (80.3–90.4%) | 90.1% | 81.1% | 85.4% | 76.7% | 73 / 8 / 82 / 17 | 0.099 / 0.126 ms | 70.1 KB |
| **C. PhishGuard Hybrid** | **96.7% (92.9–98.5%)** | **100.0%** | **93.3%** | **96.5%** | **94.6%** | **84 / 0 / 90 / 6** | **1.320 / 2.346 ms** | **74.9 KB** |
