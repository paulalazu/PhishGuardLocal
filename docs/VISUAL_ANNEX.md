# PhishGuard Local · Visual annex

[One-page A4 PDF](VISUAL_ANNEX.pdf) · [Print-ready vertical A0](POSTER_A0.pdf) · [Editable vector generator](print_design.py)

The main comparison uses 300 archive messages with class counts of 150 each. In the plots, horizontal intervals show the middle 95% of 2,000 class-stratified bootstrap estimates. The model runs share the same test records. Translations reuse a subset and are a separate sensitivity check.

![Phishing F1](figures/benchmark_metrics.svg)
![Confusion counts](figures/confusion_matrices.svg)
![Mean and p95 latency](figures/latency_comparison.svg)
![Paired translation analysis](figures/language_breakdown.svg)
![Architecture](figures/architecture.svg)
![Estimated costs](figures/roi_breakeven.svg)

The print generator uses ReportLab and Liberation Sans. Set PG_FONT_DIR to a folder containing LiberationSans-Regular.ttf and LiberationSans-Bold.ttf if the default Linux directory is unavailable. Run `python3 docs/print_design.py` to rebuild these two PDFs from the published study. The narrative and highlighted numbers describe the 22 December study and should be revised if the experiment changes.
