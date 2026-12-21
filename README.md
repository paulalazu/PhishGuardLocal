# PhishGuard Local

**Privacy-Preserving Edge SLM & Lexical-Entropy Phishing Detector for Multilingual Schools and SMEs (RO / RU / EN)**

*Competition R&D Track — Project 16 (MoldSEF III. Information Technology & II. Applied Sciences / Infomatrix Software Development)*

![Air-Gapped System Architecture](docs/figures/architecture.svg)

## Key Highlights

- **100% Local & Air-Gapped:** Runs strictly on `127.0.0.1:8765` with zero external cloud AI API calls (GDPR & Moldovan Law No. 133/2011 friendly).
- **Zero-Dependency MVP:** Pure Python 3 standard library backend, SQLite audit log with PII redaction, and offline web dashboard.
- **Trilingual Support:** Romanian, Russian, and English spear-phishing, BEC, homograph (`xn--`), typosquatting, and attachment threat detection.
- **Scientific Rigor (5-Fold Stratified CV, N = 180, SPF/DMARC Neutralized):**
  - Baseline A (Heuristic Rules): **51.6% F1** (Hard F1: 43.8%, 0.055 ms)
  - Baseline B (Multilingual TF-IDF + LogReg): **85.4% F1** (Hard F1: 76.7%, 0.099 ms)
  - **Proposed C (PhishGuard Hybrid): 96.5% F1** (**Hard F1: 94.6%**, **0 False Positives**, 1.320 ms mean / 2.346 ms p95)
- **Economic Benefit (30-pt MoldSEF Block):** Saves a 40-seat Moldovan school **€4,535 over 3 years (90.0% lower TCO)** with **2.9-month payback** and **898% ROI**.
- **Complete Deployment Ecosystem:** On-premise IMAP gateway (`backend/imap_gateway.py`), Manifest V3 Browser Extension (`browser_extension/`), and turnkey QLoRA SLM fine-tuning/evaluation scripts (`backend/train_qlora.py`, `backend/eval_ollama.py`).

## Quick Start (Offline, Zero Install)

```bash
cd /Users/andreea/Desktop/PhishGuardLocal

# 1. Start the local server & dashboard
python3 -m backend.server
# Open http://127.0.0.1:8765

# 2. (Optional) Run the IMAP gateway dry-run demo
python3 -m backend.imap_gateway --demo

# 3. Reproduce dataset, 5-fold benchmarks & all 6 SVG figures
python3 data/generate_dataset.py
python3 benchmarks/run_benchmark.py

# 4. Run unit & integration tests
python3 -m unittest discover -s tests -v
```

## Optional: Local Ollama 1B–3B SLM & QLoRA Fine-Tuning

```bash
# On a machine with Ollama installed:
ollama pull qwen2.5:1.5b
python3 -m backend.eval_ollama --model qwen2.5:1.5b

# On a GPU workstation (fine-tune Qwen2.5-1.5B-Instruct on data/phishguard_qlora_train.jsonl):
pip install torch transformers peft bitsandbytes datasets accelerate
python3 -m backend.train_qlora --base-model Qwen/Qwen2.5-1.5B-Instruct --epochs 4
```

*Honesty note:* No Ollama daemon or GPU was installed in the build environment, so QLoRA SLM metrics are intentionally not fabricated in `benchmarks/results.json`.

## Browser Extension (Manifest V3)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `PhishGuardLocal/browser_extension/`.
4. Click the extension icon on any webmail page while `python3 -m backend.server` is running.

## Project Structure

```text
PhishGuardLocal/
├── backend/
│   ├── url_entropy.py         # Shannon entropy, punycode, Levenshtein brand spoof, attachments
│   ├── detectors.py           # Heuristic, TF-IDF+LogReg, PhishGuard Hybrid, Ollama hook
│   ├── storage.py             # Thread-safe SQLite audit log & human review queue
│   ├── server.py              # Zero-dependency loopback HTTP API & static file server
│   ├── imap_gateway.py        # On-premise IMAP scanner daemon (--demo or live SSL)
│   ├── train_qlora.py         # HuggingFace PEFT/QLoRA fine-tuning + Ollama Modelfile
│   └── eval_ollama.py         # Evaluation harness for live local Ollama SLMs
├── browser_extension/         # Local-only Manifest V3 extension (127.0.0.1:8765)
├── data/
│   ├── generate_dataset.py    # Trilingual synthetic corpus generator
│   ├── phishguard_dataset.jsonl
│   └── phishguard_qlora_train.jsonl
├── benchmarks/
│   ├── run_benchmark.py       # Leak-free 5-fold CV + 300-run latency + SVG generator
│   ├── results.json
│   └── predictions.csv
├── frontend/                  # Offline dark-mode dashboard (Scanner, Quarantine, Charts, Quiz, ROI)
├── docs/
│   ├── ABSTRACT_ANEXA2.md     # Strict 2-page MoldSEF Abstract template
│   ├── VISUAL_ANNEX.md        # Separate 1-page Visual Annex
│   ├── LAB_LOGBOOK_ANEXA3.md  # Anexa 3 Laboratory Logbook + failure analysis
│   ├── ECONOMIC_ROI_ANALYSIS.md
│   ├── RESPONSIBLE_AI_AND_COMPLIANCE.md
│   ├── POSTER_A0_AND_PITCH.md # A0 layout, Stand checklist, EN/RO 3-min pitch & Q&A
│   └── figures/*.svg          # 6 crisp generated SVG figures
└── tests/
    └── test_phishguard.py     # Unit & API integration tests
```

## License

Code: MIT License. Synthetic Dataset (`data/phishguard_dataset.jsonl`): CC BY 4.0.
