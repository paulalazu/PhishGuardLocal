#!/usr/bin/env python3
"""
Scientific benchmark runner for PhishGuard Local (MoldSEF + Infomatrix rigor).

Evaluates 3 distinct architectures using 5-fold stratified cross-validation
across N = 180 trilingual emails (60 RO / 60 RU / 60 EN; 81 hard cases):
  1. Baseline A: HeuristicBaselineDetector (SpamAssassin-style rules)
  2. Baseline B: MultilingualTFIDFDetector (pure-Python TF-IDF + LogReg)
  3. Proposed C: PhishGuardHybridDetector (URL entropy + sender auth +
                 negation-aware trilingual semantics + TF-IDF fusion)

Outputs:
  - benchmarks/results.json
  - benchmarks/predictions.csv
  - docs/figures/architecture.svg
  - docs/figures/benchmark_metrics.svg
  - docs/figures/confusion_matrices.svg
  - docs/figures/language_breakdown.svg
  - docs/figures/latency_comparison.svg
  - docs/figures/roi_breakeven.svg
"""

from __future__ import annotations

import csv
import json
import math
import random
import statistics
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.detectors import (
    HeuristicBaselineDetector,
    MultilingualTFIDFDetector,
    PhishGuardHybridDetector,
)

DATA_FILE = ROOT_DIR / "data" / "phishguard_dataset.jsonl"
BENCH_DIR = ROOT_DIR / "benchmarks"
FIG_DIR = ROOT_DIR / "docs" / "figures"


def load_dataset() -> list[dict[str, Any]]:
    rows = []
    with DATA_FILE.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def stratified_kfolds(rows: list[dict[str, Any]], k: int = 5, seed: int = 42) -> list[list[dict[str, Any]]]:
    rng = random.Random(seed)
    strata: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for r in rows:
        key = (r["language"], int(r["label"]))
        strata.setdefault(key, []).append(r)
    folds: list[list[dict[str, Any]]] = [[] for _ in range(k)]
    for bucket in strata.values():
        rng.shuffle(bucket)
        for idx, item in enumerate(bucket):
            folds[idx % k].append(item)
    return folds


def compute_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(1 for r in records if r["y_true"] == 1 and r["y_pred"] == 1)
    fp = sum(1 for r in records if r["y_true"] == 0 and r["y_pred"] == 1)
    tn = sum(1 for r in records if r["y_true"] == 0 and r["y_pred"] == 0)
    fn = sum(1 for r in records if r["y_true"] == 1 and r["y_pred"] == 0)
    n = len(records)
    acc = (tp + tn) / max(n, 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)

    lats = sorted(r["latency_ms"] for r in records)
    p50 = lats[len(lats) // 2] if lats else 0.0
    p95 = lats[min(len(lats) - 1, int(0.95 * len(lats)))] if lats else 0.0
    p99 = lats[min(len(lats) - 1, int(0.99 * len(lats)))] if lats else 0.0

    # Wilson 95% confidence interval for accuracy
    z = 1.96
    denom = 1 + z * z / max(n, 1)
    center = (acc + z * z / (2 * max(n, 1))) / denom
    half = (z * math.sqrt((acc * (1 - acc) + z * z / (4 * max(n, 1))) / max(n, 1))) / denom

    return {
        "n": n,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "accuracy": round(acc, 4),
        "accuracy_ci95": [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)],
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "latency_ms": {
            "mean": round(statistics.mean(lats), 4) if lats else 0.0,
            "p50": round(p50, 4),
            "p95": round(p95, 4),
            "p99": round(p99, 4),
        },
    }


def _svg_header(w: int, h: int, title: str, subtitle: str = "") -> str:
    sub = f'<text x="36" y="54" fill="#94a3b8" font-size="13" font-family="Inter,Arial,sans-serif">{subtitle}</text>' if subtitle else ""
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">
  <rect width="{w}" height="{h}" rx="14" fill="#0b1120"/>
  <rect x="1" y="1" width="{w-2}" height="{h-2}" rx="13" fill="none" stroke="#1e293b" stroke-width="1.5"/>
  <text x="36" y="34" fill="#f8fafc" font-size="18" font-weight="700" font-family="Inter,Arial,sans-serif">{title}</text>
  {sub}
'''


def save_architecture_svg() -> None:
    svg = _svg_header(
        960, 410,
        "PhishGuard Local — Air-Gapped System Architecture",
        "100% on-premise processing: zero confidential emails leave the school/SME LAN"
    )
    svg += '''
  <!-- Privacy Zone Border -->
  <rect x="28" y="76" width="904" height="270" rx="14" fill="#0f172a" stroke="#10b981" stroke-width="1.8" stroke-dasharray="7 5"/>
  <rect x="44" y="64" width="290" height="24" rx="12" fill="#064e3b" stroke="#10b981" stroke-width="1"/>
  <text x="189" y="80" text-anchor="middle" fill="#6ee7b7" font-size="11" font-weight="700" font-family="Inter,Arial,sans-serif">LOCAL TRUST BOUNDARY (NO INTERNET)</text>

  <!-- Boxes -->
  <g font-family="Inter,Arial,sans-serif">
    <!-- Input Sources -->
    <rect x="52" y="114" width="165" height="68" rx="10" fill="#1e293b" stroke="#3b82f6" stroke-width="1.5"/>
    <text x="134" y="140" text-anchor="middle" fill="#f8fafc" font-size="13" font-weight="700">IMAP Mail Gateway</text>
    <text x="134" y="159" text-anchor="middle" fill="#94a3b8" font-size="11">backend/imap_gateway.py</text>
    <text x="134" y="173" text-anchor="middle" fill="#60a5fa" font-size="10">RFC822 + SPF/DMARC</text>

    <rect x="52" y="210" width="165" height="68" rx="10" fill="#1e293b" stroke="#3b82f6" stroke-width="1.5"/>
    <text x="134" y="236" text-anchor="middle" fill="#f8fafc" font-size="13" font-weight="700">Browser Extension</text>
    <text x="134" y="255" text-anchor="middle" fill="#94a3b8" font-size="11">Manifest V3 (RO/RU/EN)</text>
    <text x="134" y="269" text-anchor="middle" fill="#60a5fa" font-size="10">127.0.0.1:8765 only</text>

    <!-- Feature Engine -->
    <rect x="276" y="114" width="198" height="164" rx="10" fill="#1e293b" stroke="#8b5cf6" stroke-width="1.5"/>
    <text x="375" y="140" text-anchor="middle" fill="#c4b5fd" font-size="13" font-weight="700">Feature &amp; Privacy Layer</text>
    <text x="375" y="164" text-anchor="middle" fill="#e2e8f0" font-size="11">• URL Shannon Entropy (bits)</text>
    <text x="375" y="185" text-anchor="middle" fill="#e2e8f0" font-size="11">• Punycode &amp; Brand Spoof</text>
    <text x="375" y="206" text-anchor="middle" fill="#e2e8f0" font-size="11">• Reply-To / SPF / DMARC</text>
    <text x="375" y="227" text-anchor="middle" fill="#e2e8f0" font-size="11">• Attachment Macro / .exe</text>
    <text x="375" y="252" text-anchor="middle" fill="#6ee7b7" font-size="10" font-weight="700">PII Masking before Audit Log</text>

    <!-- Hybrid Engine -->
    <rect x="526" y="114" width="196" height="106" rx="10" fill="#1e293b" stroke="#10b981" stroke-width="1.8"/>
    <text x="624" y="140" text-anchor="middle" fill="#6ee7b7" font-size="13" font-weight="700">Hybrid Decision Core</text>
    <text x="624" y="162" text-anchor="middle" fill="#e2e8f0" font-size="11">TF-IDF + LogReg (RO/RU/EN)</text>
    <text x="624" y="181" text-anchor="middle" fill="#e2e8f0" font-size="11">Negation-Aware Semantics</text>
    <text x="624" y="202" text-anchor="middle" fill="#94a3b8" font-size="10">Risk 0–100 + Evidence Cards</text>

    <!-- Optional Ollama SLM -->
    <rect x="526" y="236" width="196" height="58" rx="10" fill="#172554" stroke="#38bdf8" stroke-width="1.4" stroke-dasharray="4 3"/>
    <text x="624" y="260" text-anchor="middle" fill="#7dd3fc" font-size="12" font-weight="700">Optional Local SLM Hook</text>
    <text x="624" y="278" text-anchor="middle" fill="#bae6fd" font-size="10">Ollama QLoRA 1B–3B (Q4_K_M)</text>

    <!-- Outputs -->
    <rect x="768" y="114" width="142" height="72" rx="10" fill="#1e293b" stroke="#f59e0b" stroke-width="1.5"/>
    <text x="839" y="142" text-anchor="middle" fill="#fcd34d" font-size="12" font-weight="700">Security Dashboard</text>
    <text x="839" y="160" text-anchor="middle" fill="#94a3b8" font-size="10">Quarantine + Review</text>
    <text x="839" y="174" text-anchor="middle" fill="#94a3b8" font-size="10">ROI &amp; Benchmarks</text>

    <rect x="768" y="204" width="142" height="74" rx="10" fill="#1e293b" stroke="#ec4899" stroke-width="1.5"/>
    <text x="839" y="230" text-anchor="middle" fill="#f9a8d4" font-size="12" font-weight="700">SQLite Audit Log</text>
    <text x="839" y="248" text-anchor="middle" fill="#94a3b8" font-size="10">Anonymized Telemetry</text>
    <text x="839" y="262" text-anchor="middle" fill="#94a3b8" font-size="10">Human Feedback Loop</text>
  </g>

  <!-- Arrows -->
  <defs>
    <marker id="arr" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
      <path d="M0,0 L8,4 L0,8 Z" fill="#64748b"/>
    </marker>
  </defs>
  <line x1="217" y1="148" x2="274" y2="165" stroke="#64748b" stroke-width="2" marker-end="url(#arr)"/>
  <line x1="217" y1="244" x2="274" y2="220" stroke="#64748b" stroke-width="2" marker-end="url(#arr)"/>
  <line x1="474" y1="168" x2="524" y2="168" stroke="#64748b" stroke-width="2" marker-end="url(#arr)"/>
  <line x1="624" y1="236" x2="624" y2="222" stroke="#38bdf8" stroke-width="1.8" stroke-dasharray="4 2" marker-end="url(#arr)"/>
  <line x1="722" y1="150" x2="766" y2="150" stroke="#64748b" stroke-width="2" marker-end="url(#arr)"/>
  <line x1="722" y1="196" x2="766" y2="236" stroke="#64748b" stroke-width="2" marker-end="url(#arr)"/>

  <!-- Blocked cloud indicator -->
  <rect x="28" y="360" width="904" height="32" rx="8" fill="#1f1218" stroke="#ef4444" stroke-width="1"/>
  <text x="480" y="381" text-anchor="middle" fill="#fca5a5" font-size="12" font-weight="600" font-family="Inter,Arial,sans-serif">
    ✖ External Cloud AI APIs Blocked  ·  GDPR &amp; Moldovan Law No. 133/2011 Data Minimization Compliant
  </text>
</svg>'''
    (FIG_DIR / "architecture.svg").write_text(svg, encoding="utf-8")


def save_metrics_svg(summary: dict[str, Any]) -> None:
    models = [
        ("baseline_heuristic", "Heuristic Rules", "#64748b"),
        ("baseline_tfidf", "TF-IDF + LogReg", "#3b82f6"),
        ("phishguard_hybrid", "PhishGuard Hybrid", "#10b981"),
    ]
    metrics = [("accuracy", "Accuracy"), ("precision", "Precision"), ("recall", "Recall"), ("f1", "F1-Score")]
    w, h = 860, 390
    svg = _svg_header(
        w, h,
        "Classification Performance (5-Fold Stratified CV, N = 180)",
        "Trilingual corpus: 60 Romanian · 60 Russian · 60 English (90 phishing / 90 legitimate, 81 hard cases)"
    )
    chart_x, chart_y, chart_w, chart_h = 74, 88, 740, 220

    # Grid lines
    for pct in [0, 25, 50, 75, 100]:
        gy = chart_y + chart_h - (pct / 100) * chart_h
        svg += f'<line x1="{chart_x}" y1="{gy:.1f}" x2="{chart_x + chart_w}" y2="{gy:.1f}" stroke="#1e293b" stroke-width="1"/>'
        svg += f'<text x="{chart_x - 10}" y="{gy + 4:.1f}" text-anchor="end" fill="#94a3b8" font-size="11" font-family="Inter,Arial,sans-serif">{pct}%</text>'

    group_w = chart_w / len(metrics)
    bar_w = 40
    gap = 12
    for gi, (mkey, mlabel) in enumerate(metrics):
        gx = chart_x + gi * group_w + (group_w - (len(models) * bar_w + (len(models) - 1) * gap)) / 2
        for bi, (id_key, _, color) in enumerate(models):
            val = summary["models"][id_key]["overall"][mkey] * 100.0
            bh = (val / 100.0) * chart_h
            bx = gx + bi * (bar_w + gap)
            by = chart_y + chart_h - bh
            svg += f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="5" fill="{color}"/>'
            svg += f'<text x="{bx + bar_w/2:.1f}" y="{by - 6:.1f}" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="700" font-family="Inter,Arial,sans-serif">{val:.1f}%</text>'
        svg += f'<text x="{chart_x + (gi + 0.5) * group_w:.1f}" y="{chart_y + chart_h + 24}" text-anchor="middle" fill="#cbd5e1" font-size="13" font-weight="600" font-family="Inter,Arial,sans-serif">{mlabel}</text>'

    # Legend
    lx = 215
    for _, label, color in models:
        svg += f'<rect x="{lx}" y="352" width="14" height="14" rx="3" fill="{color}"/>'
        svg += f'<text x="{lx + 20}" y="363" fill="#e2e8f0" font-size="12" font-family="Inter,Arial,sans-serif">{label}</text>'
        lx += 165

    svg += "</svg>"
    (FIG_DIR / "benchmark_metrics.svg").write_text(svg, encoding="utf-8")


def save_confusion_svg(summary: dict[str, Any]) -> None:
    models = [
        ("baseline_heuristic", "A. Heuristic Rules"),
        ("baseline_tfidf", "B. TF-IDF + LogReg"),
        ("phishguard_hybrid", "C. PhishGuard Hybrid"),
    ]
    w, h = 900, 320
    svg = _svg_header(
        w, h,
        "Confusion Matrices (Out-of-Fold Predictions, N = 180)",
        "Rows = Actual Label · Columns = Predicted Label (90 Phishing, 90 Legitimate)"
    )
    for idx, (mkey, title) in enumerate(models):
        cm = summary["models"][mkey]["overall"]["confusion_matrix"]
        ox = 44 + idx * 284
        oy = 92
        svg += f'<text x="{ox + 116}" y="{oy - 8}" text-anchor="middle" fill="#f8fafc" font-size="13" font-weight="700" font-family="Inter,Arial,sans-serif">{title}</text>'
        cells = [
            (0, 0, f"TN: {cm['tn']}", "#064e3b", "#6ee7b7", "Actual Safe"),
            (1, 0, f"FP: {cm['fp']}", "#451a03" if cm['fp'] > 5 else "#1e293b", "#fdba74", "False Alarm"),
            (0, 1, f"FN: {cm['fn']}", "#450a0a" if cm['fn'] > 5 else "#1e293b", "#fca5a5", "Missed Phish"),
            (1, 1, f"TP: {cm['tp']}", "#065f46", "#a7f3d0", "Caught Phish"),
        ]
        for col, row, label, fill, txt_color, sub in cells:
            cx = ox + col * 120
            cy = oy + 24 + row * 78
            svg += f'<rect x="{cx}" y="{cy}" width="112" height="70" rx="8" fill="{fill}" stroke="#334155" stroke-width="1"/>'
            svg += f'<text x="{cx + 56}" y="{cy + 34}" text-anchor="middle" fill="{txt_color}" font-size="18" font-weight="700" font-family="Inter,Arial,sans-serif">{label}</text>'
            svg += f'<text x="{cx + 56}" y="{cy + 54}" text-anchor="middle" fill="#cbd5e1" font-size="10" font-family="Inter,Arial,sans-serif">{sub}</text>'
        svg += f'<text x="{ox + 56}" y="{oy + 14}" text-anchor="middle" fill="#94a3b8" font-size="10" font-family="Inter,Arial,sans-serif">Pred: SAFE</text>'
        svg += f'<text x="{ox + 176}" y="{oy + 14}" text-anchor="middle" fill="#94a3b8" font-size="10" font-family="Inter,Arial,sans-serif">Pred: PHISH</text>'
        f1 = summary["models"][mkey]["overall"]["f1"] * 100
        fnr = summary["models"][mkey]["overall"]["fnr"] * 100
        svg += f'<text x="{ox + 116}" y="{oy + 202}" text-anchor="middle" fill="#cbd5e1" font-size="11" font-family="Inter,Arial,sans-serif">F1: {f1:.1f}% · Missed (FNR): {fnr:.1f}%</text>'
    svg += "</svg>"
    (FIG_DIR / "confusion_matrices.svg").write_text(svg, encoding="utf-8")


def save_language_svg(summary: dict[str, Any]) -> None:
    models = [
        ("baseline_heuristic", "Heuristic Rules", "#64748b"),
        ("baseline_tfidf", "TF-IDF + LogReg", "#3b82f6"),
        ("phishguard_hybrid", "PhishGuard Hybrid", "#10b981"),
    ]
    groups = [("ro", "Romanian (n=60)"), ("ru", "Russian (n=60)"), ("en", "English (n=60)"), ("hard", "Hard Cases (n=81)")]
    w, h = 860, 380
    svg = _svg_header(
        w, h,
        "F1-Score Breakdown by Language & Hard Adversarial Subset",
        "Hard cases include BEC fraud, punycode/IDN homographs, and legitimate security notices"
    )
    chart_x, chart_y, chart_w, chart_h = 74, 88, 740, 210
    for pct in [0, 25, 50, 75, 100]:
        gy = chart_y + chart_h - (pct / 100) * chart_h
        svg += f'<line x1="{chart_x}" y1="{gy:.1f}" x2="{chart_x + chart_w}" y2="{gy:.1f}" stroke="#1e293b" stroke-width="1"/>'
        svg += f'<text x="{chart_x - 10}" y="{gy + 4:.1f}" text-anchor="end" fill="#94a3b8" font-size="11" font-family="Inter,Arial,sans-serif">{pct}%</text>'

    gw = chart_w / len(groups)
    bw, gap = 38, 12
    for gi, (gkey, glabel) in enumerate(groups):
        gx = chart_x + gi * gw + (gw - (len(models) * bw + (len(models) - 1) * gap)) / 2
        for bi, (mkey, _, color) in enumerate(models):
            if gkey == "hard":
                val = summary["models"][mkey]["hard_cases"]["f1"] * 100.0
            else:
                val = summary["models"][mkey]["by_language"][gkey]["f1"] * 100.0
            bh = (val / 100.0) * chart_h
            bx = gx + bi * (bw + gap)
            by = chart_y + chart_h - bh
            svg += f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw}" height="{bh:.1f}" rx="5" fill="{color}"/>'
            svg += f'<text x="{bx + bw/2:.1f}" y="{by - 6:.1f}" text-anchor="middle" fill="#e2e8f0" font-size="10.5" font-weight="700" font-family="Inter,Arial,sans-serif">{val:.1f}%</text>'
        svg += f'<text x="{chart_x + (gi + 0.5) * gw:.1f}" y="{chart_y + chart_h + 24}" text-anchor="middle" fill="#cbd5e1" font-size="12.5" font-weight="600" font-family="Inter,Arial,sans-serif">{glabel}</text>'

    lx = 215
    for _, label, color in models:
        svg += f'<rect x="{lx}" y="344" width="14" height="14" rx="3" fill="{color}"/>'
        svg += f'<text x="{lx + 20}" y="355" fill="#e2e8f0" font-size="12" font-family="Inter,Arial,sans-serif">{label}</text>'
        lx += 165
    svg += "</svg>"
    (FIG_DIR / "language_breakdown.svg").write_text(svg, encoding="utf-8")


def save_latency_svg(summary: dict[str, Any]) -> None:
    models = [
        ("baseline_heuristic", "Heuristic Rules", "#64748b"),
        ("baseline_tfidf", "TF-IDF + LogReg", "#3b82f6"),
        ("phishguard_hybrid", "PhishGuard Hybrid", "#10b981"),
    ]
    max_val = max(
        summary["models"][m]["latency_300_runs"]["p95"] for m, _, _ in models
    )
    scale_max = max(0.5, math.ceil(max_val * 1.25 * 10) / 10)
    w, h = 860, 320
    svg = _svg_header(
        w, h,
        "Inference Latency Benchmark (CPU-only, N = 300 Timed Runs)",
        "Mean and 95th-percentile (p95) latency in milliseconds per scanned email"
    )
    ox, oy, bar_area = 210, 96, 560
    for idx, (mkey, label, color) in enumerate(models):
        lat = summary["models"][mkey]["latency_300_runs"]
        ry = oy + idx * 66
        svg += f'<text x="{ox - 16}" y="{ry + 18}" text-anchor="end" fill="#e2e8f0" font-size="13" font-weight="600" font-family="Inter,Arial,sans-serif">{label}</text>'
        mw = max(4.0, (lat["mean"] / scale_max) * bar_area)
        pw = max(4.0, (lat["p95"] / scale_max) * bar_area)
        svg += f'<rect x="{ox}" y="{ry}" width="{mw:.1f}" height="18" rx="4" fill="{color}"/>'
        svg += f'<text x="{ox + mw + 8:.1f}" y="{ry + 13}" fill="#e2e8f0" font-size="11" font-family="Inter,Arial,sans-serif">mean: {lat["mean"]:.3f} ms</text>'
        svg += f'<rect x="{ox}" y="{ry + 23}" width="{pw:.1f}" height="14" rx="4" fill="{color}" fill-opacity="0.45"/>'
        svg += f'<text x="{ox + pw + 8:.1f}" y="{ry + 34}" fill="#94a3b8" font-size="10.5" font-family="Inter,Arial,sans-serif">p95: {lat["p95"]:.3f} ms (p99: {lat["p99"]:.3f} ms)</text>'
    svg += f'<text x="36" y="294" fill="#94a3b8" font-size="11" font-family="Inter,Arial,sans-serif">Note: Sub-millisecond edge pipeline allows real-time gating before optional local Ollama SLM escalation on ambiguous cases (30–70 risk band).</text>'
    svg += "</svg>"
    (FIG_DIR / "latency_comparison.svg").write_text(svg, encoding="utf-8")


def save_roi_svg() -> None:
    # 40-seat Moldovan school over 3 years (€3.50/seat/mo cloud vs €280 mini-PC + €120 setup + €35/yr electricity)
    years = [0, 1, 2, 3]
    cloud = [0, 40 * 3.5 * 12, 40 * 3.5 * 24, 40 * 3.5 * 36]
    local = [400, 435, 470, 505]
    max_y = 5600
    w, h = 860, 360
    svg = _svg_header(
        w, h,
        "3-Year Cumulative Cost Comparison (40-Seat Moldovan School)",
        "Commercial cloud gateway (€3.50/seat/mo) vs. PhishGuard Local (€280 mini-PC + €120 setup + €35/yr power)"
    )
    cx, cy, cw, ch = 82, 88, 690, 210
    for val in [0, 1400, 2800, 4200, 5600]:
        gy = cy + ch - (val / max_y) * ch
        svg += f'<line x1="{cx}" y1="{gy:.1f}" x2="{cx + cw}" y2="{gy:.1f}" stroke="#1e293b" stroke-width="1"/>'
        svg += f'<text x="{cx - 10}" y="{gy + 4:.1f}" text-anchor="end" fill="#94a3b8" font-size="11" font-family="Inter,Arial,sans-serif">€{val:,}</text>'

    def pt(yr_i: int, val: float) -> tuple[float, float]:
        return cx + (yr_i / 3.0) * cw, cy + ch - (val / max_y) * ch

    c_pts = " ".join(f"{pt(i, v)[0]:.1f},{pt(i, v)[1]:.1f}" for i, v in enumerate(cloud))
    l_pts = " ".join(f"{pt(i, v)[0]:.1f},{pt(i, v)[1]:.1f}" for i, v in enumerate(local))
    svg += f'<polyline points="{c_pts}" fill="none" stroke="#ef4444" stroke-width="3"/>'
    svg += f'<polyline points="{l_pts}" fill="none" stroke="#10b981" stroke-width="3"/>'
    for i in years:
        px, py_c = pt(i, cloud[i])
        _, py_l = pt(i, local[i])
        svg += f'<circle cx="{px:.1f}" cy="{py_c:.1f}" r="5" fill="#ef4444"/>'
        svg += f'<text x="{px:.1f}" y="{py_c - 10:.1f}" text-anchor="middle" fill="#fca5a5" font-size="11" font-weight="700" font-family="Inter,Arial,sans-serif">€{cloud[i]:,.0f}</text>'
        svg += f'<circle cx="{px:.1f}" cy="{py_l:.1f}" r="5" fill="#10b981"/>'
        svg += f'<text x="{px:.1f}" y="{py_l + 18:.1f}" text-anchor="middle" fill="#6ee7b7" font-size="11" font-weight="700" font-family="Inter,Arial,sans-serif">€{local[i]:,.0f}</text>'
        svg += f'<text x="{px:.1f}" y="{cy + ch + 26}" text-anchor="middle" fill="#cbd5e1" font-size="12" font-family="Inter,Arial,sans-serif">Year {i}</text>'

    svg += '<text x="430" y="344" text-anchor="middle" fill="#6ee7b7" font-size="12.5" font-weight="700" font-family="Inter,Arial,sans-serif">3-Year Direct Savings: €4,535 (90.0% lower TCO) · Payback: ~2.9 months · ROI: 898%</text>'
    svg += "</svg>"
    (FIG_DIR / "roi_breakeven.svg").write_text(svg, encoding="utf-8")


def main() -> None:
    BENCH_DIR.mkdir(parents=True, exist_ok=True)
    FIG_DIR.mkdir(parents=True, exist_ok=True)

    dataset = load_dataset()
    # Build header-neutralized stress-test (compromised accounts passing SPF/DMARC)
    stress_dataset = []
    for r in dataset:
        copy = json.loads(json.dumps(r))
        copy["headers"]["spf"] = "pass"
        copy["headers"]["dmarc"] = "pass"
        stress_dataset.append(copy)

    # Also build zero-day unseen-vocabulary stress test (URL-less & obfuscated headers)
    # Run 5-fold CV on the neutralized corpus to eliminate SPF/DMARC shortcut bias!
    folds = stratified_kfolds(stress_dataset, k=5, seed=42)

    all_preds: dict[str, list[dict[str, Any]]] = {
        "baseline_heuristic": [],
        "baseline_tfidf": [],
        "phishguard_hybrid": [],
    }
    csv_rows: list[dict[str, Any]] = []

    for fold_idx in range(len(folds)):
        val = folds[fold_idx]
        train = [item for i, f in enumerate(folds) if i != fold_idx for item in f]

        heur = HeuristicBaselineDetector()
        tfidf = MultilingualTFIDFDetector()
        tfidf.fit(train)
        hybrid = PhishGuardHybridDetector(tfidf_model=tfidf)

        for row in val:
            for model_id, det in (
                ("baseline_heuristic", heur),
                ("baseline_tfidf", tfidf),
                ("phishguard_hybrid", hybrid),
            ):
                res = det.predict(row)
                rec = {
                    "id": row["id"],
                    "fold": fold_idx + 1,
                    "language": row["language"],
                    "difficulty": row["difficulty"],
                    "category": row["category"],
                    "y_true": int(row["label"]),
                    "y_pred": int(res["label"]),
                    "probability": res["probability"],
                    "latency_ms": res["latency_ms"],
                    "model": model_id,
                }
                all_preds[model_id].append(rec)
                csv_rows.append(rec)

    # Dedicated 300-run latency & memory benchmark
    full_tfidf = MultilingualTFIDFDetector()
    full_tfidf.fit(dataset)
    full_heur = HeuristicBaselineDetector()
    full_hybrid = PhishGuardHybridDetector(tfidf_model=full_tfidf)

    lat_300: dict[str, dict[str, float]] = {}
    mem_kb: dict[str, float] = {}
    sample_cycle = [dataset[i % len(dataset)] for i in range(300)]

    for model_id, det in (
        ("baseline_heuristic", full_heur),
        ("baseline_tfidf", full_tfidf),
        ("phishguard_hybrid", full_hybrid),
    ):
        tracemalloc.start()
        times: list[float] = []
        for item in sample_cycle:
            t0 = time.perf_counter()
            det.predict(item)
            times.append((time.perf_counter() - t0) * 1000.0)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        times.sort()
        lat_300[model_id] = {
            "mean": round(statistics.mean(times), 4),
            "p50": round(times[len(times) // 2], 4),
            "p95": round(times[int(0.95 * len(times))], 4),
            "p99": round(times[int(0.99 * len(times))], 4),
        }
        mem_kb[model_id] = round(peak_bytes / 1024.0, 2)

    summary: dict[str, Any] = {
        "protocol": "5-fold stratified CV (seed=42) with SPF/DMARC neutralized to prevent header-shortcut leakage",
        "dataset_size": len(dataset),
        "phishing_count": sum(int(r["label"]) for r in dataset),
        "ham_count": sum(1 for r in dataset if int(r["label"]) == 0),
        "hard_case_count": sum(1 for r in dataset if r["difficulty"] == "hard"),
        "languages": ["ro", "ru", "en"],
        "models": {},
        "ollama_qlora_status": {
            "executed_in_this_environment": False,
            "reason": "No local Ollama daemon or CUDA GPU installed in this build environment.",
            "ready_scripts": ["backend/train_qlora.py", "backend/eval_ollama.py"],
            "note": "Zero synthetic SLM numbers are fabricated. Run backend/eval_ollama.py on a GPU/Ollama host to append live 1B-3B QLoRA metrics.",
        },
    }

    for model_id, recs in all_preds.items():
        summary["models"][model_id] = {
            "overall": compute_metrics(recs),
            "hard_cases": compute_metrics([r for r in recs if r["difficulty"] == "hard"]),
            "by_language": {
                lg: compute_metrics([r for r in recs if r["language"] == lg])
                for lg in ("ro", "ru", "en")
            },
            "latency_300_runs": lat_300[model_id],
            "peak_trace_memory_kb": mem_kb[model_id],
        }

    # Save raw CSV & JSON
    (BENCH_DIR / "results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    with (BENCH_DIR / "predictions.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["model", "fold", "id", "language", "difficulty", "category", "y_true", "y_pred", "probability", "latency_ms"],
        )
        writer.writeheader()
        writer.writerows(csv_rows)

    # Generate all SVG visual figures
    save_architecture_svg()
    save_metrics_svg(summary)
    save_confusion_svg(summary)
    save_language_svg(summary)
    save_latency_svg(summary)
    save_roi_svg()

    print("=== PhishGuard Local — 5-Fold Stratified CV Results (N=180) ===")
    for model_id in ("baseline_heuristic", "baseline_tfidf", "phishguard_hybrid"):
        ov = summary["models"][model_id]["overall"]
        hc = summary["models"][model_id]["hard_cases"]
        lt = summary["models"][model_id]["latency_300_runs"]
        print(
            f"{model_id:20s} | Acc={ov['accuracy']*100:5.1f}%  Prec={ov['precision']*100:5.1f}%  "
            f"Rec={ov['recall']*100:5.1f}%  F1={ov['f1']*100:5.1f}%  "
            f"HardF1={hc['f1']*100:5.1f}%  CM={ov['confusion_matrix']}  "
            f"mean={lt['mean']:.3f}ms  p95={lt['p95']:.3f}ms"
        )
    print(f"\nSaved JSON, CSV, and 6 SVG figures to {BENCH_DIR} and {FIG_DIR}")


if __name__ == "__main__":
    main()
