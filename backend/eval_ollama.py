#!/usr/bin/env python3
"""
Evaluate a live local Ollama 1B–3B SLM (baseline or QLoRA fine-tuned) on the
exact same PhishGuard Local dataset so its Precision/Recall/F1/Latency can be
appended cleanly to benchmarks/results.json.

Usage:
  ollama pull qwen2.5:1.5b
  python3 -m backend.eval_ollama --model qwen2.5:1.5b
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from backend.detectors import check_ollama_status, query_ollama_local
from backend.url_entropy import extract_email_features

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = ROOT_DIR / "data" / "phishguard_dataset.jsonl"
OUT_FILE = ROOT_DIR / "benchmarks" / "ollama_results.json"


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark local Ollama SLM on PhishGuard dataset")
    parser.add_argument("--model", default="qwen2.5:1.5b")
    parser.add_argument("--limit", type=int, default=180)
    args = parser.parse_args()

    status = check_ollama_status()
    if not status["available"]:
        raise SystemExit(
            "Ollama is not running on http://127.0.0.1:11434.\n"
            "Install Ollama, run `ollama pull qwen2.5:1.5b` (or your fine-tuned Modelfile), "
            "then re-run this script."
        )

    rows = [json.loads(l) for l in DATA_FILE.read_text(encoding="utf-8").splitlines() if l.strip()][: args.limit]
    tp = fp = tn = fn = skipped = 0
    latencies: list[float] = []
    for row in rows:
        feats = extract_email_features(row)
        t0 = time.perf_counter()
        res = query_ollama_local(row, feats, model=args.model, timeout_s=20.0)
        lat_ms = (time.perf_counter() - t0) * 1000.0
        if res is None:
            skipped += 1
            continue
        latencies.append(lat_ms)
        pred = 1 if res["verdict"] == "PHISHING" else 0
        y = int(row["label"])
        if pred == 1 and y == 1:
            tp += 1
        elif pred == 1 and y == 0:
            fp += 1
        elif pred == 0 and y == 0:
            tn += 1
        else:
            fn += 1

    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    acc = (tp + tn) / max(tp + tn + fp + fn, 1)
    report = {
        "model": args.model,
        "evaluated": tp + tn + fp + fn,
        "skipped": skipped,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "avg_latency_ms": round(sum(latencies) / max(len(latencies), 1), 2),
    }
    OUT_FILE.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
