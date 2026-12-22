"""Measure one installed local model on a locked test set. No fallback predictions."""
import argparse
import json
import time
from pathlib import Path
from backend.slm import MODEL, SYSTEM, SCHEMA, api, messages, neutral, query_ollama_local
from benchmarks.prepare import TEST, SFT, sha, validated


def protocol():
    return sha(json.dumps([SYSTEM, SCHEMA, messages({})], sort_keys=True).encode())


def evaluate(model, test, output, metadata=None):
    dev, rows = validated(test)
    tag = model if ":" in model else model + ":latest"
    info = next((m for m in api("tags")["models"] if m["name"] == tag), None)
    if not info:
        raise SystemExit("Install the model locally before evaluation")
    training = json.loads(metadata.read_text()) if metadata else None
    if training and training.get("dataset_sha256") != sha(SFT.read_bytes()):
        raise SystemExit("Training manifest does not match development data")
    meta = {"model": tag, "digest": info["digest"], "details": info["details"],
            "ollama": api("version")["version"], "test_sha256": sha(test.read_bytes()),
            "training": training, "protocol": protocol(), "n": len(rows)}
    output.parent.mkdir(parents=True, exist_ok=True)
    log = output.with_suffix(".partial")
    if log.exists():
        saved = [json.loads(l) for l in log.read_text().splitlines()]
        if saved[0] != meta or [r["id"] for r in saved[1:]] != [r["id"] for r in rows[:len(saved)-1]]:
            raise SystemExit("Incompatible partial file. Use a fresh output path.")
        results = saved[1:]
    else:
        log.write_text(json.dumps(meta) + "\n")
        results = []
    if not query_ollama_local(neutral(dev[0]), model=tag):
        raise SystemExit("Local warm-up failed. No fallback or score.")
    with log.open("a") as f:
        for i, row in enumerate(rows[len(results):], len(results)+1):
            email = neutral(row)
            start = time.perf_counter()
            answer = query_ollama_local(email, model=tag)
            ms = (time.perf_counter() - start) * 1000
            if answer is None:
                raise SystemExit(f"Failed prediction {i}. Rerun to resume. No score published.")
            item = {"id": row["id"], "ms": round(ms, 4), **answer}
            f.write(json.dumps(item) + "\n")
            f.flush()
            results.append(item)
            if i == 1 or i % 10 == 0:
                print(f"{i}/{len(rows)}  {ms:.1f} ms", flush=True)
    output.write_text(json.dumps(dict(meta, predictions=results), indent=2) + "\n")
    log.unlink()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", default=MODEL)
    p.add_argument("--test", type=Path, default=TEST)
    p.add_argument("--output", type=Path, default=Path("private/base.json"))
    p.add_argument("--training-meta", type=Path)
    a = p.parse_args()
    evaluate(a.model, a.test, a.output, a.training_meta)
