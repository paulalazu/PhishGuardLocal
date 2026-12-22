"""Compare fixed predictions and local baselines on identical inputs. Publish no message text."""
import argparse
import csv
import json
import math
import random
import statistics
import sys
import time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.detectors import (HeuristicBaselineDetector, MultilingualTFIDFDetector,
                              PhishGuardHybridDetector, slm_verdict)
from backend.eval_ollama import protocol
from backend.slm import neutral, parse_output
from backend.url_entropy import extract_email_features
from benchmarks.prepare import TEST, DEV, SFT, PRIVATE, ROOT, validated, sha
from benchmarks.languages import sources

HERE = Path(__file__).parent
NAMES = {"rules": "Rules", "tfidf": "TF-IDF", "no_ml": "Hybrid without TF-IDF",
         "hybrid": "Hybrid", "base": "Base Qwen", "base_url": "Base + entropy",
         "tuned": "QLoRA", "tuned_url": "QLoRA + entropy"}


def metrics(y, pred):
    tp = sum(a*b for a, b in zip(y, pred))
    fp, fn = sum(pred)-tp, sum(y)-tp
    tn = len(y)-tp-fp-fn
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, precision=tp/max(1,tp+fp),
                recall=tp/max(1,tp+fn), f1=2*tp/max(1,2*tp+fp+fn), accuracy=(tp+tn)/len(y))


def mcnemar(y, a, b):
    # Exact two-sided binomial test on discordant errors, NOT a test of F1.
    wins = sum(x == t != z for t, x, z in zip(y, a, b))
    losses = sum(z == t != x for t, x, z in zip(y, a, b))
    n = wins + losses
    p = min(1.0, 2 * sum(math.comb(n, j) for j in range(min(wins, losses)+1)) / (2**n))
    return {"wins": wins, "losses": losses, "p": p}


def intervals(y, outputs, repeats=2000):
    # Preserve prevalence and use the identical resampled rows across architectures.
    rng = random.Random(1616)
    pools = [[i for i,t in enumerate(y) if t == label] for label in (0,1)]
    values = {name: [] for name in outputs}
    for _ in range(repeats):
        neg, pos = [rng.choices(pool, k=len(pool)) for pool in pools]
        for key, preds in outputs.items():
            tp, fp = sum(preds[i] for i in pos), sum(preds[i] for i in neg)
            values[key].append(2*tp / max(1, len(pos)+tp+fp))

    def bounds(sample):
        ordered = sorted(sample)
        return [ordered[math.floor(.025*repeats)], ordered[math.ceil(.975*repeats)-1]]
    return {key: (bounds(v), bounds([x-z for x,z in zip(v,values["tfidf"])]))
            for key,v in values.items()}


def load_run(path, test, rows, tuned):
    report = json.loads(path.read_text())
    results = report.pop("predictions")
    if (report["test_sha256"] != sha(test.read_bytes()) or report["protocol"] != protocol()
            or report["n"] != len(rows) or [r["id"] for r in results] != [r["id"] for r in rows]):
        raise ValueError("Model run does not match this exact test/protocol")
    if bool(report["training"]) != tuned:
        raise ValueError("Wrong model arm")
    if tuned and report["training"]["dataset_sha256"] != sha(SFT.read_bytes()):
        raise ValueError("Unknown training set")
    for r in results:
        parse_output(json.dumps({k: r[k] for k in ("verdict", "reason")}))
        if not math.isfinite(r["ms"]) or r["ms"] <= 0:
            raise ValueError("Invalid latency")
    return report, results


def evaluate(rows, detectors, runs):
    outputs, timings = {}, {}
    for key, detector in detectors.items():
        results = []
        for row in rows:
            clean = neutral(row)
            t = time.perf_counter()
            result = detector.predict(clean)
            results.append((result["label"], round((time.perf_counter()-t)*1000, 5)))
        outputs[key], timings[key] = map(list, zip(*results))
    for key, run in runs.items():
        outputs[key] = [int(r["verdict"] == "PHISHING") for r in run]
        timings[key] = [r["ms"] for r in run]
        fused = key + "_url"
        outputs[fused], timings[fused] = [], []
        for r, row in zip(run, rows):
            clean = neutral(row)
            t = time.perf_counter()
            pred = slm_verdict(r, extract_email_features(clean))
            timings[fused].append(round(r["ms"] + (time.perf_counter()-t)*1000, 5))
            outputs[fused].append(pred)
    return outputs, timings


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runs", type=Path, default=HERE / "runs")
    p.add_argument("--baselines-only", action="store_true")
    p.add_argument("--base-only", action="store_true", help="Include base SLM but omit tuned arms")
    p.add_argument("--languages", action="store_true")
    p.add_argument("--output", type=Path, default=PRIVATE / "report")
    p.add_argument("--test", type=Path, default=TEST)
    a = p.parse_args()
    dev, rows = validated(a.test)
    if len(set(r["label"] for r in rows)) != 2:
        raise ValueError("Need both classes")
    arms = [] if a.baselines_only else ["base"] if a.base_only else ["base","tuned"]
    out = a.output
    out.mkdir(parents=True, exist_ok=True)
    tfidf = MultilingualTFIDFDetector()
    tfidf.fit([dict(neutral(r), label=r["label"]) for r in dev])
    detectors = {"rules": HeuristicBaselineDetector(), "tfidf": tfidf,
                 "no_ml": PhishGuardHybridDetector(), "hybrid": PhishGuardHybridDetector(tfidf)}
    meta, runs = {}, {}
    for arm in arms:
        meta[arm], runs[arm] = load_run(a.runs/(arm+".json"), a.test, rows, arm=="tuned")
    if len(arms) == 2 and meta["base"]["digest"] == meta["tuned"]["digest"]:
        raise ValueError("Identical model digests")
    y = [r["label"] for r in rows]
    results, times = evaluate(rows, detectors, runs)
    cis = intervals(y, results)
    summary = dict(protocol="Fixed external test, SPF and DMARC neutralized, 2,000 paired stratified bootstrap draws",
                   dev_sha256=sha(DEV.read_bytes()), test_sha256=sha(a.test.read_bytes()),
                   dataset_size=len(y), phishing_count=sum(y), ham_count=len(y)-sum(y),
                   models={}, slm_runs=meta)
    for key, preds in results.items():
        ts = times[key]
        summary["models"][key] = dict(name=NAMES[key], overall=metrics(y, preds),
            f1_ci95=cis[key][0], delta_f1_vs_tfidf_ci95=cis[key][1],
            mcnemar_vs_tfidf=mcnemar(y, preds, results["tfidf"]),
            mean_ms=statistics.mean(ts), p95_ms=sorted(ts)[math.ceil(.95*len(ts))-1])
    if "tuned_url" in results:
        summary["entropy_changes"] = sum(x != z for x,z in zip(results["tuned"],results["tuned_url"]))
    def export(path, subset, predictions, latencies):
        with path.open("w", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["id","language","actual",*predictions,*(k+"_ms" for k in latencies)])
            for i,r in enumerate(subset):
                w.writerow([r["id"],r.get("language","und"),r["label"],
                            *(p[i] for p in predictions.values()), *(t[i] for t in latencies.values())])
    if a.languages:
        if a.test.resolve() != TEST.resolve():
            raise ValueError("Language test applies only to the public corpus")
        matched = sources()
        idx = [rows.index(next(r for r in rows if r["id"]==m["id"])) for m in matched]
        def select(table):
            return {k:[seq[i] for i in idx] for k,seq in table.items()}
        variants = {"en": (matched, select(results), select(times))}
        for lang in ("ro","ru"):
            test = PRIVATE / (lang+".jsonl")
            _, translated = validated(test)
            if [(r["id"],r["label"]) for r in translated] != [(m["id"]+"-"+lang,m["label"]) for m in matched]:
                raise ValueError("Unmatched translations")
            local = {}
            for arm in arms:
                info, local[arm] = load_run(a.runs/f"{arm}-{lang}.json",test,translated,arm=="tuned")
                if info["digest"] != meta[arm]["digest"]:
                    raise ValueError("Different model for translations")
            variants[lang] = (translated, *evaluate(translated, detectors, local))
        summary["paired_language_n"] = len(matched)
        for lang, (subset, pred, ts) in variants.items():
            export(out/f"paired-{lang}.csv",subset,pred,ts)
            for k,v in pred.items():
                summary["models"][k].setdefault("paired",{})[lang] = metrics([r["label"] for r in subset],v)
    export(out/"predictions.csv",rows,results,times)
    (out/"results.json").write_text(json.dumps(summary, indent=2)+"\n")
    for key, m in summary["models"].items():
        print(key,m["overall"],m["f1_ci95"])


if __name__ == "__main__":
    main()
