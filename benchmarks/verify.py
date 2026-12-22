"""Verify the published primary statistics offline without any raw archive email."""
import csv
import json
import math
from pathlib import Path
from benchmarks.run_benchmark import intervals, metrics, mcnemar
from benchmarks.prepare import sha, DEV, SFT, ROOT, read
from backend.slm import training_row


def check(ok, message):
    if not ok:
        raise ValueError(message)


def verify():
    folder = ROOT / "benchmarks"
    summary = json.loads((folder/"results.json").read_text())
    rows = list(csv.DictReader((folder/"predictions.csv").read_text().splitlines()))
    ids = [r["id"] for r in rows]
    y = [int(r["actual"]) for r in rows]
    check(len(set(ids))==len(y)==summary["dataset_size"]==300 and sum(y)==150, "Class counts or IDs")
    check(sha(DEV.read_bytes())==summary["dev_sha256"],"Development file")
    check([training_row(r) for r in read(DEV)]==read(SFT),"Training conversations")
    train = summary["slm_runs"]["tuned"]["training"]
    check(set(train["training_ids"]).isdisjoint(ids) and len(set(train["training_ids"]))==36,"Split")
    check(train["dataset_sha256"]==sha(SFT.read_bytes()),"Training file")
    check(train["adapter_sha256"]==sha((ROOT/"pilot/lora_adapter/adapter_model.safetensors").read_bytes()),"Adapter")
    outputs = {k:[int(r[k]) for r in rows] for k in summary["models"]}
    cis = intervals(y,outputs)
    for k,preds in outputs.items():
        result = summary["models"][k]
        check(set(preds) <= {0,1} and metrics(y,preds)==result["overall"],k+" scores")
        check(cis[k]==(result["f1_ci95"],result["delta_f1_vs_tfidf_ci95"]),k+" bootstrap")
        check(result["mcnemar_vs_tfidf"]==mcnemar(y,preds,outputs["tfidf"]),k+" McNemar")
        ms = sorted(float(r[k+"_ms"]) for r in rows)
        check(math.isclose(sum(ms)/len(ms),result["mean_ms"]) and ms[284]==result["p95_ms"],k+" latency")
        print(f'{result["name"]:24}  {result["overall"]["f1"]:.2%} F1')
    for arm in ("base","tuned"):
        data = json.loads((folder/"runs"/(arm+".json")).read_text())
        check(data["test_sha256"]==summary["test_sha256"],"Test manifest")
        check([m["id"] for m in data["predictions"]]==ids,"Model rows")
        check(outputs[arm]==[int(m["verdict"]=="PHISHING") for m in data["predictions"]],"SLM labels")
    for lang in ("en","ro","ru"):
        data = list(csv.DictReader((folder/f"paired-{lang}.csv").read_text().splitlines()))
        check(len(data)==24 and {r["id"].split("-")[0] for r in data}<=set(ids), "Matched IDs")
        for k,s in summary["models"].items():
            check(metrics([int(r["actual"]) for r in data],[int(r[k]) for r in data])==s["paired"][lang],
                  k+" paired "+lang)
    print("Verified published rows, primary statistics, paired summaries and adapter.")


if __name__=="__main__":
    verify()
