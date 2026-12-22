"""Paired language stress test. These are derivatives, never new independent samples."""
import argparse
import json
import re
from pathlib import Path
from benchmarks.prepare import PRIVATE, validated

REVS = {"ro": "96e8fea9e44dae942c2e8a9078dc1615dd871ed9", "ru": "bb09c99d180016eac6819df3dae68edb1690fdee"}
MARKERS = set("you your the and for are will from this that with have have our would please not was".split())
URL = re.compile(r"(https?://\S+|www\.\S+|[\w.+-]+@[\w.-]+)", re.I)


def sources():
    _, rows = validated()
    result = []
    for label in (0, 1):
        eligible = [r for r in rows if r["label"] == label
                    and len(set(re.findall(r"[a-z]+", r["body"].lower())) & MARKERS) >= 4]
        result.extend(eligible[:12])
    if len(result) != 24:
        raise ValueError("Too few English candidates")
    return [dict(r, language="en") for r in result]


def translated(rows, lang, local=None):
    from transformers import MarianMTModel, MarianTokenizer
    name = "opus-mt-en-" + lang
    model = str(local / name) if local else "Helsinki-NLP/" + name
    opts = {} if local else {"revision": REVS[lang]}
    tok = MarianTokenizer.from_pretrained(model, **opts)
    mt = MarianMTModel.from_pretrained(model, **opts).eval()
    output = []
    for row in rows:
        copy = dict(row, id=row["id"]+"-"+lang, language=lang)
        for key in ("subject", "body"):
            parts = URL.split(row[key])
            indices = [i for i in range(0, len(parts), 2) if re.search("[a-zA-Z]", parts[i])]
            if indices:
                batch = tok([parts[i].strip() for i in indices], return_tensors="pt", padding=True,
                            truncation=True, max_length=384)
                tokens = mt.generate(**batch, num_beams=1, do_sample=False, max_new_tokens=220)
                for i, text in zip(indices, tok.batch_decode(tokens, skip_special_tokens=True)):
                    parts[i] = text
            copy[key] = " ".join(parts)[:140 if key == "subject" else 480]
        output.append(copy)
    return output


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--local", type=Path)
    args = p.parse_args()
    rows = sources()
    for lang in REVS:
        out = PRIVATE / (lang + ".jsonl")
        out.write_text("".join(json.dumps(r, ensure_ascii=False)+"\n" for r in translated(rows, lang, args.local)))
        validated(out)
        print("Validated", lang, flush=True)
