"""Train a Qwen2.5 adapter on development mail only. GPU by default, with a small CPU pilot."""
import argparse
import json
import random
import time
from pathlib import Path
from backend.slm import SYSTEM, parse_output, training_row
from benchmarks.prepare import DEV, SFT, ROOT, read, sha

OUT = ROOT / "models/phishguard-slm-qlora"
BASE = "Qwen/Qwen2.5-1.5B-Instruct"
REV = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"


def write_ollama_modelfile(out_dir):
    path = out_dir / "Modelfile"
    path.write_text('FROM ./phishguard-slm-q4_k_m.gguf\nPARAMETER temperature 0\nPARAMETER num_ctx 2048\n'
                    + 'SYSTEM """' + SYSTEM + '"""\n', encoding="utf-8")
    return path


def encode(tokenizer, example, max_length=768):
    chat = example["messages"]
    if [x["role"] for x in chat] != ["system", "user", "assistant"]:
        raise ValueError("Expected a single assistant response")
    parse_output(chat[-1]["content"])
    prefix = tokenizer.apply_chat_template(chat[:-1], tokenize=True, add_generation_prompt=True)
    ids = tokenizer.apply_chat_template(chat, tokenize=True, add_generation_prompt=False)
    if ids[:len(prefix)] != prefix or len(ids) <= len(prefix) or len(ids) > max_length:
        raise ValueError("Invalid prompt boundary or truncated assistant answer")
    return {"input_ids": ids, "labels": [-100] * len(prefix) + ids[len(prefix):]}


def padded(batch, pad):
    width = max(len(x["input_ids"]) for x in batch)
    result = {"input_ids": [], "labels": [], "attention_mask": []}
    for row in batch:
        size = len(row["input_ids"])
        n = width - size
        result["input_ids"].append(row["input_ids"] + [pad] * n)
        result["attention_mask"].append([1] * size + [0] * n)
        result["labels"].append(row["labels"] + [-100] * n)
    return result


def train(a):
    import torch
    import bitsandbytes as bnb
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig, set_seed

    set_seed(42)
    cpu = a.cpu
    if not cpu and not torch.cuda.is_available():
        raise SystemExit("Use a CUDA workstation or explicitly select --cpu")
    device = "cpu" if cpu else "cuda:0"
    dtype = torch.bfloat16 if cpu or torch.cuda.is_bf16_supported() else torch.float16
    path = a.base_model
    extra = {} if Path(path).is_dir() else {"revision": REV}
    tok = AutoTokenizer.from_pretrained(path, **extra)
    samples, dev = read(SFT), read(DEV)
    if samples != [training_row(r) for r in dev]:
        raise ValueError("Training data must come from the development file")
    rng = random.Random(42)
    groups = [[s for s, r in zip(samples, dev) if (r["language"], r["label"]) == (lang, label)]
              for lang in ("ro", "ru", "en") for label in (0, 1)]
    chosen = [s for g in groups for s in rng.sample(g, a.per_cell)]
    examples = [encode(tok, s) for s in chosen]
    print("Loading NF4", device, len(chosen), flush=True)
    quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                               bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=dtype)
    model = AutoModelForCausalLM.from_pretrained(path, dtype=dtype, device_map={"": device},
                                                quantization_config=quant, **extra)
    if not any(isinstance(mod, bnb.nn.Linear4bit) for mod in model.modules()):
        raise RuntimeError("NF4 quantization missing")
    model.config.use_cache = False
    if cpu:
        model.requires_grad_(False)
    else:
        model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    depth = model.config.num_hidden_layers
    layers = list(range(depth - a.last_layers, depth)) if a.last_layers else list(range(depth))
    cfg = LoraConfig(r=a.rank, lora_alpha=2*a.rank, target_modules=["q_proj", "v_proj"],
                     layers_to_transform=layers, lora_dropout=0.05, bias="none", task_type="CAUSAL_LM")
    model = get_peft_model(model, cfg)
    model.print_trainable_parameters()
    model.train()
    params = [p for p in model.parameters() if p.requires_grad]
    opt = torch.optim.AdamW(params, lr=a.lr)
    scaler = torch.amp.GradScaler("cuda", enabled=dtype == torch.float16)
    losses = []
    start = time.monotonic()
    for epoch in range(a.epochs):
        rng.shuffle(examples)
        for i in range(0, len(examples), a.batch_size):
            data = padded(examples[i:i+a.batch_size], tok.pad_token_id)
            batch = {k: torch.tensor(v, device=device) for k, v in data.items()}
            opt.zero_grad(set_to_none=True)
            # Only the supervised suffix needs vocabulary logits. Causal loss shifts by one.
            start_pos = min(r.index(next(y for y in r if y != -100)) for r in data["labels"]) - 1
            labels = batch.pop("labels")[:, start_pos+1:].contiguous()
            with torch.autocast("cpu" if cpu else "cuda", dtype=dtype):
                logits = model(**batch, logits_to_keep=batch["input_ids"].size(1)-start_pos).logits[:, :-1]
                loss = torch.nn.functional.cross_entropy(logits.float().reshape(-1, logits.size(-1)),
                                                         labels.reshape(-1), ignore_index=-100)
            if not torch.isfinite(loss):
                raise RuntimeError("Non-finite training loss")
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            torch.nn.utils.clip_grad_norm_(params, 1.0)
            scaler.step(opt)
            scaler.update()
            losses.append(round(loss.item(), 6))
            print(epoch+1, i, losses[-1], round(time.monotonic()-start, 2), flush=True)
            del loss, logits
    out = a.output_dir
    model.save_pretrained(out / "lora_adapter", save_embedding_layers=False)
    meta = {"base_model": BASE, "revision": REV, "seed": 42, "device": device,
            "quantization": "NF4 double quantization", "compute": str(dtype), "rank": a.rank,
            "target_modules": ["q_proj", "v_proj"], "layers": layers,
            "trainable": sum(p.numel() for p in params), "lr": a.lr, "batch_size": a.batch_size,
            "epochs": a.epochs, "dataset_sha256": sha(SFT.read_bytes()), "samples": len(chosen),
            "training_ids": [x["id"] for x in chosen], "loss_by_step": losses,
            "adapter_sha256": sha((out / "lora_adapter/adapter_model.safetensors").read_bytes())}
    (out / "training_meta.json").write_text(json.dumps(meta, indent=2)+"\n")


def merge(a):
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer
    extra = {} if Path(a.base_model).is_dir() else {"revision": REV}
    model = AutoModelForCausalLM.from_pretrained(a.base_model, dtype=torch.float16, **extra)
    tuned = PeftModel.from_pretrained(model, a.output_dir / "lora_adapter")
    dest = a.output_dir / "merged"
    tuned.merge_and_unload(safe_merge=True).save_pretrained(dest, safe_serialization=True)
    AutoTokenizer.from_pretrained(a.base_model, **extra).save_pretrained(dest)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base-model", default=BASE, help="Official model ID or local copy at the pinned revision")
    p.add_argument("--output-dir", type=Path, default=OUT)
    p.add_argument("--cpu", action="store_true")
    p.add_argument("--epochs", type=int, default=1)
    p.add_argument("--batch-size", type=int, default=2)
    p.add_argument("--per-cell", type=int, choices=range(1, 31), default=30)
    p.add_argument("--last-layers", type=int, choices=range(0, 29), default=0)
    p.add_argument("--rank", type=int, default=8)
    p.add_argument("--lr", type=float, default=2e-4)
    p.add_argument("--merge", action="store_true")
    p.add_argument("--write-modelfile-only", action="store_true")
    args = p.parse_args()
    args.output_dir.mkdir(exist_ok=True, parents=True)
    write_ollama_modelfile(args.output_dir)
    if args.merge:
        merge(args)
    elif not args.write_modelfile_only:
        train(args)
