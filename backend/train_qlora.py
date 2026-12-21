#!/usr/bin/env python3
"""
QLoRA fine-tuning pipeline for PhishGuard Local (1B–3B parameter SLM).
Target base models (open-weight, commercially/educationally permissible):
  - Qwen/Qwen2.5-1.5B-Instruct (Apache 2.0)
  - meta-llama/Llama-3.2-3B-Instruct (Llama 3.2 Community License)
  - microsoft/Phi-3.5-mini-instruct (MIT)

Optional dependencies (install only on a GPU workstation / Colab):
  pip install torch transformers peft bitsandbytes datasets accelerate

After training, merge & quantize to GGUF (Q4_K_M) using llama.cpp and load into
Ollama via the generated Modelfile for 100% offline local inference.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATASET = ROOT_DIR / "data" / "phishguard_qlora_train.jsonl"
DEFAULT_OUTPUT = ROOT_DIR / "models" / "phishguard-slm-qlora"


def write_ollama_modelfile(out_dir: Path, gguf_name: str = "phishguard-slm-q4_k_m.gguf") -> Path:
    modelfile = out_dir / "Modelfile"
    modelfile.write_text(
        f"""FROM ./{gguf_name}
PARAMETER temperature 0.0
PARAMETER num_ctx 2048
SYSTEM \"\"\"You are PhishGuard Local, an offline cybersecurity classifier for Moldovan schools and SMEs.
Analyze emails in Romanian, Russian, or English strictly locally. Respond ONLY with valid JSON:
{{"verdict": "PHISHING" | "SAFE", "risk_score": 0-100, "reason": "concise explanation"}}\"\"\"
""",
        encoding="utf-8",
    )
    return modelfile


def train(
    base_model: str,
    dataset_path: Path,
    output_dir: Path,
    epochs: int,
    batch_size: int,
    lora_r: int,
    lora_alpha: int,
    lr: float,
) -> None:
    try:
        import torch
        from datasets import load_dataset
        from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
        from transformers import (
            AutoModelForCausalLM,
            AutoTokenizer,
            BitsAndBytesConfig,
            DataCollatorForLanguageModeling,
            Trainer,
            TrainingArguments,
        )
    except ImportError as exc:
        raise SystemExit(
            f"Missing GPU training dependency ({exc}). Install with:\n"
            "  pip install torch transformers peft bitsandbytes datasets accelerate"
        ) from exc

    output_dir.mkdir(parents=True, exist_ok=True)
    tokenizer = AutoTokenizer.from_pretrained(base_model, trust_remote_code=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16,
    )

    model = AutoModelForCausalLM.from_pretrained(
        base_model,
        quantization_config=bnb_config,
        device_map="auto",
        trust_remote_code=False,
    )
    model = prepare_model_for_kbit_training(model)

    lora_config = LoraConfig(
        r=lora_r,
        lora_alpha=lora_alpha,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()

    raw_ds = load_dataset("json", data_files=str(dataset_path), split="train")
    split = raw_ds.train_test_split(test_size=0.2, seed=42)

    def format_row(example: dict) -> dict:
        text = tokenizer.apply_chat_template(example["messages"], tokenize=False, add_generation_prompt=False)
        enc = tokenizer(text, truncation=True, max_length=768, padding="max_length")
        enc["labels"] = enc["input_ids"].copy()
        return enc

    train_tok = split["train"].map(format_row, remove_columns=split["train"].column_names)
    eval_tok = split["test"].map(format_row, remove_columns=split["test"].column_names)

    args = TrainingArguments(
        output_dir=str(output_dir),
        num_train_epochs=epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        gradient_accumulation_steps=4,
        learning_rate=lr,
        fp16=not torch.cuda.is_bf16_supported(),
        bf16=torch.cuda.is_bf16_supported(),
        logging_steps=10,
        eval_strategy="epoch",
        save_strategy="epoch",
        report_to="none",
        seed=42,
    )

    trainer = Trainer(
        model=model,
        args=args,
        train_dataset=train_tok,
        eval_dataset=eval_tok,
        data_collator=DataCollatorForLanguageModeling(tokenizer=tokenizer, mlm=False),
    )
    trainer.train()
    model.save_pretrained(str(output_dir / "lora_adapter"))
    tokenizer.save_pretrained(str(output_dir / "lora_adapter"))
    mf = write_ollama_modelfile(output_dir)

    meta = {
        "base_model": base_model,
        "quantization": "4-bit NF4 double-quant (QLoRA)",
        "lora_r": lora_r,
        "lora_alpha": lora_alpha,
        "epochs": epochs,
        "lr": lr,
        "dataset": str(dataset_path),
        "train_samples": len(split["train"]),
        "eval_samples": len(split["test"]),
    }
    (output_dir / "training_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Saved LoRA adapter to {output_dir / 'lora_adapter'} and Ollama Modelfile to {mf}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Fine-tune a 1B-3B SLM with QLoRA for PhishGuard Local")
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--epochs", type=int, default=4)
    parser.add_argument("--batch-size", type=int, default=2)
    parser.add_argument("--lora-r", type=int, default=16)
    parser.add_argument("--lora-alpha", type=int, default=32)
    parser.add_argument("--lr", type=float, default=2e-4)
    parser.add_argument("--write-modelfile-only", action="store_true")
    args = parser.parse_args()

    if args.write_modelfile_only:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        mf = write_ollama_modelfile(args.output_dir)
        print(f"Wrote Ollama Modelfile to {mf}")
        return

    train(
        base_model=args.base_model,
        dataset_path=args.dataset,
        output_dir=args.output_dir,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lora_r=args.lora_r,
        lora_alpha=args.lora_alpha,
        lr=args.lr,
    )


if __name__ == "__main__":
    main()
