# Qwen2.5 1.5B pilot

The adapter in lora_adapter was trained on 22 December 2026. The full base weights are available from [Qwen](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct/tree/989aa7980e4cf806f80c7fef2b1adb7bc71aa306). training_meta.json contains the 36 selected IDs, development JSONL digest, all 12 batch losses and adapter checksum. An experiment with one epoch on a subset cannot settle the value of longer fine-tuning.

The reference GGUF is 986,048,000 bytes. Its SHA-256 is `49c640f9891030a8c040d13343c1ecbf965f660f60eb7f0da242c433f8df5e61`. Do not commit GGUF weights, mail archives or an extracted companion archive.

## Load the measured build on a Mac

With Ollama running, leave the optional companion ZIP intact. The reconstruction reads the exact installed model blob and creates a new file under models. It checks both digests without changing the original weights.

```sh
ollama pull qwen2.5:1.5b
python3 -m backend.restore_pilot ~/Downloads/PhishGuard-Pilot.zip
ollama create phishguard-pilot -f models/phishguard-slm-qlora/Modelfile
PHISHGUARD_OLLAMA_MODEL=phishguard-pilot python3 -m backend.server
```

Select the local Ollama checkbox on the scanner. The interactive scanner combines hybrid alerts and the model review rule. The isolated model comparisons in the paper use the experiment runner.

## Train or rebuild without the companion

From the repository root, create an isolated Python 3.12 environment. For the CPU experiment use a Linux x86-64 host with BF16 support. The recorded environment used torch 2.9.1+cpu. The GPU path is available but was not benchmarked. The first downloads need internet access. Do not train on archive messages.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-research.txt
python data/generate_dataset.py
python -m backend.train_qlora --cpu --per-cell 6 --last-layers 4 --batch-size 3
```

To use the supplied adapter without training, skip the last command and copy pilot/lora_adapter and pilot/training_meta.json to a fresh models/phishguard-slm-qlora folder. Run the merge below. An optional larger experiment on CUDA can omit --cpu and use --per-cell 30. Choose a separate output directory for it.

Use [llama.cpp b7620](https://github.com/ggml-org/llama.cpp/releases/tag/b7620) with its conversion script and matching llama-quantize binary. These commands assume a checkout in ../llama.cpp, a built binary under build/bin and an active research environment.

```sh
d=models/phishguard-slm-qlora
python -m backend.train_qlora --merge
python ../llama.cpp/convert_hf_to_gguf.py "$d/merged" --outtype f16 --outfile "$d/temp.gguf"
../llama.cpp/build/bin/llama-quantize "$d/temp.gguf" "$d/phishguard-slm-q4_k_m.gguf" Q4_K_M 3
ollama create phishguard-pilot -f "$d/Modelfile"
```

The official base uses Ollama's packaged Q4_K_M weights. The pilot was merged with an FP16 copy of the pinned upstream model and converted separately. Differences may include packaging, chat-template and conversion effects. The two files are not a perfectly isolated adapter intervention. Rebuild an untuned control with the same toolchain before attributing small differences to the adapter.
