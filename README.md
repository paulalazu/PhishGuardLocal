# PhishGuard Local

**Paula Lazu · Grade 12 · Orizont Lyceum · Project 16**

PhishGuard Local is a supervised phishing detector for a school or small business. The Python service, SQLite review log and dashboard run locally. The browser extension reads a message on request. Ollama inference is optional. A clean result never guarantees a message is safe.

[Research paper](docs/RESEARCH_PAPER.pdf) · [Two-page abstract](docs/ABSTRACT_ANEXA2.pdf) · [Visual annex](docs/VISUAL_ANNEX.pdf) · [Research plan](docs/RESEARCH_PLAN.pdf) · [A0 poster](docs/POSTER_A0.pdf) · [Logbook](docs/LAB_LOGBOOK_ANEXA3.md) · [AI disclosure](docs/RESPONSIBLE_AI_AND_COMPLIANCE.md)

## Run the demonstration

Run these commands from the repository root with Python 3.10 or later. The demonstration and result verification need no third-party packages.

```sh
python3 -m unittest discover -s tests -v
python3 -m benchmarks.verify
python3 -m backend.imap_gateway --demo
python3 -m backend.server
```

Open [the dashboard](http://127.0.0.1:8765). Select a synthetic sample, inspect the reasons, review the local record and try the training quiz. The IMAP dry run adds synthetic entries to the local audit store. The dashboard's review buttons update that record only. Stop the server with Control-C.

For Chrome or Edge use the extensions page, enable developer mode and load the unpacked browser_extension folder. Open one test message, expand its details and choose Read message. Check the sender, Reply-To, filenames and text before scanning. Visible selectors vary by webmail version. Manual input remains available. The extension requests no persistence.

The service binds to 127.0.0.1. The IMAP and webmail clients still use their own servers. Keep live credentials and personal mail out of the demo. A live IMAP run may move a message. Use a disposable test account with an existing quarantine folder and verify each copy before enabling any wider pilot. Without UIDPLUS the gateway leaves the original intact. A failed move may leave a copy for manual inspection.

## What the external test showed

![Phishing F1 and 95% bootstrap intervals](docs/figures/benchmark_metrics.svg)

On 300 external emails, TF-IDF led the eight comparisons. The combined model missed 83 more attacks than TF-IDF while avoiding one false alarm. The original synthetic experiment was compromised by rule overlap and has been retired as a performance claim.

| Method | F1 | Phishing caught out of 150 | Legitimate mail flagged out of 150 |
|---|---:|---:|---:|
| General rules | 59.0% | 64 | 3 |
| TF-IDF and logistic regression | 92.7% | 146 | 19 |
| Hybrid without TF-IDF | 39.4% | 37 | 1 |
| Hybrid | 46.7% | 46 | 1 |
| Base Qwen2.5 1.5B | 61.9% | 74 | 15 |
| Base Qwen plus entropy | 66.9% | 86 | 21 |
| QLoRA pilot | 47.4% | 50 | 11 |
| QLoRA pilot plus entropy | 54.5% | 63 | 18 |

The 150 phishing messages are from [José Nazario's 2017 archive](https://monkey.org/~jose/phishing/) and 150 legitimate messages from [Apache SpamAssassin easy ham](https://spamassassin.apache.org/old/publiccorpus/). Collection and age differ by class. High TF-IDF results may partly reflect those differences. The [paired translation check](docs/figures/language_breakdown.svg) uses 24 matched messages. It does not establish accuracy in native Romanian or Russian mail.

The 180 synthetic messages remain development data. TF-IDF used all 180. QLoRA used 36 in a small CPU run. Both models used Q4_K_M for inference. The isolated SLM plus entropy arms flag either a positive model result or one URL with host entropy at least 3.55 and path entropy at least 4.05. The interactive SLM option adds this flag to the hybrid's alerts. An unavailable model is reported in the interface and never substituted in a benchmark.

## Reproduce the experiment

The [pilot guide](pilot/README.md) covers restoring the measured model, using the included adapter and training from scratch. Enable local-only mode on the Ollama server with OLLAMA_NO_CLOUD=1. Install models before disconnecting. Use the Python 3.12 research environment described in the guide for dataset reconstruction. The optional download below obtains the two public archives, which may contain personal data and unsafe links. Keep them in private/ and do not open or follow their contents.

```sh
python3 -m benchmarks.prepare --download
python3 -m benchmarks.run_benchmark --baselines-only
python3 -m benchmarks.run_benchmark
```

The last command combines new local baseline measurements with the committed Ollama predictions after verifying the test digest. To collect new measurements with Ollama running and both local models installed, run the following commands. A failed call stops the run. Rerunning the same command resumes a compatible partial file.

```sh
python3 -m backend.eval_ollama --model qwen2.5:1.5b
python3 -m backend.eval_ollama --model phishguard-pilot --training-meta pilot/training_meta.json --output private/tuned.json
python3 -m benchmarks.run_benchmark --runs private
```

For the paired check, install the research dependencies and download the two pinned translation models. The language script runs inference locally. The matched English results come from the original test.

```sh
python3 -m benchmarks.languages
for lang in ro ru; do
  python3 -m backend.eval_ollama --test private/$lang.jsonl --output private/base-$lang.json
  python3 -m backend.eval_ollama --model phishguard-pilot --training-meta pilot/training_meta.json --test private/$lang.jsonl --output private/tuned-$lang.json
done
python3 -m benchmarks.run_benchmark --runs private --languages
```

Outputs default to private/report to preserve the published snapshot. The original [results](benchmarks/results.json), [predictions](benchmarks/predictions.csv) and [individual model runs](benchmarks/runs/) contain identifiers and decisions without message text. The dashboard reads the published results. Run `python3 -m benchmarks.figures` to redraw the five quantitative charts. The architecture diagram is maintained separately.

## Limitations and ownership

The teacher approved solo participation as reported by the project contact. Antigravity assisted with the original project. OpenAI Codex implemented this revision and generated the experimental and written materials. The existing Git history is preserved. Student review is pending. [Pilot design](docs/PILOT.md) and [economic assumptions](docs/ECONOMIC_ROI_ANALYSIS.md) are separate from measured classification results.

The original repository declares the code MIT and its synthetic data CC BY 4.0. See [sources and licenses](docs/RESPONSIBLE_AI_AND_COMPLIANCE.md) for third-party terms.
