# Authorship, AI assistance and evidence

Paula Lazu, Grade 12, Orizont Lyceum, is the sole student. Solo participation was reported as approved by the teacher. The role covers engineering, research, interface, evaluation and presentation. The scope of a role does not establish who produced a particular file.

## Provenance

The first public commit, 836add1, is attributed to Andreea Lazu. That Git attribution is preserved. The initial logbook describes two roles without reliable individual attribution. There is no second student credited in this revision. The revision commits identify the automated contributor. A push under Paula's login records the publishing account and does not transfer authorship of earlier work.

| Tool | User input or exact runtime prompt location | Contribution |
|---|---|---|
| Google Antigravity | “make project 16” | Initial development assistance reported by the user. The precise model and file-by-file breakdown were not supplied. |
| OpenAI ChatGPT / Codex | “implement the teacher's feedback below and tell me how to push the changes on this github repository” followed by the repository link, account instructions and the teacher's full Submission #1 evaluation | Implemented this revision, designed and executed the archive evaluation, trained and quantized the pilot, ran automated checks and prepared the documents, charts and Git instructions. The student guide was provided as context. |
| Qwen2.5 1.5B Instruct via Ollama | Exact system message, user-field formatting and output constraints in backend/slm.py. All 180 development conversations are in data/phishguard_qlora_train.jsonl. Test prompts can be reconstructed locally using benchmarks/prepare.py. | Base and adapted classification, with a categorical reason. No human-written confidence scores are inferred. |
| Helsinki-NLP OPUS-MT en-ro and en-ru | Subject and body fragments from the matched archive subset, with URLs and addresses separated. No instruction prompt. Revisions and decoding settings in benchmarks/languages.py. | Machine translations used only for a sensitivity analysis. |

The original teacher feedback and account-specific chat are kept out of the public source tree. Supply the original conversation privately if the teacher needs the full wording. No further AI prompt history was provided.

## Verification responsibilities

Automated tests, experiment exports and file checks are documented in the logbook. Human verification by Paula has not been certified. Before submission, replay a scan and a review, verify an apparent false positive and a miss locally, recompute one confusion matrix and one cost row, check the source links, compare both translations with the English text and explain the assistant-only loss mask. Record actual checks, findings, corrections and commit IDs in the dated log. Do not sign off on work that has not been reviewed.

## Data and licensing

- The original project declares MIT for code and CC BY 4.0 for its synthetic data. The synthetic corpus uses brand names and URLs. Treat examples as inert text.
- [José Nazario's phishing corpus](https://monkey.org/~jose/phishing/README.txt), phishing-2017, is CC BY 4.0. Sampling, text extraction, shortening, deduplication and translation modify the source. [Apache SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/readme.html), 20030228_easy_ham, is used for research. Original senders retain rights to messages. No right to redistribute their text is assumed. No source messages or translated text are committed.
- [Qwen2.5-1.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct), [OPUS-MT en-ro](https://huggingface.co/Helsinki-NLP/opus-mt-en-ro) and [OPUS-MT en-ru](https://huggingface.co/Helsinki-NLP/opus-mt-en-ru) carry Apache 2.0 licenses. The adapter and delta modify Qwen. See pilot/LICENSE and pilot/NOTICE.txt. Research dependencies retain their own licenses.
- The scanner uses loopback. IMAP and webmail use their own servers. Use a local model with cloud disabled. Initial software and public dataset acquisition require internet access. Never use a personal mailbox for a public demonstration.
- The SQLite log retains sender domains, a partially masked subject, decisions and reason codes. Free text may still identify people. The browser popup disables persistence. Use synthetic data and delete private research files under the school's retention policy. Keep the database, mail archives, credentials and participant records outside Git. No legal compliance certification or production security claim is made.
