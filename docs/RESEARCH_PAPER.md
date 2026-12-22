# Does a small local model help detect phishing?

Paula LAZU   ·   Grade 12   ·   Orizont Lyceum, Republic of Moldova

PhishGuard Local   /   Research paper   /   22 December 2026

## Abstract

The evaluation tested whether an adapted 1.5-billion-parameter model with a URL entropy rule improves phishing detection over a conventional text classifier. On 300 held-out archive messages, TF-IDF and logistic regression scored 92.7% F1. The proposed combination scored 54.5%. Entropy recovered 13 missed attacks and introduced seven additional false alarms. Under the pilot conditions, the simpler classifier was both more accurate and faster. The use of different archives for the two classes limits generalization. Local handling, multilingual sensitivity and a transparent review process remain useful design goals.

## 1. Problem and research question

A routine payroll request and an impersonation attempt can ask for the same action. A rule that flags every payment reference will interrupt legitimate work. A rule that trusts polite messages may miss fraud. Schools also have good reasons to keep the content of correspondence within their own systems.

The first submission reported 96.5% hybrid F1 on synthetic mail. Some sender domains and phrases in the rules also appeared in the generator. Splitting messages into folds did not hide those examples from the rule author. Neutralizing authentication headers addressed one shortcut but left that design problem intact. The original score is retained as development history only.

This revision evaluates a different question. Can a small, locally adapted language model plus a structural signal beat a strong text baseline on mail acquired independently of the project? The earlier target was more than ten percentage points above TF-IDF and more than forty above rules, with edge latency under five milliseconds. These targets were inherited from the initial submission. They are examined as exploratory targets, without claiming prospective registration.

## 2. Background

TF-IDF weights words by how distinctive they are across documents. Logistic regression turns their weighted sum into a binary decision. A language model can use word order and context, but an instruction model does not automatically become a reliable email classifier. QLoRA [1] makes a narrower experiment practical by updating small matrices while keeping a quantized base fixed. Qwen2.5 [2] supplies a multilingual instruction model small enough to run locally.



---



# Design and implementation

## 3. Data separation

The 180 original synthetic messages include 30 legitimate and 30 phishing examples in each of three languages. They remain development material. TF-IDF trained on all 180. QLoRA used a stratified subset of 36 with six per language and class. The subset limits the comparison to these configurations. It does not measure which learning algorithm would win with equal data.

The two external sources were José Nazario’s 2017 phishing mailbox [3] and the 2003 Apache SpamAssassin easy-ham archive [4]. The script verifies each archive against a fixed SHA-256 digest, shuffles candidates with seed 1616 and selects 150 eligible messages per source. It skips oversized messages, empty or very short bodies and mailbox metadata. HTML is parsed without rendering it. Anchor targets are retained as text. No links are visited.

Inputs contain at most 480 body characters, 140 subject characters, two address fields of up to 90 characters each and up to three shortened attachment names. The same normalized record goes to every method. The pipeline removes label and archive fields and sets both authentication controls to pass. The language model prompt omits authentication fields entirely.

A repeated ID or normalized body fails validation. The near-duplicate check replaces numbers and URLs, then compares sets of words. With at least six distinct candidate words, Jaccard overlap of 0.80 or above rejects the candidate. This limits obvious variants but does not guarantee campaign independence. Test membership was checked against the full development pool, including the exact training export.

## 4. Model preparation

The shared conversation format accepts a verdict and one reason code. Codes derive from the original synthetic categories and provide weak supervision. They are not human-verified explanations. Prompt and padding positions carry the ignored label −100. Only the assistant suffix contributes to the causal loss.

One epoch used NF4 double quantization, bfloat16 computation, rank 8, scaling parameter 16, dropout 0.05, batch size 3 and AdamW with learning rate 0.0002. Query and value projections in layers 24–27 contributed 155,648 trainable parameters. The first and final batch losses were 0.706 and 0.421. Different batches make these descriptive training observations, not an accuracy estimate.



---



# Experiment and results

## 5. Decision rules and timing

The rules baseline counts general text, attachment, domain, URL and sender signals. The local hybrid combines structural risk and multilingual word families, with a separate ablation removing TF-IDF. A score of at least 0.50 flags a message. These scores are uncalibrated. The rules approximate a traditional filter and do not run the SpamAssassin engine.

For a URL component, Shannon entropy is H = −Σ pᵢ log₂ pᵢ, where pᵢ is a character’s relative frequency. An alert is added when one URL has host entropy at least 3.55 and path including query entropy at least 4.05 bits per character. Both conditions must hold on that URL. Long legitimate tracking links can also pass the thresholds. The proposed arm uses the model verdict OR this alert. The live scanner additionally preserves the existing hybrid decision.

The trained adapter was merged into an FP16 base, converted using llama.cpp b7620 and quantized to Q4_K_M. Ollama 0.40.25 served both models locally with temperature zero and six inference threads. A development message warmed each model. Requests were timed sequentially on a shared AMD EPYC 9V74 CPU. The combined timings add separately measured feature time to the same model calls. A failed request was resumed with the same manifest. Only completed predictions are timed. Other activity on the host and differing model packaging prevent precise speed comparisons.

## 6. External test results

| Method | Precision | Recall | F1 | 95% F1 interval | Mean ms |
|---|---|---|---|---|---|
| Rules | 95.5% | 42.7% | 59.0% | 50.5%–66.4% | 0.61 |
| TF-IDF | 88.5% | 97.3% | 92.7% | 90.2%–95.5% | 0.11 |
| Hybrid without TF-IDF | 97.4% | 24.7% | 39.4% | 30.3%–48.2% | 0.55 |
| Hybrid | 97.9% | 30.7% | 46.7% | 37.8%–55.5% | 0.65 |
| Base Qwen | 83.1% | 49.3% | 61.9% | 54.5%–69.0% | 1,880.69 |
| Base + entropy | 80.4% | 57.3% | 66.9% | 60.2%–73.1% | 1,881.10 |
| QLoRA | 82.0% | 33.3% | 47.4% | 38.8%–55.4% | 1,626.25 |
| QLoRA + entropy | 77.8% | 42.0% | 54.5% | 46.6%–61.9% | 1,626.73 |

The combined model reached 65.0% accuracy with 63 true positives, 18 false positives, 132 true negatives and 87 false negatives. Its p95 latency was 2,476.40 ms. The TF-IDF baseline reached 92.3% accuracy with 146 true positives, 19 false positives, 131 true negatives and four false negatives. Its p95 was 0.22 ms. No held-out examples were fitted during these comparisons.



---



# Interpreting the errors

## 7. Statistical comparison

F1 equals twice the true positives divided by twice the true positives plus both error counts. A stratified paired bootstrap sampled 150 rows per class with replacement 2,000 times, using the same indices across methods. The estimated F1 difference between adapted Qwen plus entropy and TF-IDF was −38.2 percentage points. Its 95% percentile interval was −46.6 to −30.3 points.

On 118 discordant decisions, the proposed method was correct alone 18 times and TF-IDF was correct alone 100 times. The exact two-sided McNemar p-value was 5.73 × 10⁻¹⁵. This tests disagreement in error rates, not F1. The remaining comparisons are exploratory. Related campaigns can make row-level uncertainty look smaller than it is.

## 8. What each component changed

The original review found identical results when TF-IDF was disabled. With the revised rules, adding TF-IDF to the structural hybrid recovered nine attacks while both versions flagged one legitimate message. The resulting 46.7% F1 still trailed TF-IDF alone. Suppressing alerts too aggressively has a measurable cost.

The entropy rule changed 20 adapted-model decisions. Thirteen were additional correct detections and seven were new errors. Compared with TF-IDF, the combined arm spared only one legitimate message at the cost of 83 more missed attacks. The result argues against using that configuration as an automatic gate.

## 9. Paired language check

The first 12 examples per class meeting an English function-word screen supplied the 24 matched messages. Local Helsinki-NLP OPUS-MT models translated text fragments to Romanian and Russian. URLs and addresses were separated before translation. Language assignment was automatic. The same 24 source labels were reused, so this check adds no independent messages.

TF-IDF F1 was 96.0% on the English subset, 66.7% on Romanian and 69.2% on Russian. Adapted Qwen plus entropy scored 55.6%, 70.0% and 66.7%, respectively. A Russian translation with ID 786b2b5591adade1-ru contained severe repetition and was retained to avoid selective deletion. The small sample, translation errors and truncation preclude a conclusion about native speakers’ mail.



---



# Practical decision and limitations

## 10. Deployment economics

For 40 seats over 36 months, the Irish Microsoft Defender for Office 365 Plan 1 reference [5] costs €2,491.20 before VAT. A €280 device and €120 setup are working assumptions. At an assumed constant 15 W and 20 MDL per euro, Premier Energy’s low-voltage tariff [6] implies €30.09 per year in electricity. Three years total €490.27. The €2,000.93 difference disappears if extra review and maintenance cost more than €55.58 monthly.

These services have different capabilities. There is no measured saving, energy profile or capacity guarantee. A school that already receives equivalent protection under a bundle may avoid no subscription cost at all.

## 11. Limitations and conclusion

TF-IDF performed best in this test. It might exploit the writing style, age or source of the collections. The positive and negative sources differ completely, and easy legitimate mail underrepresents difficult cases. Nothing excludes public examples from pretraining. The adapter used a small synthetic subset. Different conversion paths for the two Qwen variants complicate attribution of the change. The proposed method missed the F1 and latency targets.

The next study should use both classes from the same period and channels, group messages by campaign, independently label native RO/RU/EN samples and match the training budgets. No usability participants have been enrolled. The proposed System Usability Scale study requires prior review. Until then, treat the software as a supervised demonstration.

## 12. Authorship and reproducibility

Paula Lazu is the sole student. Antigravity assisted with the original project. OpenAI Codex implemented this revision, ran the experiments and prepared this paper. Student verification is pending. The repository records the prompts, software versions, data hashes, adapter, error counts and predictions. No private participant data or raw archive mail is distributed.

## References

[1] Dettmers, T. et al. (2023). QLoRA: Efficient Finetuning of Quantized LLMs. NeurIPS 36. arXiv:2305.14314.

[2] Qwen Team (2024). Qwen2.5 Technical Report. arXiv:2412.15115.

[3] Nazario, J. (2017). Phishing corpus, phishing-2017. monkey.org/~jose/phishing/

[4] Apache SpamAssassin (2003). Public corpus, easy_ham. spamassassin.apache.org/old/publiccorpus/

[5] Microsoft Ireland. Defender for Office 365, Plan 1. Annual list price, consulted 22 December 2026.

[6] ANRE Moldova. Decisions 737 and 738 of 25 November 2026. Regulated electricity supply prices.
