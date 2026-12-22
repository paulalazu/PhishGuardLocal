# PhishGuard Local

# Local language models and URL entropy for phishing detection

Thematic category III. Information Technology

Paula LAZU   ·   Grade 12   ·   Orizont Lyceum, Republic of Moldova

## 1. Aim and scientific hypothesis

A school employee who receives an unexpected request for payment must decide whether to trust it. Forwarding the message to an external analysis service may expose private correspondence.

This project asks whether a small model can recognize phishing locally and improve on a text classifier. The original target was a gain of more than ten percentage points in phishing F1 over term frequency–inverse document frequency (TF-IDF). This study tests the target with a quantized model adapted by QLoRA [1] and an additional URL entropy rule. F1 is the harmonic mean of precision and recall.

## 2. Scientific value and economic applicability

A filter can avoid most false alarms simply by missing attacks. Counting both types of error shows the workload and the risk that a single accuracy figure can hide. A second comparison measures what changes when the only added signal is the character distribution of a link.

For 40 users, a published annual-plan price of €1.73 per user per month [5] implies €2,491.20 over three years. A hypothetical local installation costs €280 for hardware and €120 for setup. Continuous use at an assumed 15 W requires 131.4 kWh per year. At 4.58 MDL per kWh [6] and an assumed 20 MDL per euro, electricity costs €30.09 per year.

The resulting €490.27 local budget is 80.3% lower. The €2,000.93 difference excludes taxes, maintenance and review time. It assumes a license purchase could be avoided. The prototype offers fewer protections than the commercial service.

## 3. Methodology, architecture and equipment

A Python service accepts text on the local computer. The dashboard shows warning signals and supports human review. The browser extension reads a selected message on request. Local Ollama runs Qwen2.5 1.5B [2]. No public test mail was sent to a hosted classifier.

The original 180 synthetic messages were reserved for development. TF-IDF used all 180. A CPU pilot trained 155,648 adapter parameters on 36 examples, six per language and class, across Romanian, Russian and English. Only assistant answers contributed to loss. The merged model was quantized to Q4_K_M for inference.



---



## 4. Experimental data and analysis

The external test paired 150 messages from Nazario’s phishing archive [3] with 150 legitimate messages from Apache SpamAssassin [4]. The same cleaned messages went to each method. The pipeline checked identifiers, normalized bodies and word overlap, removed source labels from inputs and set SPF and DMARC to pass in both classes. This prevents artificial header differences from giving away the answer.

The proposed classifier flags a message if the adapted model predicts phishing or one URL has both high host entropy and high path entropy. The thresholds are 3.55 and 4.05 bits per character, respectively. The separate visual annex reports the comparisons and error counts.

TF-IDF achieved 92.7% F1 with 146 detections, four misses and 19 false alarms. Rules scored 59.0% and the base model scored 61.9%. The adapted model alone scored 47.4%. Adding entropy found 13 more attacks but also flagged seven more legitimate messages.

The combined method detected 63 of 150 phishing messages, missed 87 and incorrectly flagged 18 of 150 legitimate messages. Precision was 77.8%, recall 42.0%, accuracy 65.0% and F1 54.5%. Its mean latency was 1,626.73 ms per message on a shared CPU, compared with 0.11 ms for TF-IDF.

Across 2,000 paired bootstrap samples, the 95% interval for the F1 difference was −46.6 to −30.3 percentage points. Archive source and collection period differ by class. Machine translations of 24 matched messages check language sensitivity but cannot establish performance on native school correspondence.

## 5. Conclusions

• The proposed classifier fell 38.2 percentage points behind TF-IDF. The experiment did not support the hypothesis.

• Link entropy recovered some missed attacks. The extra false alarms make the cost of manual review an important deployment variable.

• The prototype supports a supervised demonstration. Independent local messages and an approved usability study are needed before considering a school pilot.

## 6. Bibliography

[1] Dettmers, T. et al. (2023). QLoRA: Efficient Finetuning of Quantized LLMs. NeurIPS 36. arXiv:2305.14314.

[2] Qwen Team (2024). Qwen2.5 Technical Report. arXiv:2412.15115.

[3] Nazario, J. (2017). Phishing corpus, phishing-2017. monkey.org/~jose/phishing/

[4] Apache SpamAssassin (2003). Public corpus, easy_ham. spamassassin.apache.org/old/publiccorpus/

[5] Microsoft Ireland. Defender for Office 365, Plan 1. Annual list price, consulted 22 December 2026.

[6] ANRE Moldova. Decisions 737 and 738 of 25 November 2026. Regulated electricity supply prices.
