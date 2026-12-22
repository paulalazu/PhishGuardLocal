# Research plan

Paula LAZU   ·   Grade 12   ·   Orizont Lyceum, Republic of Moldova

Project 16   /   Information Technology   /   22 December 2026

## 1. Decision and scope

Should a school evaluate an on-device small language model as a first-pass filter or retain a simpler text classifier? The primary outcome is phishing F1. Recall matters because an undetected request can reach a user. Precision matters because each alert needs attention.

This plan records the completed pilot design and defines a separate confirmatory study. It was written during revision, after the initial synthetic experiment, and has no prospective registration.

## 2. Hypothesis and comparisons

The original target is a gain greater than ten F1 percentage points over TF-IDF. The primary contrast is the adapted model plus URL entropy minus TF-IDF. Reject the performance claim if the 95% paired interval fails to clear the ten-point target. Report negative and inconclusive results.

Compare the same messages using general rules, TF-IDF, the structural hybrid with and without TF-IDF, base Qwen and adapted Qwen. Test each language model with and without the same entropy rule. The dashboard’s combined review policy is a separate product behavior.

## 3. Pilot inputs and controls

Use the 180 synthetic examples only for development. Select six examples per class and language using seed 42 for the CPU training pilot. Adapt the final four attention layers for one epoch. Preserve training IDs, configuration, adapter and model hashes. No test data may change the prompt or weights.

Sample 150 phishing messages and 150 legitimate messages from the identified archives. Use seed 1616, normalized duplicate checks and at most 480 body characters. Strip source labels, neutralize authentication results, and withhold the public test set from all training. Stop on incomplete predictions. Retain failures in the experiment notes.

## 4. Analysis

Compute precision, recall, F1, accuracy and confusion counts. Bootstrap within class 2,000 times with the same draws across methods. Use exact two-sided McNemar testing on paired errors for the primary comparison. Report mean and nearest-rank p95 latency separately from classification quality. Treat the translation check as descriptive and keep related versions together.



---



# Confirmatory study

## 5. Independent language evidence

The pilot archives differ in age and source. Assemble a new, sealed challenge of at least 300 independently sourced messages, targeting 50 phishing and 50 legitimate examples per language. Obtain permission for any real correspondence. If this is infeasible, commission independent fictional examples and label their origin explicitly.

Use unrelated native writers or authorized curators who have not seen the rules. Include both classes from each channel and period. Group by thread, campaign, sender and template. Keep each group within a single split. Obtain two independent labels, record disagreements and adjudicate before scoring. Reject overlap with development mail and all exploratory tests.

## 6. Reproducibility and resources

Freeze the input manifest, executable revision, model digests, thresholds and scoring script before opening labels. Build both base and tuned models with the same conversion software. Repeat training across three fixed seeds. On the target laptop, run arms separately with randomized order, warm-up and retained error counts. Log CPU, RAM, average power, idle draw and end-to-end latency. Use campaign-level resampling when several messages come from one campaign.

## 7. Usability and privacy

Discuss the protocol with the supervising teacher and obtain any required ethics or fair approval before recruitment. Invite ten adult volunteers. Use only fictional messages. Observe whether they can interpret an alert, review it and complete a quiz. Administer the standard ten-item System Usability Scale. Report participant count, task completion, time, score distribution and limitations. Participation must be voluntary.

Keep names and permission records outside Git. Do not open links or attachments. Store only de-identified task records, restrict access and delete them under the approved retention plan. Stop testing if private content appears or the application reaches an unintended network endpoint.

## 8. Milestones and outputs

Week 1 covers approvals, protocol review and data permissions. Weeks 2 and 3 cover independent collection, labeling and split checks. Week 4 covers frozen inference and error analysis. Run usability sessions only after clearance. At each weekly review, log actual dates, decisions, anomalies and commit IDs. Update the paper and display only when evidence exists.

Sources and software revisions appear in the paper, pilot manifest and repository disclosure.
