# Usability study protocol

No participants have been tested. No SUS score is available. Automated browser checks are reported separately.

Discuss the plan with the supervising teacher and obtain applicable school and fair review before inviting volunteers. The [ISEF human participants rules](https://www.societyforscience.org/isef/international-rules/human-participants/) cover prototype testing and surveys. Keep any approval and consent records outside Git. Start with adults, do not collect student mail and do not recruit minors without the required approvals and permissions.

## Session script

Invite 10 adult volunteers for individual sessions with the same build and fictional examples. Explain that participation is voluntary and stopping has no penalty. Ask participants to avoid revealing personal information. Record elapsed seconds, independent task completion, assistance and errors with a random study code. Do not record names, email addresses, screenshots of inboxes or audio.

1. Load the same fictional message in the scanner and explain which signal caused concern. Success requires identifying a specific cue.
2. Locate the flagged message in the review queue and record a decision. Success requires distinguishing the local review record from an IMAP operation.
3. Complete one quiz item and explain the feedback. Record whether the person could find the next item.
4. After all tasks, administer [Brooke's standard ten-item SUS questionnaire](https://www.asarif.com/notes/scales/System_Usability_Scale.pdf) without coaching. Use the original order and report the survey language.

Keep the header below in private/sus.csv followed by one row per complete survey. The file is ignored by Git. Record incomplete responses separately and report the count. Do not impute missing items.

```csv
q1,q2,q3,q4,q5,q6,q7,q8,q9,q10
```

Run `python3 -m benchmarks.sus private/sus.csv`. Each answer must be an integer from 1 to 5. Odd positions contribute the answer minus one, even positions contribute five minus the answer. Multiply the sum by 2.5. Report the sample size, mean, median and sample standard deviation on a 0–100 scale. SUS is a usability score, not detection accuracy. Pair it with completion rates, median task times, observed problems and a dated change made in response. Publish only aggregates.
