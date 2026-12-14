## Final test results

Locked test set of 38 messages, run once. Model: `llama3.1:8b`.

| | Rules and links only | Whole app |
|---|---|---|
| Scams flagged | 22 of 22 | 22 of 22 |
| Scams called likely scam | 20 of 22 | 22 of 22 |
| Legitimate messages flagged | 0 of 14 | 1 of 14 |
| Legitimate messages called likely scam | 0 of 14 | 0 of 14 |
| Messages labelled suspicious that were flagged | 1 of 2 | 2 of 2 |
| Precision | 100% | 96% |
| Recall | 96% | 100% |
| F1 | 98% | 98% |

**Read these with care.** The test messages are synthetic, drafted by Claude, the AI tool that also helped write the rules. None is a real message, and the set is small. Expect worse results on real ones.
