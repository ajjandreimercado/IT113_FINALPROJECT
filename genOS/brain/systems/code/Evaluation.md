# Evaluation

## Purpose
Measure model performance with security-appropriate metrics and translate the numbers into security findings.

## Status
`unstarted`

## Responsibilities
- Metric computation: accuracy, precision, recall, F1, confusion matrix on held-out data
- Stability check via cross-validation or equivalent
- Error analysis over inspected false negatives and false positives
- Feature-importance readout mapped to the attack patterns in [[VulnerabilityAssessment]]
- Honest strengths, limitations, and real-world applicability discussion

## Dependencies
- [[ThreatClassifier]]
- [[DataPipeline]]

## Invariants
- Metrics are reported on the held-out split only, never on training data.
- Error costs are framed asymmetrically: a false negative is a delivered phish, a false positive is blocked legitimate mail. Accuracy alone is never the headline on imbalanced data.
- Every number in the report comes from a committed run. No metric is ever estimated, rounded from memory, or written before the run that produces it.
- Limitations are stated even when unflattering — dataset age, domain shift, adversarial evasion.

## Runtime References
- _TBD_

## Notes
- A suspiciously high score (>0.99) is a leakage signal, not a success. Investigate [[FeatureEngineering]] before celebrating.

## Future Changes
- _TBD_
