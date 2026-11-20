# Evaluation

## Purpose
Measure model performance with security-appropriate metrics and translate the numbers into security findings.

## Status
`stable` for M3 — metrics, stability, error analysis and the importance mapping are
built, reviewed and corrected. Reopens only if M5 needs a figure this does not produce.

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
- `src/evaluation.py` — `confusion()`, `metrics_at()`, `cost_optimal_threshold()`, `summarize()`
- `scripts/evaluate.py` — the single end-to-end command
- `reports/EVALUATION.md` — the write-up
- `reports/model/evaluation.json`, `errors.md`, `confusion_matrix.png`, `threshold_curve.png`
- `tests/test_evaluation.py`, `tests/test_evaluation_figures.py`

## Notes
- A suspiciously high score (>0.99) is a leakage signal, not a success. Investigate [[FeatureEngineering]] before celebrating.
- Coefficient rank against measured prevalence lift is a **consistency** check, not independent
  evidence: both inputs come from the same corpus through the same regexes, so rank agreement is
  close to a mathematical consequence. Spearman rho 0.912 (exact permutation p 0.0014, n 9) in
  the 2026-11-20 run. Its value is as a regression check - a collapse would mean the model had
  stopped tracking the assessment's findings.
- A coefficient is not an effect size when the feature blocks are scaled differently. Report mean
  |coefficient x value| alongside: `len:log_words` moves the logit by 2.33 on average, more than
  all 50,000 lexical terms combined (1.86).

## Future Changes
- The four false-negative modes in `reports/EVALUATION.md` §5 are the concrete gaps:
  non-English phishing, phishing written as ordinary correspondence, authority *titles*
  the lexicon misses ("IT Manager"), and lures carrying only a weak-lift pattern.
- Homoglyph obfuscation is already in the vocabulary unnamed; a `has_homoglyph` feature
  would turn it into a finding ([[FeatureEngineering]]).
