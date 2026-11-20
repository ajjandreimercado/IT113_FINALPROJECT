# ThreatClassifier

## Purpose
Own model selection, training, and prediction for phishing detection — the "working AI/ML model" Expected Output.

## Status
`active` — trained and reproducible; held out accuracy 0.9605, F1 0.9000 on the
phishing class. Awaiting independent code review before M2 is marked done.

## Responsibilities
- Algorithm choice and its written justification against at least one considered alternative
- Training procedure, hyperparameters, and fixed seeds
- Model persistence so evaluation and the presentation demo reuse the exact trained artifact
- Prediction interface consumed by [[Evaluation]]

## Dependencies
- [[FeatureEngineering]]
- [[DataPipeline]]

## Runtime References
- `src/model.py` — `build()` for `logistic_regression`, `naive_bayes`, `security_features_only`
- `scripts/train.py` — the single end-to-end command
- `reports/model/metrics.json` — held-out and training metrics for all three variants
- `reports/MODEL_DEVELOPMENT.md` §4 — the model-selection argument

## Invariants
- At least one baseline is trained and reported alongside the chosen model, so "Model Selection" is a justified choice and not a default.
- Training is reproducible from a single command on a clean checkout.
- The model exposes interpretable per-feature influence (coefficients or importances) — an uninterpretable model breaks [[Evaluation]]'s mapping back to attack patterns.
- Hyperparameter tuning, if any, uses validation data carved from training — never the test set.

## Notes
- Per `[[30_DECISIONS]]` DEC-002 this is pure scikit-learn. No LLM call occurs in the detection path.
- Classical linear and tree models are preferred over deep learning here precisely because their weights are readable.

## Future Changes
- Transformer baseline is backlogged (TASK-005), not planned.
- No fitted model is persisted: training takes seconds, so M3 refits from the same seed rather
  than carrying a pickle. If the presentation demo needs a frozen artifact, add joblib then.
