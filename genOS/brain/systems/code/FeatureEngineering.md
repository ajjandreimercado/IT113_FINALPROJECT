# FeatureEngineering

## Purpose
Turn cleaned messages into features that are both predictive and *explainable as attack indicators*, so that model weights can be read back as security findings.

## Status
`stable` for M2 — 12 security features, each with a written security rationale and
its measured lift; the block is scaled so no single column dominates a count model.
Text normalization against corpus-identity leakage is in place (`[[30_DECISIONS]]` DEC-007).

## Responsibilities
- Text vectorization strategy and its parameters (tokenization, n-gram range, vocabulary limits, stopword policy)
- Explicitly security-motivated features: URL presence and count, display-text/href domain mismatch, urgency and authority lexicon, credential-request cues, attachment lures, brand impersonation markers
- Feature naming that survives into interpretation — a feature nobody can name cannot become a finding

## Dependencies
- [[DataPipeline]]

## Runtime References
- `src/patterns.py` — the nine attack-pattern expressions, shared with `scripts/probe.py`
- `src/features.py` — `security_matrix()`, `rationales()`, `normalize()`
- `src/model.py` — `feature_union()` places TF-IDF and the feature block inside the pipeline
- `tests/test_model.py` — feature contracts, normalization, leakage checks
- `reports/MODEL_DEVELOPMENT.md` §2–§3 — the written rationale per feature

## Invariants
- Every engineered feature has a written **security** rationale, not only a statistical one (rubric B "Feature Engineering").
- Vectorizers are fit on training data only, then applied to test data.
- No feature may encode the label or a proxy for it (e.g. dataset-of-origin markers, corpus-specific headers).
- Feature names are human-readable, because [[Evaluation]] maps importances back to the [[VulnerabilityAssessment]] attack patterns.

## Notes
- Corpus-specific artifacts are the main leakage risk here: if the phishing and benign halves come from different sources, header or formatting quirks can make the model trivially accurate for the wrong reason. Check for this explicitly.

## Future Changes
- Attachment-derived features are impossible from `corpus.csv` (the loader drops attachment
  parts). If M3 wants them, they must be extracted during parsing, as `link_text_mismatch` was.
- The remaining mailing-list register (`list`, `linux`, `wrote`) is topical domain shift, not
  fixable by normalization. Only a benign class from the phishing class's population would fix it.
