# FeatureEngineering

## Purpose
Turn cleaned messages into features that are both predictive and *explainable as attack indicators*, so that model weights can be read back as security findings.

## Status
`unstarted`

## Responsibilities
- Text vectorization strategy and its parameters (tokenization, n-gram range, vocabulary limits, stopword policy)
- Explicitly security-motivated features: URL presence and count, display-text/href domain mismatch, urgency and authority lexicon, credential-request cues, attachment lures, brand impersonation markers
- Feature naming that survives into interpretation — a feature nobody can name cannot become a finding

## Dependencies
- [[DataPipeline]]

## Runtime References
- _TBD_

## Invariants
- Every engineered feature has a written **security** rationale, not only a statistical one (rubric B "Feature Engineering").
- Vectorizers are fit on training data only, then applied to test data.
- No feature may encode the label or a proxy for it (e.g. dataset-of-origin markers, corpus-specific headers).
- Feature names are human-readable, because [[Evaluation]] maps importances back to the [[VulnerabilityAssessment]] attack patterns.

## Notes
- Corpus-specific artifacts are the main leakage risk here: if the phishing and benign halves come from different sources, header or formatting quirks can make the model trivially accurate for the wrong reason. Check for this explicitly.

## Future Changes
- _TBD_
