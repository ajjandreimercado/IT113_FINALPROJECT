"""Model definition ([[ThreatClassifier]]).

Chosen model: **TF-IDF + security features -> logistic regression**, with
**multinomial naive Bayes** trained on the same features as the reported baseline.

Why logistic regression over the alternatives considered:

- It exposes one signed coefficient per feature, so [[Evaluation]] can map weights back
  onto the attack patterns in `reports/VULNERABILITY_ASSESSMENT.md` §3. An uninterpretable
  model breaks that mapping, which is 20 of the 100 rubric points.
- It emits probabilities, so M3 can move the decision threshold and discuss the
  asymmetric cost directly (a false negative is a delivered phish; a false positive is
  blocked legitimate mail) instead of accepting the 0.5 default.
- `class_weight="balanced"` addresses the 19 % positive rate inside the loss rather than
  by resampling, which would duplicate rows across the split.
- **Naive Bayes** (the baseline) is faster and a standard text benchmark, but its
  independence assumption makes its log-probabilities poor evidence about any individual
  indicator, and it has no class weighting.
- **Linear SVM** was considered and not used: comparable accuracy on text, but no
  calibrated probabilities, so the threshold discussion M3 needs would be lost.
- Deep learning is excluded by `[[30_DECISIONS]]` DEC-001/DEC-002 and backlogged as
  TASK-005; its weights are not readable as attack indicators.
"""

from __future__ import annotations

from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, MaxAbsScaler

from src.corpus import SEED
from src.features import INPUT_COLUMNS, normalize, security_matrix


def feature_union(min_df: int = 2) -> ColumnTransformer:
    """TF-IDF over the message text, beside the hand-built security features.

    Both live inside the pipeline so they are fit on training rows only.
    """
    return ColumnTransformer(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    # normalize() replaces addresses, links and numbers, which otherwise
                    # let the model identify the corpus instead of the attack.
                    preprocessor=normalize,
                    strip_accents="unicode",
                    ngram_range=(1, 2),
                    min_df=min_df,
                    sublinear_tf=True,
                    max_features=50_000,
                ),
                "text",
            ),
            (
                "security",
                # Scaled to [0, 1] per column. Without it `len:log_words` spans 0-9.6
                # beside TF-IDF weights bounded by 1, and multinomial naive Bayes - a
                # count model over the summed vector - is swamped by that one column:
                # its phishing recall measured 0.26 unscaled against 0.65 on text
                # alone, which made the baseline comparison a wiring artifact.
                # MaxAbsScaler keeps every value non-negative, which NB requires.
                Pipeline(
                    [
                        ("raw", FunctionTransformer(security_matrix, validate=False)),
                        ("scale", MaxAbsScaler()),
                    ]
                ),
                INPUT_COLUMNS,
            ),
        ]
    )


def security_only() -> ColumnTransformer:
    """The 12 hand-built features alone, with no lexical features at all.

    This variant exists because it cannot leak: there is no vocabulary, so no corpus
    identity or era token can reach the model. Whatever it scores is the honest floor
    for this corpus, and the gap to the full model is the part that depends on the
    message text — some of which is genuine language and some of which is the topical
    narrowness of a 2003 mailing-list benign class.
    """
    return ColumnTransformer(
        [
            (
                "security",
                Pipeline(
                    [
                        ("raw", FunctionTransformer(security_matrix, validate=False)),
                        ("scale", MaxAbsScaler()),
                    ]
                ),
                INPUT_COLUMNS,
            )
        ]
    )


def build(name: str = "logistic_regression", min_df: int = 2) -> Pipeline:
    logistic = LogisticRegression(max_iter=2000, class_weight="balanced", random_state=SEED)
    variants = {
        "logistic_regression": (feature_union(min_df), logistic),
        "naive_bayes": (feature_union(min_df), MultinomialNB()),
        "security_features_only": (security_only(), logistic),
    }
    if name not in variants:
        raise ValueError(f"unknown model {name!r}; expected one of {sorted(variants)}")
    features, classifier = variants[name]
    return Pipeline([("features", features), ("classifier", classifier)])
