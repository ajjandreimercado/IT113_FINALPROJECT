# Model Development — Feature Engineering & Classifier

**Project:** AI/ML-Based Vulnerability Assessment and Threat Analysis System (IT113)
**Milestone:** M2 · **Date:** 2026-11-20
**Reproduce:** `python -m scripts.train` · **Evidence:** `reports/model/metrics.json`

Full evaluation — confusion matrix, cross-validation, error analysis and the mapping of
weights back onto attack patterns — is M3. This document covers what was built, why, and
what the honest held-out numbers are.

---

## 1. Pipeline

```
data/raw/  →  src/corpus.py       parse, normalize labels, deduplicate   (M1)
           →  corpus.split()      stratified 80/20, seed 42
           →  ColumnTransformer   TF-IDF(text) ‖ 12 security features
           →  LogisticRegression(class_weight="balanced")
```

The split is **stratified** because the positive class is 19.02 % of the corpus: an
unstratified split can hand the test set a materially different base rate and make metrics
incomparable between runs. It is produced once in `src/corpus.py` and reused by every
consumer, and both the vectorizer and the feature block live *inside* the pipeline, so
they are fit on training rows only. `scripts/train.py` asserts the two splits share no
`message_id`.

- Train: 1,619 messages (308 phishing) · Test: 405 messages (77 phishing)
- Features: 50,000 lexical (TF-IDF, word 1–2 grams, `min_df=2`, sublinear) + 12 security

## 2. Security features, and why each one is there

`[[FeatureEngineering]]` requires a **security** rationale per feature, not a statistical
one. Nine features are the attack patterns measured in `VULNERABILITY_ASSESSMENT.md`,
reused from the same expressions the report defends (`src/patterns.py`), so the model and
the assessment cannot drift apart. Three are structural. Each carries its measured lift.

| Feature | Lift | Why it is a security indicator |
|---|---|---|
| `pattern:file_share_lure` | 138.4 | Imitates a collaboration notification the reader clicks daily |
| `pattern:credential_harvesting` | 76.6 | Asks for a secret while posing as account maintenance |
| `pattern:invoice_payment_fraud` | 39.7 | Finance staff are expected to open invoices from strangers |
| `pattern:authority_impersonation` | 11.4 | Institutional role substitutes for identity verification |
| `pattern:urgency_deadline_pressure` | 6.4 | Time pressure suppresses verification |
| `link:recipient_in_url` | 4.8 | Victim's address in the query string pre-fills a personalised fake login |
| `link:text_host_mismatch` | 3.1 | Anchor text shows one host, the href points at another |
| `pattern:lookalike_or_opaque_link` | 2.0 | IP literals and `secure-`/`login` hosts |
| `pattern:brand_impersonation` | 1.8 | Borrowed brand trust (weak here — see assessment §4) |
| `pattern:delivery_pretext` | 1.2 | Package/delivery lure (weak here) |
| `pattern:callback_lure_phone_number` | 1.2 | Moves the victim to a voice channel (weak here) |
| `len:log_words` | — | A phishing message carries no thread history or signature block; median 84 words against 188 |

The four weak features (lift under 2) are kept so the model can use them in combination,
not because they discriminate alone; the assessment publishes them as rejected
*individually*.

**Two candidates were measured and rejected rather than added:** URL count (median 2 in
both classes; 3-or-more links in 38.2 % of phishing against 33.6 % of legitimate) and
distinct link hosts (median 1 against 2). Neither separates the classes.

**One named deliverable could not be built as specified.** Display-text/href domain
mismatch is listed under `[[FeatureEngineering]]`, and it exists — but only while the HTML
is still intact. The loader flattens HTML, so it is computed during parsing in
`src/corpus.py` and carried as the `link_text_mismatch` column rather than derived later.
Attachment-based features cannot be built at all from `corpus.csv`, because the loader
discards attachment parts; attachment evidence stays in the assessment (§3F) as a finding
for `[[MitigationStrategy]]`.

## 3. Leakage: what the first model actually learned

The first trained model scored **98.27 % accuracy, F1 0.954** on held-out data. Inspecting
its coefficients — which `[[FeatureEngineering]]` requires explicitly, because the two
classes come from different sources — showed the strongest weights were not phishing at
all:

| Learned weight | What it really is |
|---|---|
| `monkey` +2.58, `monkey org` +2.46, `jose` +2.21, `jose monkey` +2.06 | The phishing recipient's own name and domain. The benign class is addressed to other people |
| `https` +2.56 against `http` −1.46 | 2024 uses HTTPS; 2003 used HTTP |
| `2024` +1.99 | The literal year |
| `png` +1.54 | Tracking-pixel filenames appended by our own HTML flattening |
| `mailman`, `listinfo`, `xent`, `linux ie`, `fork` (negative) | Hostnames and names of the specific 2003 mailing lists that make up the benign class |

All of these separate the two *sources* perfectly and say nothing about phishing — exactly
the "dataset-of-origin marker" the system's invariants forbid.

`src/features.py::normalize` now runs before vectorization and removes, in order:

1. **Quoted RFC822 header lines** (`From:`, `Date:`, `X-Mailer:` …) — genuine forwarded
   content, but present in 86 legitimate messages and **zero** phishing ones.
2. **Email addresses** → `emailaddr`.
3. **URLs** → `urltoken` (so "a link is here" survives as a token while *which* link does
   not; link structure stays available through the security features, which read the
   unnormalized text).
4. **Recipient identity** (`monkey`, `monkey.org`, `jose`, `nazario`) → **deleted, not
   tokenised.** A placeholder was tried first and immediately became the model's single
   strongest weight (+2.42): only phishing names this recipient at all, so the
   placeholder's mere presence was still the marker.
5. **Numbers** → `numtoken`.

Cost of removing the leakage: **accuracy 98.27 % → 96.05 %, F1 0.954 → 0.900.** That gap
is the part of the original score that came from identifying the corpus.

After normalization the ten strongest weights toward phishing are the five high-lift
attack patterns, the phishing register (`your`, `account`, `email`, `please`), link
structure (`urltoken urltoken`, `urltoken emailaddr`) and `link:recipient_in_url`.

**What remains and is disclosed, not fixed.** The strongest weights toward *legitimate*
are `list`, `mailing list`, `users`, `linux`, `wrote` — the register of 2003 technical
mailing lists. That is topical domain shift between the two sources and cannot be removed
by normalization; it needs a benign class drawn from the same population as the phishing
class, which no public corpus offers. `de` also appears as a phishing weight because the
phishing class contains Spanish-language messages and the benign class does not.

## 4. Model selection

| Model | Features | Accuracy | Precision (phish) | Recall (phish) | F1 (phish) |
|---|---|---|---|---|---|
| **Logistic regression** (chosen) | TF-IDF + security | **0.9605** | 0.8675 | **0.9351** | **0.9000** |
| Multinomial naive Bayes | TF-IDF + security | 0.8593 | 1.0000 | 0.2597 | 0.4124 |
| Logistic regression, security features only | 12 features, no vocabulary | 0.8543 | 0.5918 | 0.7532 | 0.6629 |

Training scores for the chosen model are accuracy 0.9839 / F1 0.9587 against 0.9605 /
0.9000 held out — a modest gap, consistent with 50,000 lexical features on 1,619 rows and
no sign of severe overfitting.

**Why logistic regression:**

- One signed coefficient per feature, so M3 can map weights back onto the assessment's
  attack patterns. An uninterpretable model would forfeit rubric C.
- It emits probabilities, so M3 can move the decision threshold and argue the asymmetric
  cost directly (a false negative is a delivered phish; a false positive is blocked
  legitimate mail) instead of accepting 0.5.
- `class_weight="balanced"` handles the 19 % positive rate inside the loss, rather than by
  resampling, which would duplicate rows across the split.

**Why not naive Bayes** (the reported alternative): it recovers only **26 %** of phishing
at this threshold. Its perfect precision is not a virtue here — it means it flags almost
nothing, and in security terms 74 % of phishing is delivered to the user. Its independence
assumption also makes its log-probabilities poor evidence about any individual indicator.

**Why not a linear SVM:** comparable accuracy on text, but no calibrated probabilities, so
the threshold discussion M3 needs would be lost.

**Why not deep learning:** excluded by `[[30_DECISIONS]]` DEC-001/DEC-002 and backlogged as
TASK-005. Its weights are not readable as attack indicators.

**The third row is the honest floor.** With no vocabulary at all the model cannot leak
anything, and it still recovers 75 % of phishing at 59 % precision from twelve hand-built
indicators. The gap to the chosen model is what the message text adds — part genuine
phishing language, part the topical narrowness described in §3.

## 5. Open issues for M3

- The 0.9351 recall and 0.8675 precision are single-split numbers at threshold 0.5.
  Cross-validation and a threshold chosen from the asymmetric cost are M3's work.
- Feature importances must be re-read against §3: the mailing-list register is still in
  the model, and any claim that a weight represents phishing semantics has to survive that.
- `security_features_only` is the comparison to quote when asked how much of the
  performance depends on this particular corpus pairing.
