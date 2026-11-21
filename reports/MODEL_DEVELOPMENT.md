# Model Development — Feature Engineering & Classifier

**Project:** AI/ML-Based Vulnerability Assessment and Threat Analysis System (IT113)
**Milestone:** M2 · **Date:** 2026-11-20
**Reproduce:** `python -m scripts.train` (downloads the corpora if absent) · **Evidence:** `reports/model/metrics.json`

Full evaluation — confusion matrix, cross-validation, error analysis and the mapping of
weights back onto attack patterns — is M3. This document covers what was built, why, and
what the honest held-out numbers are.

An independent code review of this milestone found one critical and five important defects;
every figure below was re-measured after fixing them, and §3 and §6 record what changed.

---

## 1. Pipeline

```
data/raw/  →  src/corpus.py       parse, normalize labels, deduplicate   (M1)
           →  corpus.split()      campaign-aware + stratified, seed 42
           →  ColumnTransformer   TF-IDF(normalize(text)) ‖ 12 scaled security features
           →  LogisticRegression(class_weight="balanced")
```

- Train: 1,611 messages (300 phishing) · Test: 413 messages (85 phishing)
- Features: 50,000 lexical + 12 security

The split is **stratified** because the positive class is 19.02 % of the corpus: an
unstratified split can hand the test set a different base rate and make metrics
incomparable between runs.

It is also **campaign-aware**, which review showed was necessary. M1 deduplicates only
messages that are byte-identical after whitespace normalization; phishing campaigns resend
the same message with a fresh tracking URL or reference number, and once the modelling text
is normalized those resends become identical. Grouping messages at cosine ≥ 0.9 over the
normalized text yields **1,856 groups over 2,024 rows** (1,740 singletons, largest group 11)
and the split draws whole groups: **zero campaigns straddle it**. Both the vectorizer and
the feature block live inside the pipeline, so they are fit on training rows only, and
`scripts/train.py` asserts the two sides share no `message_id`.

`StratifiedGroupKFold` was tried first and rejected: on this data its first fold produced a
test set that was 72.5 % positive against a 19 % base rate, even with every group a
singleton. `corpus.split` draws whole campaigns per class until each class's quota is filled,
which holds both properties exactly (train 18.6 % positive, test 20.6 %).

## 2. Security features, and why each one is there

`[[FeatureEngineering]]` requires a **security** rationale per feature, not a statistical
one. Nine are the attack patterns measured in `VULNERABILITY_ASSESSMENT.md`, reused from the
same expressions the report defends (`src/patterns.py`), so the model and the assessment
cannot drift apart. Three are structural. Each carries its measured lift.

| Feature | Lift | Why it is a security indicator |
|---|---|---|
| `pattern:file_share_lure` | 138.4 | Imitates a collaboration notification the reader clicks daily |
| `pattern:credential_harvesting` | 76.6 | Asks for a secret while posing as account maintenance |
| `pattern:invoice_payment_fraud` | 39.7 | Finance staff are expected to open invoices from strangers |
| `pattern:authority_impersonation` | 11.4 | Institutional role substitutes for identity verification |
| `pattern:urgency_deadline_pressure` | 6.4 | Time pressure suppresses verification |
| `link:recipient_in_url` | 4.8 | Victim's address in the query string pre-fills a personalised fake login |
| `pattern:lookalike_or_opaque_link` | 2.0 | IP literals and `secure-`/`login` hosts |
| `pattern:brand_impersonation` | 1.8 | Borrowed brand trust (weak here — assessment §4) |
| `pattern:delivery_pretext` | 1.2 | Package/delivery lure (weak here) |
| `pattern:callback_lure_phone_number` | 1.2 | Moves the victim to a voice channel (weak here) |
| `link:text_host_mismatch` | **0.88** | Deceptive link — measured weak, see below |
| `len:log_words` | — | No thread history or signature block; median 86 words against 180 |

Features with lift under 2 are kept so the model can use them in combination; the
assessment publishes them as rejected *individually*.

**`link:text_host_mismatch` is a corrected finding.** As first written it scored lift 3.11,
but review classified its firings against the raw mail and found most were not deceptive
links: a query string left attached to the target host made identical hosts compare unequal,
anchor text that was a filename (`employees.xls`, `Annual-Leave-Report-2024.pdf`) was read as
a displayed host, and `mailto:`/`#fragment` hrefs were compared as if they were web links.
With those three defects fixed the lift is **0.88 — slightly inverted**. The reason is
substantive rather than technical: legitimate 2003 newsletters route brand-named anchors
through their own click-trackers, which is structurally the same thing a phisher does. The
feature is retained because displayed-versus-actual host is a named deliverable and may
contribute in combination, but it is **not** an indicator on its own in this corpus, and M3
must not read its coefficient as one.

**One named deliverable cannot be built here.** Attachment-based features are impossible
from `corpus.csv` because the loader discards attachment parts; attachment evidence stays in
the assessment (§3F) as a finding for `[[MitigationStrategy]]`. Deceptive-link detection also
has a structural blind spot: an anchor whose text contains no dot ("click here", "View
Document") cannot be compared to its target at all, so opaque-anchor deception is invisible
to this feature.

**Two candidates were measured and rejected rather than added:** URL count (median 2 in both
classes; 3-or-more links in 38.2 % of phishing against 33.6 % of legitimate) and distinct
link hosts (median 1 against 2).

**`link:recipient_in_url` carries a caveat.** It fires on 102 of 385 phishing messages, and
101 of those 102 have the recipient's own identity inside the matched URL. The regex itself
generalizes — any address inside a link — and its 91 legitimate firings are list-unsubscribe
links, so it is not purely a source marker. But the lift of 4.8 is partly a property of how
this corpus was collected (the recipient's address *was* the honeypot), not of phishing at
large.

## 3. Leakage: what the first model actually learned

The first trained model scored **98.27 % accuracy, F1 0.954**. Inspecting its coefficients —
which `[[FeatureEngineering]]` requires explicitly, because the two classes come from
different sources — showed the strongest weights were not phishing at all:

| Learned weight | What it really is |
|---|---|
| `monkey` +2.58, `monkey org` +2.46, `jose` +2.21, `jose monkey` +2.06 | The phishing recipient's own name and domain. The benign class is addressed to other people |
| `https` +2.56 against `http` −1.46 | 2024 uses HTTPS; 2003 used HTTP |
| `2024` +1.99 | The literal year |
| `png` +1.54 | Tracking-pixel filenames appended by our own HTML flattening |
| `mailman`, `listinfo`, `xent`, `linux ie`, `fork` (negative) | Hostnames and names of the specific 2003 mailing lists that make up the benign class |

*(That table is reproducible: delete `preprocessor=normalize` from `src/model.py` and refit.)*

`src/features.py::normalize` now runs before vectorization and removes, in order:

1. **Trailing footers** after a separator rule or a `-- ` signature delimiter. The ILUG and
   Mailman blocks ("Irish Linux Users Group … for (un)subscription information / List
   maintainer: …") are machine-generated boilerplate; a footer is stripped from 1,115
   legitimate messages against 6 phishing ones.
2. **Quoted RFC822 header lines** (`From:`, `Date:`, `X-Mailer:` …) — genuine forwarded
   content, present in 179 legitimate messages against 12 phishing.
3. **Mailing-list subject tags** — `[ILUG]` tags 471 legitimate subjects and no phishing
   ones.
4. **Email addresses** → `emailaddr`.
5. **URLs** → `urltoken`, so "a link is here" survives as a token while *which* link does
   not. Link structure stays available through the security features, which read the
   unnormalized text.
6. **Recipient identity** (`monkey`, `monkey.org`, `jose`, `nazario`) → **deleted, not
   tokenised.** A placeholder was tried first and immediately became the model's single
   strongest weight (+2.42): only phishing names this recipient at all, so the placeholder's
   mere presence was still the marker.
7. **Numbers** → `numtoken`.

Rules 1 and 3 were added after review: the earlier version of this document claimed the
residual mailing-list signal "cannot be removed by normalization", while the strongest
residual markers were in fact a fixed footer block and a subject tag. Removing them cut
`ilug` from 471 legitimate messages to 27, `irish` from 485 to 68 and `mailman` from 1,093
to 11; what is left is prose in which people actually discuss those things.

**Cost of removing the leakage: accuracy 98.27 % → 95.88 %, F1 0.954 → 0.896.** That gap is
the part of the original score that came from identifying the corpus.

After normalization the strongest weights toward phishing are four of the five high-lift
attack patterns plus the phishing register (`your` +2.47, `account` +1.89, `please` +1.52,
`email` +1.32) and link structure (`urltoken emailaddr` +1.68, `urltoken urltoken` +1.45).
The strongest weights toward legitimate are now ordinary conversational English — `it`,
`that`, `but`, `the`, `re`, `wrote`, `my`, `so` — rather than list infrastructure.

**What remains and is disclosed, not fixed.** That conversational register is itself a
source difference: the benign class is human discussion threads and the phishing class is
machine-generated solicitation. No normalization removes that; it needs a benign class drawn
from the same population as the phishing class, which no public corpus offers. Separately,
`de` weighs toward phishing because the phishing class contains Spanish-language messages
and the benign class does not, and MIME/flattening residue (`cid`, `base64`, `png`) still
carries some weight because our own HTML flattening harvests `src=` attributes.

## 4. Model selection

| Model | Features | Accuracy | Precision (phish) | Recall (phish) | F1 (phish) |
|---|---|---|---|---|---|
| **Logistic regression** (chosen) | TF-IDF + security | **0.9588** | 0.9359 | **0.8588** | **0.8957** |
| Multinomial naive Bayes | TF-IDF + security | 0.9007 | 1.0000 | 0.5176 | 0.6822 |
| Logistic regression, security features only | 12 features, no vocabulary | 0.8547 | 0.6712 | 0.5765 | 0.6203 |

Training scores for the chosen model are accuracy 0.9913 / F1 0.9768 against 0.9588 / 0.8957
held out. The gap (8 F1 points) is wider than it was before the split became campaign-aware,
which is expected: the held-out rows no longer include resends of training messages, so the
test set is genuinely harder. It is consistent with 50,000 lexical features on 1,611 rows and
is itself something M3 should probe with cross-validation rather than a single split.

**The security feature block is scaled** (`MaxAbsScaler`) before it reaches either
classifier. Review found this was not a cosmetic detail: unscaled, `len:log_words` spanned
0–9.6 beside TF-IDF weights bounded by 1, and multinomial naive Bayes — a count model over
the summed feature vector — was swamped by that single column. Its phishing recall measured
**0.26 unscaled against 0.52 scaled**, so the first version of this document published a
baseline that was crippled by wiring rather than by the algorithm. The conclusion survives;
the margin is half what was first reported.

**Why logistic regression:**

- One signed coefficient per feature, so M3 can map weights back onto the assessment's
  attack patterns. An uninterpretable model would forfeit rubric C.
- It emits probabilities, so M3 can move the decision threshold and argue the asymmetric
  cost directly (a false negative is a delivered phish; a false positive is blocked
  legitimate mail) instead of accepting 0.5.
- `class_weight="balanced"` handles the 19 % positive rate inside the loss, rather than by
  resampling, which would duplicate rows across the split.

**Why not naive Bayes** (the reported alternative): at threshold 0.5 it recovers **52 %** of
phishing against 86 % for logistic regression. Its perfect precision is not a virtue in
security terms — the 48 % it misses is phishing delivered to the user. Its independence
assumption also makes its log-probabilities poor evidence about any individual indicator.

**Why not a linear SVM:** comparable accuracy on text, but no calibrated probabilities, so
the threshold discussion M3 needs would be lost.

**Why not deep learning:** excluded by `[[30_DECISIONS]]` DEC-001/DEC-002 and backlogged as
TASK-005. Its weights are not readable as attack indicators.

**The third row is the honest floor.** With no vocabulary at all the model cannot leak
anything, and twelve hand-built indicators still recover 58 % of phishing at 67 % precision.
The gap to the chosen model is what the message text adds — part genuine phishing language,
part the source difference described in §3.

## 5. Open issues for M3

- All figures are single-split at threshold 0.5. Cross-validation and a threshold chosen
  from the asymmetric cost are M3's work.
- Feature importances must be re-read against §3. The conversational-register weights are
  still a source difference, and any claim that a weight represents phishing semantics has
  to survive that.
- `link:text_host_mismatch` has lift 0.88. Do not interpret its coefficient as evidence for
  the deceptive-link finding; the assessment's §3G evidence stands on cited messages, not on
  this feature.
- `security_features_only` is the comparison to quote when asked how much of the performance
  depends on this particular corpus pairing.
- Residual non-attack signal to check when reading importances: `de` (Spanish), and `cid` /
  `base64` / `png` from HTML flattening.

## 6. What the independent review changed

| Finding | Severity | Effect on the published result |
|---|---|---|
| Naive Bayes fed an unscaled feature column | Critical | Baseline recall 0.26 → 0.52; the margin over logistic regression halved |
| Campaign resends straddled the split | Important | Split is now campaign-aware; F1 0.900 → 0.896 |
| List footers and subject tags called irreducible | Important | Both stripped; `ilug` 471 → 27 legitimate messages |
| Deceptive-link feature counted parser artifacts | Important | Lift 3.11 → 0.88; feature demoted to weak |
| `python -m scripts.train` failed on a clean checkout | Important | `corpus.fetch()` now runs first |
| "86 legitimate / zero phishing" not reproducible | Important | Corrected to 179 / 12 |

Nine further observations were graded Minor and deferred. Three are worth carrying into M3,
with the figures as the review measured them (not re-verified here): `strip_accents="unicode"`
is dead configuration, because a custom `preprocessor` replaces it; Cyrillic homoglyphs
(`thе` +0.59, `оf` +0.51 — Cyrillic е and о inside English words) are doing predictive work as
anonymous vocabulary and deserve a named feature, since homoglyph obfuscation is a real attack
technique; and `max_features=50_000` silently drops 15,445 of the 65,445 terms `min_df=2`
admits, which matters when M3 interprets the vocabulary.
