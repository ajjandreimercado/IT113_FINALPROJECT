# AI- and Machine Learning-Based Vulnerability Assessment and Threat Analysis System

## A Phishing Email Detection and Mitigation Study

**Course:** IT113 — Information Assurance and Security 2

**Institution:** Caraga State University · 1st Semester, A.Y. 2025–2026

**Authors:** Mercado · Gonzaga

**Date:** 2026-11-20

**Submission file:** `group_name_IT113_Mercado_Gonzaga.pdf`

---

## Executive summary

This study builds and evaluates a machine-learning system that separates phishing email from
legitimate mail, and converts what the model learns into security recommendations an
under-resourced organisation could actually adopt.

A corpus of **2,024 delivered email messages** was assembled from two public sources: 385
confirmed phishing messages received during 2024 (Nazario phishing corpus, CC-BY-4.0) and
1,639 legitimate messages from the Apache SpamAssassin public corpus. Every message was
reduced to subject and body text; all other headers were discarded deliberately, because the
two classes come from different years and header fields would let a classifier identify the
*source* instead of the *attack*.

Seven attack patterns were identified and evidenced; the six expressible as a text pattern were
measured in both classes and reported with their **lift** — the ratio of phishing prevalence to
legitimate prevalence — while the seventh, malicious attachments, was measured on raw mail.
Five candidate indicators were **rejected on measurement**, including the common assumption that
phishing carries more links than legitimate mail, which is **inverted** in this corpus.

A logistic-regression classifier over TF-IDF text features plus twelve security-motivated
features reaches **F1 0.8957** on a held-out, campaign-aware split (accuracy 0.9588,
precision 0.9359, recall 0.8588). At the recommended operating threshold it recovers
**96.5 %** of phishing. A naive-Bayes baseline on identical features reaches F1 0.6822, and a
variant using only the twelve hand-built features — which has no vocabulary and therefore
cannot leak corpus identity — reaches F1 0.6203, establishing an honest floor.

The study's most important methodological finding is negative. An earlier version of the model
scored **98.27 % accuracy**, and inspection of its coefficients showed it had learned the
recipient's own name and domain, `https` against `http`, and the hostnames of the 2003 mailing
lists that make up the benign class. Removing that leakage cost real performance, and the
lower figures reported here are the defensible ones.

Seventeen mitigations are traced item-by-item to specific measured findings and aligned to
named controls in NIST, ISO/IEC, CIS and MITRE publications. Eleven of the seventeen work
whether or not the model runs — a deliberate response to the measurement that recall is both
the unstable metric and the security-critical one.

---

## Contents

1. Introduction and objectives
2. Methodology overview
3. Dataset and provenance
4. Vulnerability assessment
5. Feature engineering and model development
6. Evaluation and interpretation
7. Mitigation and security recommendations
8. Limitations
9. AI usage and ethics statement
10. Conclusion

Appendix A — Reproducibility · Appendix B — Companion artifacts ·
Appendix C — References · Appendix D — The full mitigation set

---

## 1. Introduction and objectives

Phishing remains the dominant initial-access technique against organisations because it
targets people rather than software. A message that reaches an inbox has already defeated
every technical control in front of it; the only remaining defence is the recipient.

This project asks three questions, in order:

1. **What threats does a real phishing corpus actually contain**, and what weaknesses do they
   exploit?
2. **Can a classical, interpretable machine-learning model detect them**, and how well?
3. **What should an organisation do about it**, given what the model gets wrong as well as
   what it gets right?

The deliverables are a documented vulnerability assessment, a working model, this analytical
report, and a defence presentation. The constraint that shaped every methodological choice is
that the model must be **interpretable**: a detector whose weights cannot be read back as
attack indicators cannot inform a security decision, and would answer question 3 with nothing.

### 1.1 Scope

**In scope:** vulnerability assessment of a public phishing corpus; supervised text
classification for threat detection; evaluation with security-appropriate metrics; mitigation
recommendations aligned to recognised frameworks.

**Out of scope:** live email ingestion, production deployment, offensive tooling, and any
large-language-model call inside the detection path. The shipped system is pure scikit-learn
and runs offline with no API key and no network access. An LLM was used as a documented
analysis assistant during the work; Section 9 discloses exactly how.

---

## 2. Methodology overview

The work was organised into five milestones, each mapped to one component of the assessment
rubric so that "finished" and "defensible" could not drift apart.

| Milestone | Subject | Primary artifact |
|---|---|---|
| M1 | Dataset acquisition and vulnerability assessment | Threat inventory with cited evidence |
| M2 | Feature engineering and model development | Trained classifier and baselines |
| M3 | Evaluation and interpretation | Metrics, error analysis, importance mapping |
| M4 | Mitigation and security recommendations | 17 traced mitigations |
| M5 | Report, presentation and submission | This document |

Two practices ran throughout and account for most of the findings in this report.

**Every number comes from a committed run.** No figure in this report was typed from memory
or estimated. Automated tests rebuild each cited figure from the JSON artifacts the analysis
scripts produce and fail if the prose drifts from the data. That mechanism caught stale and —
in one case — fabricated numbers in draft text during the work.

**Each milestone was reviewed in a fresh context before being accepted.** An independent
reviewing agent, given only the committed changes and the requirements, examined each
milestone. It found a defect graded critical in **all four** of M1 through M4. Those defects,
and what they changed, are reported in the sections below rather than hidden, because they are
the most instructive results the project produced.

---

## 3. Dataset and provenance

### 3.1 Sources

| Class | Source | Licence | Messages |
|---|---|---|---|
| Phishing | Nazario phishing corpus, `phishing-2024` mailbox | CC-BY-4.0 | 385 |
| Legitimate | SpamAssassin public corpus, `easy_ham_2` | Apache public corpus | 1,389 |
| Legitimate | SpamAssassin public corpus, `hard_ham` | Apache public corpus | 250 |
| **Total** | | | **2,024** |

Class balance is **19.02 % positive**. Retrieval date, source URLs, SHA-256 digests and the
frozen row counts are committed in `data/PROVENANCE.md`; the corpora themselves are not
committed, and are re-fetched by a single command.

`hard_ham` — legitimate mail that superficially resembles spam, such as newsletters and
HTML marketing from subscribed senders — was included deliberately so that false positives
carry a realistic cost rather than a rhetorical one.

**Attribution.** The phishing corpus is published by Jose Nazario under CC-BY-4.0. Per its
documentation it is hand-classified from a personal inbox, representative rather than
exhaustive, and contains no malicious executable attachments. That last property is confirmed
by measurement in Section 4.6 and bounds what this study can say about payload delivery.

### 3.2 Processing

Of **2,053** messages parsed, **2,024** were retained. The 29 dropped were one non-email
pseudo-message — a Pine/IMAP folder bookkeeping record that the mailbox format stores as if
it were mail — and 28 duplicate message bodies, which were repeated phishing campaigns and
resent list mail. Leaving duplicates in place would have leaked near-identical messages across
the train/test split.

**Only subject and body text reach the model.** Every other header is discarded. This is the
single most important methodological decision in the project: the benign class is from 2003
and the phishing class from 2024, so `Received` chains, `MIME-Version` and `X-Spam-*` scanner
stamps would let a classifier separate *eras* rather than *phishing from legitimate mail*.

Two parsing rules exist because measurement showed the naive version destroyed evidence:

1. **Link targets survive de-tagging.** `href` and `src` values are extracted and appended to
   the body text before HTML tags are stripped. The first implementation stripped tags
   *together with their attributes*, deleting exactly the artifact that makes a phishing mail
   phishing. The error surfaced as an implausible measurement — the phishing class appeared to
   carry URLs in only 32.8 % of messages — rather than as a failing test.
2. **A stub plain-text part does not win over the HTML part.** In `multipart/alternative`
   phishing the plain part is frequently a one-token decoy (`"normal"`, `"."`) beside a
   9,000-character HTML payload. The first implementation preferred any plain part and
   therefore kept the decoy; three campaigns collapsed into identical text and were discarded
   as duplicates. Independent review caught this. Fixing it moved the phishing class from 382
   to 385 messages and raised the measured URL-bearing share from 81.15 % to 86.75 %.

Both are reported because they are evidence for a general claim: a plausible-looking data
pipeline can silently destroy the artifact under study, and only measurement catches it.

---

## 4. Vulnerability assessment

### 4.1 What the corpus represents

In security terms each row is an artifact that **already passed perimeter controls and reached
a human inbox**. The corpus is therefore evidence about the last line of defence: what a user
sees when filtering has already failed. It is not evidence about network intrusion, malware
execution, or post-compromise activity.

It represents credential theft and payment fraud initiated by social engineering over email.
It does **not** represent SMS or voice phishing, phishing hosted on collaboration platforms,
QR-code lures, or targeted spear-phishing against a named organisation — the phishing class is
one researcher's inbox, so the targeting is opportunistic.

### 4.2 Measured baseline

| Measurement | Phishing (n=385) | Legitimate (n=1,639) |
|---|---|---|
| Share of corpus | 19.02 % | 80.98 % |
| Median length (words) | 84.0 | 188.0 |
| Median length (characters) | 1,188.0 | 1,226.0 |
| Contains a URL or `www.` | 86.75 % | 96.95 % |
| No subject line | 1 | 4 |

![Class balance of the corpus](reports/eda/class_balance.png)

![Message length distribution by class](reports/eda/length_distribution.png)

Phishing messages carry **45 % of the words** of legitimate ones. This is consistent with the
attack's design: a phishing message has to move the reader to one action, so it carries no
thread history, no signature block and no quoted replies.

The word and character medians diverge, and that divergence is **a property of the processing
pipeline, not of the attackers** — HTML bodies are flattened with their link targets appended,
and a long tracking URL contributes many characters as a single token. It is reported here so
that no later analysis mistakes it for a behavioural finding.

### 4.3 Attack-pattern inventory

Each pattern was expressed as a regular expression and measured against **both** classes.
**Lift** is the phishing hit-rate divided by the legitimate hit-rate; lift 1.0 means the
pattern is equally common in legitimate mail and is therefore worthless as an indicator.

| Pattern | Phishing | Legitimate | Lift |
|---|---|---|---|
| File-share / portal lure | 16.88 % | 0.12 % | **138.4** |
| Credential harvesting | 14.03 % | 0.18 % | **76.6** |
| Invoice and payment fraud | 14.55 % | 0.37 % | **39.7** |
| Authority impersonation | 4.16 % | 0.37 % | **11.35** |
| Urgency and deadline pressure | 29.61 % | 4.64 % | 6.4 |
| Opaque or lookalike link host | 7.79 % | 3.90 % | 2.0 |

### 4.4 The patterns in detail

**File-share and portal lures (lift 138.4)** imitate a document-sharing notification — "Item
shared with you", "You received a WeTransfer document", "has invited you to the client portal".
They exploit trust transferred from a collaboration workflow the reader uses legitimately
every day, and they inherit the sender reputation of real notification services: several
messages in this class were sent *through* genuine infrastructure, with observed `Message-ID`
domains including `docusign.net`, `mx.google.com` and `smtp.sendgrid.net`.

**Credential harvesting (lift 76.6)** instructs the reader to verify, validate, re-enter or
renew a password, account or mailbox, including the mailbox-quota pretext. It targets the habit
of treating account maintenance as routine administration rather than as a request for a
secret, and technically it targets password-only authentication: a harvested password is
immediately sufficient.

**Invoice and payment fraud (lift 39.7)** presents invoices, remittance advices and
bank-detail changes. Its weakness is procedural rather than technical — finance staff are
*supposed* to open invoices from strangers. One cited message advertises a "Purchase Order .pdf
86.9 MB" to force the victim to a link rather than an attachment.

A separate measurement supports this class. Of 402 phishing messages, 35 carry an `RE:` or
`FW:` subject prefix, and **34 of those 35 have no `In-Reply-To` or `References` header** —
there is no thread to reply to. In the legitimate class, 980 messages carry the prefix and 149
lack the headers. The prefix alone means nothing; the prefix *without* the headers is the
indicator.

**Authority impersonation (lift 11.35)** attributes the message to an internal function with
standing to issue instructions — HR department, IT support, systems administrator. It is
low-volume but high-lift: institutional authority substitutes for identity verification.

**Urgency (lift 6.4)** is the most *frequent* pattern at 29.61 % of phishing but not the most
*discriminative*, because legitimate expiry and renewal mail uses the same language. Section
6.4 shows the consequence: it is responsible for every false positive the model made.

**Opaque and lookalike link hosts (lift 2.0)** cover IP-literal URLs and hosts containing
`secure-`, `verify`, `login` or `account`. The clearest cited example is instructive:

> `https://kecikekurisi.com/.well-known/pki-validation/control_ikb.html?login=<recipient>`

The page sits in a directory used for certificate validation, which is a known sign of a
**compromised third-party site** rather than attacker-registered infrastructure — so neither a
host-reputation check nor a lookalike-name check would flag it. The recipient's address is
pre-filled in the query string, letting the landing page personalise its fake login form.

### 4.5 Indicators that measurement rejected

Reporting only the patterns that worked would overstate the model's prospects.

| Candidate indicator | Phishing | Legitimate | Lift | Assessment |
|---|---|---|---|---|
| Brand name present | 26.49 % | 14.46 % | 1.83 | Weak. The benign class is technical mailing lists that discuss the same brands constantly. Measures brand *mention*, not impersonation. |
| Delivery or package pretext | 11.17 % | 9.64 % | 1.16 | Useless alone. |
| Phone number or callback cue | 5.45 % | 4.70 % | 1.16 | Useless alone; 70 of its 77 legitimate hits match only the bare-number branch, with no callback language at all. |
| Displayed host differs from link host | — | — | 0.88 | **Inverted.** Legitimate newsletters route brand-named anchors through click-trackers, which is structurally the same thing. |
| Contains any URL | 86.75 % | 96.95 % | 0.89 | **Inverted.** Legitimate mail here is *more* likely to carry a link. |

Usable detection in this corpus depends on **what kind of** link, brand reference or request
appears — not on whether one appears. This single result rules out several controls that an
organisation might otherwise deploy, and Section 7.3 lists them.

### 4.6 Attachments

Measured on raw mail, because the processing pipeline discards attachment parts:

| | Phishing (n=402) | Legitimate (n=1,650) |
|---|---|---|
| Carries at least one attachment | 55 (13.68 %) | 11 (0.67 %) |
| Carries an HTML/SVG or archive attachment | 28 | 1 |
| Most common attachment extension | `.html` (25 messages) | — |

**Zero messages in either class carry a macro-capable or executable attachment** — no `.exe`,
`.docm`, `.xlsm`, `.doc` or `.js`. This is not a malware finding; it is a credential-form
finding. An HTML attachment is not an executable, so it survives attachment filtering and
anti-virus scanning, yet it opens a locally-rendered credential form with no network indicator
to block. Cited file names show the masquerade directly: `SHIPPING DOCUMENTS.pdf.html`, where
the double extension displays as a PDF, and
`August_Remit_Statement0828PDF2024PDF.html`, where the string `PDF` appears twice in a file
that is HTML.

### 4.7 Data-quality defects found

- 28 duplicate message bodies removed — repeated campaigns and resent list mail.
- One non-email pseudo-message removed.
- Five messages carry no subject line.
- **Class imbalance:** the positive class is 19.02 %, so accuracy is not an acceptable
  headline metric — always predicting "legitimate" scores 80.98 %.
- **Two parser defects found by measurement rather than by tests** (Section 3.2).

---

## 5. Feature engineering and model development

### 5.1 The pipeline

```
data/raw/  ->  parse, label, deduplicate
           ->  campaign-aware stratified split, seed 42
           ->  TF-IDF(normalised text)  ||  12 scaled security features
           ->  logistic regression, class_weight = balanced
```

Train: **1,611** messages (300 phishing). Test: **413** messages (85 phishing). Features:
50,000 lexical plus 12 security.

### 5.2 The split

The split is **stratified**, because the positive class is 19.02 % and an unstratified split
can hand the test set a different base rate, making metrics incomparable between runs.

It is also **campaign-aware**, which independent review showed was necessary. Deduplication
removes only messages that are byte-identical after whitespace normalisation, but phishing
campaigns resend the same message with a fresh tracking URL or reference number — and once the
modelling text is normalised, those resends become identical. Messages are therefore grouped
at cosine similarity 0.9 over the normalised text, giving **1,856 groups over 2,024 rows**
(1,740 singletons, largest group 11), and whole groups are drawn per class: **no campaign
appears on both sides of the split.** Before this change, a third of held-out phishing had a
near-twin in the training set.

Both the vectoriser and the feature block are fitted inside the pipeline, so neither sees a
held-out row.

### 5.3 Security-motivated features

Nine of the twelve features are the attack patterns from Section 4, reusing the same
expressions the assessment defends, so the model and the report cannot drift apart. Three are
structural: an anchor-text-versus-link-host mismatch count, a flag for the recipient's own
address appearing inside a link's query string (lift 4.8), and the log of the word count.

Every feature carries a written **security** rationale, not merely a statistical one. Two
candidates were **measured and rejected** rather than added: URL count (median 2 in both
classes) and distinct link hosts (median 1 against 2). One named deliverable could not be
built at all — attachment-derived features are impossible from the processed corpus, because
the pipeline discards attachment parts, so attachment evidence remains an assessment finding
for mitigation rather than a model feature.

### 5.4 Leakage: the study's most important negative result

The first trained model scored **98.27 % accuracy, F1 0.954**. Inspecting its coefficients —
which the project's own invariants require, precisely because the two classes come from
different sources — showed the strongest weights were not phishing at all:

| Learned weight | What it actually is |
|---|---|
| `monkey` +2.58, `monkey org` +2.46, `jose` +2.21 | The phishing recipient's own name and domain |
| `https` +2.56 against `http` −1.46 | 2024 uses HTTPS; 2003 used HTTP |
| `2024` +1.99 | The literal year |
| `png` +1.54 | Tracking-pixel filenames appended by our own HTML flattening |
| `mailman`, `listinfo`, `xent`, `fork` (negative) | The specific 2003 mailing lists in the benign class |

Every one of these separates the two *sources* perfectly and says nothing about phishing. A
text-normalisation step now runs before vectorisation and removes, in order: trailing
mailing-list footers; quoted RFC822 header lines; mailing-list subject tags; email addresses;
URLs; recipient identity; and numbers.

Two details are worth recording. Recipient identity is **deleted, not replaced by a
placeholder** — a placeholder was tried first and immediately became the model's single
strongest weight, because only phishing names this recipient at all, so the placeholder's mere
presence was still the marker. And the footer and subject-tag rules were added only after
review pointed out that an earlier draft had called the residual mailing-list signal
irreducible, when its strongest component was a fixed four-line footer and an `[ILUG]` subject
tag. Stripping those cut one list token from 471 legitimate messages to 27.

What remains and is disclosed rather than fixed: the strongest weights toward legitimate are
now ordinary conversational English — `it`, `that`, `but`, `wrote` — which is itself a source
difference, because the benign class is human discussion and the phishing class is
machine-generated solicitation. No normalisation removes that; it needs a benign class drawn
from the same population as the phishing class, which no public corpus offers.

### 5.5 Model selection

| Model | Features | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|---|
| **Logistic regression (chosen)** | TF-IDF + security | **0.9588** | 0.9359 | 0.8588 | **0.8957** |
| Multinomial naive Bayes | TF-IDF + security | 0.9007 | 1.0000 | 0.5176 | 0.6822 |
| Logistic regression, security features only | 12 features, no vocabulary | 0.8547 | 0.6712 | 0.5765 | 0.6203 |

**Logistic regression was chosen** for three reasons, all of which are security reasons rather
than statistical ones. It exposes one signed coefficient per feature, so weights can be mapped
back onto the documented attack patterns — an uninterpretable model would answer the project's
third question with nothing. It emits probabilities, so the decision threshold can be argued
from the asymmetric cost of the two error types instead of accepting 0.5. And
`class_weight="balanced"` handles the 19 % positive rate inside the loss rather than by
resampling, which would duplicate rows across the split.

**Naive Bayes is reported as the alternative.** At threshold 0.5 it recovers 51.8 % of
phishing against 85.9 % for logistic regression. Its perfect precision is not a virtue in
security terms: the 48 % it misses is phishing delivered to a person. Review found that an
earlier version of this comparison was unfair — the security feature block was unscaled, so a
single feature spanning 0 to 9.6 swamped 50,000 TF-IDF columns bounded by 1, and the published
baseline recall was 0.26 rather than 0.52. The block is now scaled for both classifiers. The
conclusion survived; the margin halved.

A linear SVM was considered and rejected for lacking calibrated probabilities. Deep learning
is excluded by project decision and because its weights are not readable as attack indicators.

**The third row is the honest floor.** With no vocabulary at all the model cannot leak
anything, and twelve hand-built indicators still recover 57.7 % of phishing at 67.1 %
precision. The gap to the chosen model is what the message text adds — part genuine phishing
language, part the source difference of Section 5.4.

---

## 6. Evaluation and interpretation

### 6.1 Why accuracy is not the headline

On this test split a classifier that predicts "legitimate" for every message scores **79.42 %
accuracy** and catches nothing. Accuracy on an imbalanced corpus rewards silence, so the
reported metrics are precision, recall and F1 **on the phishing class**, with the confusion
matrix beside them. The two error types are not interchangeable:

- a **false negative** is a phishing message delivered to a person's inbox;
- a **false positive** is legitimate mail withheld from them.

### 6.2 Held-out performance

|  | Predicted legitimate | Predicted phishing |
|---|---|---|
| **Actually legitimate** | 323 correctly delivered | **5 blocked** |
| **Actually phishing** | **12 delivered** | 73 caught |

![Held-out confusion matrix](reports/model/confusion_matrix.png)

Of 85 phishing messages, the model stopped 73 and let 12 through, while withholding 5 of 328
legitimate messages (1.5 %). One in seven phishing messages still arrives. The model is a
filter in front of a person, not a replacement for the human-facing controls in Section 7.

### 6.3 Stability

Five repeated campaign-aware hold-outs:

| Metric | Mean | Std | Min | Max |
|---|---|---|---|---|
| Accuracy | 0.9690 | 0.0109 | 0.9581 | 0.9802 |
| Precision | 0.9461 | 0.0132 | 0.9296 | 0.9600 |
| Recall | 0.8917 | 0.0466 | 0.8462 | 0.9481 |
| F1 | 0.9177 | 0.0289 | 0.8859 | 0.9481 |

Precision is stable; **recall is not**, ranging from 0.8462 to 0.9481. That matters because
recall is the security-critical metric: depending on the split, between 5 % and 15 % of
phishing gets through.

This is weaker evidence than k-fold cross-validation, in three ways the report states rather
than glosses: the five held-out sets overlap (16.79 %–23.95 % pairwise), **655 of 2,024
messages (32.36 %) are never held out in any run**, and a standard deviation from five samples
is itself imprecise. Repeated hold-out was used because the split must be simultaneously
stratified and campaign-grouped, and no standard splitter provides both — the obvious
candidate produced a fold 72.5 % positive against a 19 % base rate.

### 6.4 Choosing the threshold from the cost of being wrong

| FN:FP cost | Threshold | Precision | Recall | Delivered | Blocked |
|---|---|---|---|---|---|
| (default) | 0.50 | 0.9359 | 0.8588 | 12 | 5 |
| 1:1 and 5:1 | 0.4039 | 0.9318 | 0.9647 | **3** | 6 |
| 10:1 and 25:1 | 0.2808 | 0.8400 | 0.9882 | **1** | 16 |

![Precision and recall against the decision threshold](reports/model/threshold_curve.png)

Moving from 0.50 to **0.4039 stops nine more phishing messages for one more withheld
legitimate message**. That is not free, but a nine-for-one exchange is favourable at any cost
ratio from 1:1 upward, which is why the optimum sits below the default even when both errors
are weighted equally. The step to 0.2808 buys two more catches for ten more blocked messages;
the break-even is exactly **5:1**.

Thresholds are reported as midpoints between adjacent achievable scores rather than as observed
scores. Review caught why this matters: the true optimum was 0.415120, which is *exactly* the
score of a held-out phishing message, so a recommendation published as "0.42" would have
delivered that message and the metrics printed beside it would have belonged to an operating
point nobody would have set.

**Recommended operating point: 0.40.** Quarantine rather than delete at any setting, and
certainly at 0.28, where sixteen legitimate messages are withheld.

### 6.5 Error analysis

**The 12 false negatives fall into six measured modes.** (The counts below sum to 14
because one pair of messages — the same campaign, carrying Cyrillic homoglyphs — is counted
under two modes.) Four were portal and file-share
invitations that the highest-lift pattern does not match, because its phrasing covers "view the
document" but not "view the attached document", "Invitation to join" or "has invited you" —
all four score 0.46–0.49 and are caught at the recommended threshold. Two carried **119
Cyrillic characters each**, substituted into English words, which makes every such word a
distinct token. Three were single-word lexicon misses: "swift *copy*" against "swift code",
"account *is* suspended" against "will be suspended", and "IT *Manager*" against "IT support".
Two were long messages, 400 and 442 words, where the length feature overwhelmed the evidence —
the security lesson is that **padding a lure evades this model**. Two were non-English
(Japanese and Chinese); they score mid-table rather than lowest, and one is caught at the
recommended threshold, but nothing in the feature set addresses them. One was written as
ordinary business correspondence — 96 words of plausible prose, no pattern firing at all.

**All five false positives fired urgency**, and nothing else of weight: a domain renewal
reminder, a mailing-list membership reminder, two group notifications and a genuine support
question. These are not noise — they are legitimate mail that genuinely shares the phishing
register. Removing urgency's contribution drops every one of them below the decision boundary.
The operational conclusion is direct: **never alert on urgency alone.**

### 6.6 Feature importances mapped to the attack patterns

| Feature (7 of the 12) | Coefficient | Mean contribution | Measured lift |
|---|---|---|---|
| File-share lure | +2.2855 | 0.0553 | 138.4 |
| Credential harvesting | +2.2171 | 0.0537 | 76.6 |
| Invoice and payment fraud | +1.7989 | 0.0305 | 39.7 |
| Urgency | +1.6067 | 0.1439 | 6.4 |
| Authority impersonation | +1.3426 | 0.0195 | 11.35 |
| Recipient address in link | +1.2218 | 0.0858 | 4.8 |
| Word count (log) | **−4.3612** | **2.3266** | — |

The model's weights **rank the patterns in nearly the order the assessment measured their
prevalence**: Spearman correlation between coefficient and lift across the nine patterns is
**0.912**, with an exact permutation p of **0.0014**.

That result must be read carefully, and the report states the limitation rather than claiming
more. It is a **consistency check, not independent confirmation**: both quantities are computed
from the same corpus through the same expressions, so rank agreement is close to a mathematical
consequence of the construction. What it does establish is that nothing in the pipeline *broke*
the correspondence — the model did not route around the documented indicators.

A second caution: coefficients from the scaled security block are not comparable with TF-IDF
coefficients. Measured by mean absolute contribution to the decision, the word-count feature
moves the decision by **2.33 on average — more than the entire 50,000-term lexical block
combined (1.86)**, where the largest single lexical term contributes 0.041. Message brevity is
the strongest single feature, and it is also the feature most entangled with the corpus
pairing.

---

## 7. Mitigation and security recommendations

Seventeen mitigations are documented in full in the companion mitigation strategy. Each names
the measured finding it answers, a framework citation, an owner, a cost, a disruption estimate
and its residual risk. This section summarises the structure and the three highest-value items.

### 7.1 Sizing

Recommendations are only practical relative to someone, so a profile is stated: a Philippine
state university campus of ~500 staff and ~8,000 students on a single cloud mail tenancy, with
an IT team of three to four generalists, **no security operations centre, no dedicated security
staff and no threat-intelligence budget**, and a base education licence tier.

**Eleven of the seventeen mitigations work whether or not the model runs.** That is a direct
response to Section 6.3: a model whose recall ranges from 0.85 to 0.95 must be compensated by
controls that do not depend on it.

### 7.2 The three highest-value controls

1. **Quarantine HTML, SVG and double-extension attachments at the gateway.** One transport
   rule, no licence cost, answering a pattern present in **13.68 % of phishing against 0.67 %
   of legitimate mail**, where 25 of the 28 flagged messages carry an `.html` attachment. The
   disruption is quantified by the corpus itself: HTML attachments appear in **1 of 1,650**
   legitimate messages. A release path must be configured alongside it, because
   transport-rule quarantine is admin-release-only by default.
2. **Phishing-resistant multi-factor authentication** (FIDO2/WebAuthn), Finance and IT first.
   This is the only control in the set that still holds *after* the user clicks, against the
   corpus's largest credential-directed threat class at lift 76.6. SMS and time-based codes do
   not qualify, because a reverse-proxy phishing page relays both.
3. **A one-click report-phish button with a named triage owner and acknowledged responses.**
   The model's own measured recall says 3 to 12 messages per 85 will arrive; the recipient is
   the only remaining control, and this channel also accumulates the labelled phishing that
   retraining later needs.

Mail authentication — SPF, DKIM and DMARC at enforcement — is recommended in the same tier on
standards grounds. It is also the one recommendation this corpus **cannot** evidence, and the
mitigation document says so explicitly rather than attaching it to an unrelated finding: the
processing pipeline discards every header, so the corpus holds no evidence about From-domain
spoofing. The phishing it does contain was delivered through real providers — observed
`Message-ID` domains include `docusign.net`, `mx.google.com` and `smtp.sendgrid.net` — so
sender authentication would not have stopped it.

### 7.3 Controls this study rejects

Nine plausible controls are declined, seven of them on measurements from this corpus. The
clearest: **any rule that treats "contains a link" as suspicious**, because link presence is
inverted here (86.75 % of phishing against 96.95 % of legitimate); **brand-keyword blocking**,
at lift 1.83 with 14.46 % of legitimate mail mentioning brands; and **deceptive-link detection
as a standalone rule**, which scores lift 0.88 once implemented correctly, because legitimate
newsletters route brand-named anchors through click-trackers exactly as phishers use lookalike
hosts. Two further controls are declined on **judgement rather than measurement** — commercial
threat-intelligence feeds, on cost, and a transformer in the detection path, on project scope —
and are separated out for that reason.

---

## 8. Limitations

1. **The corpus pairing inflates the result.** The benign class is 2003 mail and the phishing
   class 2024. Headers are discarded and corpus identity, footers and list tags are stripped,
   but the benign class remains human discussion while the phishing class is machine-generated
   solicitation. Every figure should be treated as an upper bound.
2. **Dataset age.** The benign class is 23 years old, so precision against modern inbox traffic
   is untested.
3. **English only.** Two of twelve false negatives were Japanese and Chinese phishing that no
   feature in the model addresses.
4. **Single-recipient corpus.** The phishing is one inbox: opportunistic campaigns, not targeted
   spear-phishing. The recipient-address-in-link feature is partly a property of that
   collection method: it fires on 102 of 385 phishing messages, and 101 of those 102 contain
   the recipient's own identity inside the matched URL. Its 91 firings in legitimate mail are
   list-unsubscribe links, so it is not purely a source marker.
5. **No adversarial evaluation.** Every message was written against the defences of its day,
   not against this model. The features are published, and most are trivially evadable: padding
   a lure to 400 words already defeats it, homoglyph substitution is already in use, and the
   lexicons are keyword lists that synonym substitution defeats — three live examples appear in
   Section 6.5.
6. **The threshold is not calibrated.** It comes from one split's scores.
7. **Stability is weaker evidence than cross-validation**, as Section 6.3 quantifies.
8. **Mitigation practicality is reasoned, not measured.** No control was tested in deployment,
   and licence assumptions are stated rather than verified.

---

## 9. AI usage and ethics statement

*Addressing the academic and ethical compliance requirement.*

### 9.1 Disclosure

**An AI assistant was used extensively in this project, and the project's policy was fixed in
advance: the LLM is a documented analysis assistant, never a runtime dependency.** No
large-language-model call occurs anywhere in the detection path. The shipped system is pure
scikit-learn and runs offline.

Two AI roles were used, deliberately separated:

- **An implementing assistant** (Claude, via a command-line agent with file and shell access
  to the project repository) selected candidate datasets for human approval, wrote the data
  pipeline, the feature code, the model and the analysis scripts, ran every measurement, and
  drafted the written artifacts.
- **An independent reviewing assistant**, given only the committed changes and the written
  requirements — and no access to the implementing assistant's reasoning — reviewed each
  milestone before it was accepted.

The human authors chose the threat domain, approved the dataset and its stated risks, approved
each milestone plan before implementation, and decided what to do with each review finding.

### 9.2 What verification was applied

Three mechanisms, because unverified AI output is the principal academic risk in work of this
kind:

1. **Every number in this report is produced by a committed script** and rebuilt from stored
   JSON artifacts by automated tests, which fail if the prose drifts from the data. This caught
   stale figures from a superseded run and, in one case, **six values that had been written
   from plausibility rather than read from the artifact.** That incident is disclosed because it
   is exactly the failure mode the mechanism exists to catch.
2. **Every attack pattern the AI proposed was measured in both classes before being accepted.**
   Of the nine candidate text patterns measured, four scored a lift above 35 and were treated
   as strong indicators; three with a lift near 1 were demoted to the rejected list, as was a
   later structural candidate once its defects were corrected. One stated AI expectation — that phishing carries more URLs than legitimate
   mail — was measured and found **false for this corpus**, and is reported as an inverted
   indicator rather than quietly dropped.
3. **Independent review of every milestone**, which found a critical defect in all four of
   M1 through M4: a parser that discarded the payload under study; a baseline crippled by
   feature scaling, publishing a recall of 0.26 instead of 0.52; a recommended threshold that
   did not produce the metrics printed beside it; and a mitigation traced to findings that
   could not support it.

### 9.3 Ethical considerations

**Handling of the corpus.** The phishing corpus contains real messages with live-at-the-time
URLs and real email addresses. No link in it was opened and no address in it was contacted.
Raw corpora are not committed to the repository; only provenance, licences and digests are.
The recipient's identity is stripped before modelling — a measure taken for methodological
reasons, which also limits how far one individual's inbox is reproduced in the artifacts.

**Licensing and attribution.** Both corpora are publicly available and used within their
licences. The CC-BY-4.0 attribution the phishing corpus requires is recorded in the project's
provenance file and in Section 3.1.

**Dual-use.** The study documents how phishing works in enough detail to inform defence. That
detail is observational — drawn from messages already sent, already collected and already
published for research — and is paired throughout with mitigations. No offensive tooling,
infrastructure or sending capability was built, and nothing in this work was tested against
any third-party system.

**Honest reporting of negative results.** The project's largest single finding is that its own
first model was substantially measuring the wrong thing, and the reported performance is lower
as a result. Three further sections report defects in the authors' own work. This is a
deliberate stance: in a study whose subject is the gap between a plausible system and a working
one, concealing that gap would have been the more serious academic failure.

**Limits on use.** The model in this project should not be used for automatic deletion of mail,
as a compliance claim of phishing protection, or for any decision about a person. The twelve
delivered phishing messages in Section 6.5 are the reason the human-facing controls in
Section 7 are not optional.

---

## 10. Conclusion

A classical, interpretable classifier detects phishing in this corpus at F1 0.8957 at the default
threshold. At the recommended operating point of 0.40 it recovers 96.5 % of phishing — F1 0.9480 —
while withholding 1.8 % of legitimate mail. Its
weights rank the attack patterns in nearly the order the prevalence analysis measured them, which makes the model's output usable as security evidence rather than only as a verdict.

The more durable results are the negative ones. The first model scored 98.27 % by identifying
the corpus rather than the attack. Two parsing defects destroyed the artifact under study before
any test noticed. Four of the nine indicators initially expected to work do not discriminate at
all — including the intuition that phishing is link-heavy, which is inverted here. And the
measured error profile is specific enough to be actionable: the model fails on padded messages,
non-English messages, homoglyph substitution and prose-style fraud, and its false positives come
entirely from one weak pattern.

Those findings shape the recommendations more than the headline score does. Eleven of seventeen
mitigations do not depend on the model, the single highest-value control is a free gateway rule
answering a pattern measured at 13.68 % against 0.67 %, and the control that holds after a user
clicks is phishing-resistant authentication rather than anything in the detection pipeline.

For this corpus and this organisation, the defensible conclusion is that machine learning is a
useful scoring component inside a layered defence, and that its value lies as much in telling
defenders *which* indicators fired as in telling them *whether* to block.

---

## Appendix A — Reproducibility

The entire study reproduces from a clean checkout with six commands, and the same pipeline can
be stepped through interactively in the walkthrough notebook. Random seeds are fixed
(seed 42) and recorded; two runs on the same input produce the same split and the same model.

| Command | Produces |
|---|---|
| `python -m src.corpus` | Downloads the corpora, writes the processed dataset |
| `python -m scripts.explore` | Corpus statistics, class balance and length figures |
| `python -m scripts.probe` | Attack-pattern prevalence and lift, in both classes |
| `python -m scripts.train` | Trains all three model variants, writes metrics |
| `python -m scripts.evaluate` | Confusion matrix, stability, thresholds, error analysis |
| `python -m scripts.build_report` | Renders this report to the submission PDF |
| `jupyter notebook notebooks/IT113_walkthrough.ipynb` | Interactive walkthrough of the whole study |

`python -m pytest tests/ -q` runs the test suite, which includes the figure audits that rebuild
each number cited in this report from the stored artifacts.

**Environment:** Python 3.10.8; scikit-learn 1.6.1, pandas 2.2.3, NumPy 2.1.3, matplotlib
3.10.8, pytest 8.3.5, ReportLab 4.5.1 and Pillow 12.2.0, pinned exactly in `requirements.txt`.

**Dataset provenance:** `data/PROVENANCE.md` records source URLs, licences, retrieval date,
SHA-256 digests and the frozen row counts, which the test suite asserts.

## Appendix B — Companion artifacts

| Artifact | Contents |
|---|---|
| `reports/VULNERABILITY_ASSESSMENT.md` | The full threat inventory with cited sample messages |
| `reports/MODEL_DEVELOPMENT.md` | Feature rationales, the leakage investigation, model selection |
| `reports/EVALUATION.md` | Full metrics, stability, error analysis, importance mapping |
| `reports/MITIGATION_STRATEGY.md` | All 17 mitigations, rejected controls, citation provenance |
| `reports/AI_USAGE_LOG.md` | The detailed AI usage log kept as the work happened |
| `notebooks/IT113_walkthrough.ipynb` | Interactive walkthrough; imports the project's modules, saved with outputs |

## Appendix C — References

Primary standards and frameworks cited in the mitigation strategy. Citation provenance —
which of these was verified against a primary source during the work and which is cited at
family level — is recorded in that document.

- NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for
  Cybersecurity Risk Management: A CSF 2.0 Community Profile* (April 2025), which superseded
  Rev. 2.
- NIST SP 800-177 Rev. 1, *Trustworthy Email*.
- NIST SP 800-63B, *Authentication and Lifecycle Management*, on phishing resistance.
- NIST Cybersecurity Framework 2.0.
- CIS Critical Security Controls v8, Control 9 (Email and Web Browser Protections) and
  Control 14 (Security Awareness and Skills Training).
- ISO/IEC 27001:2022, Annex A.
- MITRE ATT&CK, T1566 Phishing and T1078 Valid Accounts.
- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 8617 (ARC), and RFC 9989, 9990 and 9991 (DMARC,
  May 2026), which obsolete RFC 7489.

**Datasets.** Jose Nazario, *Phishing Corpus*, `https://monkey.org/~jose/phishing/`, CC-BY-4.0.
Apache SpamAssassin Public Corpus, `https://spamassassin.apache.org/old/publiccorpus/`.

## Appendix D — The full mitigation set

All seventeen, each with the measured finding it answers and its framework citation. The full
entries — owner, cost, disruption and residual risk per mitigation, plus the nine rejected
controls and the citation-provenance record — are in `reports/MITIGATION_STRATEGY.md`.

| ID | Mitigation | Answers | Framework |
|---|---|---|---|
| M-01 | Phishing-resistant MFA (FIDO2/WebAuthn) on mail and SSO | Credential harvesting, lift 76.6 | NIST SP 800-63B-4 §3.2.5; CSF PR.AA; ATT&CK M1032 → T1078 |
| M-02 | Publish SPF and DKIM; stage DMARC to enforcement | **Not evidenced by this corpus** — headers discarded | NIST SP 800-177r1; RFC 7208, 6376, 9989; CIS 9.5 |
| M-03 | Quarantine HTML, SVG and double-extension attachments | Attachments: 13.68 % vs 0.67 %; 25 of 28 are `.html` | CIS 9.6, 9.7; ISO/IEC 27001:2022 A.8.7; ATT&CK T1566.001 |
| M-04 | Internal-impersonation banner driven by role titles | Authority impersonation, lift 11.35; the “IT Manager” miss | CSF DE.CM; CIS Control 9 |
| M-05 | Out-of-band verification for payment and bank-detail changes | Invoice and payment fraud, lift 39.7 | CSF GOVERN; ISO/IEC 27001:2022 A.5 |
| M-06 | Awareness training built on the measured patterns | §4.3 and §4.4 collectively; prose-style fraud | CIS 14.1, 14.2, 14.3, 14.9; ISO A.6.3; CSF PR.AT |
| M-07 | One-click report-phish button with a named triage owner | Recall 0.8917 ± 0.0466 — the model will miss some | NIST SP 800-61r3; CIS 14.6; ISO A.6.8; CSF RS.MA |
| M-08 | Run the classifier at threshold 0.40, quarantining | 12 delivered at 0.50 against 3 at 0.40 | CSF DE.CM; NIST SP 800-61r3 |
| M-09 | Never alert on urgency alone | All five false positives fired urgency | CSF DE.AE |
| M-10 | Configure a release path; show which indicators fired | Withheld mail is renewal and membership reminders | CSF RS.MA; NIST SP 800-61r3 |
| M-11 | Retrain on the organisation's own benign mail | The 2003 benign class; the 98.27 % leaking model | CSF ID.IM |
| M-12 | Monitor recall drift; treat a stable score as suspicious | Recall 0.8462–0.9481 across splits | NIST SP 800-61r3; CSF ID.IM, DE.CM |
| M-13 | Credential-compromise playbook, triggered by a report | Credential harvesting; AiTM token theft after MFA | NIST SP 800-61r3; CSF RS.AN, RC.RP; ISO A.5 |
| M-14 | DNS filtering now; link rewriting as a costed decision | Lookalike and opaque hosts, lift 2.0 | CIS 9.2, 9.3; CSF PR.IR, DE.CM; ATT&CK T1566.002 |
| M-15 | Quarterly lexicon review against reported misses | Four portal invitations and three one-word misses | NIST SP 800-61r3; CSF ID.IM |
| M-16 | Flag external reply-prefixed mail with no thread headers | 34 of 35 phishing lack `In-Reply-To`, against 149 of 980 | CSF DE.AE; CIS Control 9 |
| M-17 | Tag share notifications whose sender is not the provider | File-share lure, lift 138.4 — the highest measured | CSF DE.AE; CIS Control 9; ATT&CK T1566.002 |

**Eleven of the seventeen — M-01 to M-07, M-13, M-14, M-16 and M-17 — work whether or not the
model runs.** That is the deliberate response to §6.3: a detector whose recall ranges from 0.85
to 0.95 must be compensated by controls that do not depend on it.

**Nine further controls are rejected**, seven on measurements from this corpus — including any
rule treating “contains a link” as suspicious (§4.5), brand-keyword blocking at lift 1.83, and
deceptive-link detection as a standalone rule at lift 0.88 — and two on judgement rather than
measurement, which are marked as such rather than dressed up as findings.
