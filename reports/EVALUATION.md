# Evaluation & Interpretation

**Project:** AI/ML-Based Vulnerability Assessment and Threat Analysis System (IT113)
**Milestone:** M3 · **Date:** 2026-11-20
**Reproduce:** `python -m scripts.evaluate` · **Evidence:** `reports/model/evaluation.json`,
`reports/model/errors.md`, `reports/model/confusion_matrix.png`, `reports/model/threshold_curve.png`

Model under evaluation: TF-IDF + 12 security features → logistic regression
(`reports/MODEL_DEVELOPMENT.md`). Held-out split: **413 messages, 85 phishing (20.6 %)**,
campaign-aware so no resend of a training message is scored as held out.

---

## 1. Why accuracy is not the headline

On this test split, a classifier that predicts "legitimate" for every message scores
**79.42 % accuracy** — and catches nothing. Accuracy on a corpus that is 20.6 % positive
rewards silence, so the reported metrics are precision, recall and F1 **on the phishing
class**, with the confusion matrix beside them.

The two error types are not interchangeable:

- a **false negative** is a phishing message delivered to a person's inbox — the attack
  reaches its target, and the only remaining control is the reader;
- a **false positive** is legitimate mail withheld — a missed invoice, a delayed reply,
  and, repeated often enough, an operator who stops trusting the filter.

Those costs are not equal and their ratio is an organisational judgement, so §4 reports
the decision threshold across a range of ratios instead of assuming one.

## 2. Held-out performance at the default threshold

| Metric | Value |
|---|---|
| Accuracy | 0.9588 |
| Precision (phishing) | 0.9359 |
| Recall (phishing) | 0.8588 |
| F1 (phishing) | 0.8957 |

|  | predicted legitimate | predicted phishing |
|---|---|---|
| **actually legitimate** | 323 correctly delivered | **5 blocked** |
| **actually phishing** | **12 delivered** | 73 caught |

*Interpretation.* Out of 85 phishing messages that reached this inbox, the model would
have stopped 73 and let 12 through, while withholding 5 of 328 legitimate messages
(1.5 %). In security terms that is a useful but not sufficient control: one in seven
phishing messages still arrives, so the model is a filter in front of a human, never a
replacement for user training or for the mail-authentication controls in
`[[MitigationStrategy]]`.

Note that 0.9588 accuracy sits well below the 0.9827 the leaking model reported in M2
(`MODEL_DEVELOPMENT.md` §3), and below the >0.99 that `[[Evaluation]]`'s own notes flag as
a leakage signal rather than a success.

## 3. Stability

Five repeated campaign-aware hold-outs (seeds 42, 7, 13, 2024, 99):

| Metric | Mean | Std | Min | Max |
|---|---|---|---|---|
| Accuracy | 0.9690 | 0.0109 | 0.9581 | 0.9802 |
| Precision (phishing) | 0.9461 | 0.0132 | 0.9296 | 0.9600 |
| Recall (phishing) | 0.8917 | 0.0466 | 0.8462 | 0.9481 |
| F1 (phishing) | 0.9177 | 0.0289 | 0.8859 | 0.9481 |

*Interpretation.* Precision is stable (±0.013); **recall is the unstable metric**
(±0.047, range 0.846–0.948), which matters because recall is the security-critical one.
Depending on the split, between 5 % and 15 % of phishing gets through. The headline split
(seed 42, F1 0.8957) is near the bottom of the range, so §2 is a mildly pessimistic single
sample rather than a flattering one.

Repeated hold-out is used instead of k-fold because the split must hold two properties at
once — stratified on a 20 % positive class, and whole campaigns on one side — and
sklearn's grouped splitters do not stratify. `StratifiedGroupKFold` was measured producing
a fold 72.5 % positive against a 19 % base rate (`[[30_DECISIONS]]` DEC-008), so the
project's own splitter is re-run under five seeds instead.

## 4. Choosing the threshold from the cost of being wrong

0.5 is an arbitrary default, and on this model it is simply a worse operating point than
the alternatives:

| FN:FP cost | Threshold | Precision | Recall | Phish delivered | Legitimate blocked |
|---|---|---|---|---|---|
| (default) | 0.50 | 0.9359 | 0.8588 | 12 | 5 |
| 1:1 | 0.42 | 0.9318 | 0.9647 | **3** | 6 |
| 5:1 | 0.42 | 0.9318 | 0.9647 | 3 | 6 |
| 10:1 | 0.28 | 0.8400 | 0.9882 | **1** | 16 |
| 25:1 | 0.28 | 0.8400 | 0.9882 | 1 | 16 |

*Interpretation.* Moving from 0.50 to **0.42 stops nine more phishing messages for one
additional blocked legitimate message** (12 → 3 delivered, 5 → 6 blocked). It is not free
— one more person loses a legitimate message — but a 9-for-1 exchange is favourable at
*any* cost ratio from 1:1 upward, which is why the cost-optimal threshold is already below
0.5 even when the two errors are weighted equally. Going further to 0.28 buys two more
catches for ten more blocked messages; that trade is only worth it if a delivered phish is
judged to cost at least ten withheld messages.

**Recommendation:** operate at **0.42**. It is the cost-optimal point for every ratio from
1:1 to 5:1, it is better on every aggregate metric than the default (F1 0.9480 against
0.8957, accuracy 0.9782 against 0.9588), and it keeps the blocked-legitimate rate at 1.8 %
(6 of 328), which is defensible to the people whose mail is being withheld. A deployment
that quarantines rather than deletes could justify 0.28; one that deletes should not.

All figures in this section come from one split's scores, so the threshold is indicative,
not calibrated. A deployment would re-derive it on its own traffic.

## 5. Error analysis

### False negatives — 12 phishing messages delivered

Median length 132 words; **7 of the 12 fired no attack pattern at all**; 9 carried a URL.
Four distinct failure modes, each with a cited message:

1. **Non-English phishing.** `20240128034443427777@wvbflyh.cn` (score 0.415) is a
   Japanese SMBC bank credential-reauthentication notice, 26 words; another
   (`26372024015301B4A2F85FCD-…@iguyfydraerstdfygufdtrserdtfhjhgfcfng.com`, score 0.449)
   is Chinese, 24 words. Every pattern lexicon in `src/patterns.py` is English, and the
   TF-IDF vocabulary is dominated by English, so these are nearly invisible. This is the
   clearest actionable gap: the model's coverage is the language of its corpus.
2. **Phishing written as natural correspondence.**
   `4uoofykr7aus…@tracking.unicornexpmail.shop` (score 0.285), subject *"Request for
   Reimbursement"*, opens *"Dear Sir/Ma'am, I, Stefan Heidrich, write this letter to you
   to request a refund"* — 96 words of plausible prose, no pattern fired. Advance-fee and
   refund fraud imitates ordinary business correspondence, which is exactly what the
   model has learned to call legitimate (§6).
3. **Authority impersonation the lexicon misses.**
   `20240911201211.8DA7F821EA4A90CC@medwayus.net` (score 0.432) says *"This is the IT
   Manager for monkey.org"*. `pattern:authority_impersonation` matches "IT support", "IT
   department" and "help desk" but not "IT Manager", so the strongest cue in the message
   went unmeasured. A direct, cheap fix for M4's recommendations: the lexicon needs role
   *titles*, not only department names.
4. **Lures whose only cue is a weak pattern.** `…@septifix.best` (score 0.195, *"Sorry we
   missed you! Schedule your next delivery date."*) and `…@medicinalgardenkit.za.com`
   (score 0.330, *"Extend your account for free"*) fired only `delivery_pretext`
   (lift 1.16) and `urgency_deadline_pressure` (lift 6.39) respectively — patterns the
   assessment already published as weak or non-discriminative. The model is correctly
   unconvinced by them; the consequence is that this family of lure gets through.

### False positives — 5 legitimate messages withheld

Median length 209 words; **all five fired `pattern:urgency_deadline_pressure`**, and
nothing else of weight:

1. `7910726.0.27May2002215326@mp.opensrs.net` (score 0.786) — an automated domain
   **renewal reminder**: *"due to expire within the next 60 days … please contact"*.
2. `E17wX3l-0004o7-00@usw-sf-list2.sourceforge.net` (score 0.625) — a SourceForge
   **mailing-list membership reminder** with password-reminder language.
3. and 4. `OneIncomeLiving-1412@groups.msn.com` and `OneIncomeLiving-1405@groups.msn.com` (0.581, 0.552)
   — MSN Groups **discussion notifications**, whose "New Message … Reply to Sender"
   structure is the same transactional shape as a file-share lure.
5. `D0A7D6543169D3119B3E00902789397E044219E7@oasis006.msc.ie` (score 0.505) — *"[ILUG]
   Quake 3"*, a genuine support question whose troubleshooting language tripped the
   urgency lexicon.

*Interpretation.* The false positives are not noise: they are **legitimate mail that
genuinely shares the phishing register** — expiry notices, membership reminders and
transactional notifications. Urgency is the single pattern responsible for all five, and
it is the lowest-lift of the strong patterns (6.39 against 138.4 for the file-share lure).
**Finding for `[[MitigationStrategy]]`: never alert on urgency alone.** Required in
combination with a credential, file-share or payment cue it is valuable; on its own it
blocks renewal reminders.

## 6. Feature importances, mapped back to the attack patterns

Coefficients of the 12 security features, beside the prevalence lift each pattern scored
in M1:

| Feature | Coefficient | Measured lift | Assessment § |
|---|---|---|---|
| `pattern:file_share_lure` | +2.285 | 138.4 | 3B |
| `pattern:credential_harvesting` | +2.217 | 76.6 | 3A |
| `pattern:invoice_payment_fraud` | +1.799 | 39.7 | 3C |
| `pattern:urgency_deadline_pressure` | +1.607 | 6.4 | 3D |
| `pattern:authority_impersonation` | +1.343 | 11.4 | 3E |
| `link:recipient_in_url` | +1.222 | 4.8 | 3G |
| `pattern:delivery_pretext` | +0.536 | 1.2 | 4 (rejected) |
| `pattern:lookalike_or_opaque_link` | +0.290 | 2.0 | 3G |
| `pattern:brand_impersonation` | +0.284 | 1.8 | 4 (rejected) |
| `link:text_host_mismatch` | +0.179 | 0.88 | 3G |
| `pattern:callback_lure_phone_number` | +0.021 | 1.2 | 4 (rejected) |
| `len:log_words` | **−4.361** | — | §2 baseline |

**The model's weights agree with the assessment's measurements.** Spearman rank
correlation between coefficient and measured lift across the nine patterns is
**ρ = 0.912 (p = 0.0006, n = 9)**. The three patterns the assessment published as
*rejected* (brand mention, delivery pretext, callback cue) are the three the model almost
ignores, and the two it weights most are the two with the highest measured lift. The
learned model is therefore not a black box that happens to work: it concentrates on the
indicators the vulnerability assessment documented, in nearly the same order.

Two readings require care:

- **`urgency` outranks `authority` despite a lower lift** (6.4 against 11.4) because it is
  far more frequent (29.6 % of phishing against 4.2 %). Lift measures how distinctive a
  cue is; a coefficient also reflects how often it is available. §5 shows the cost of that
  weight: every false positive came through it.
- **`len:log_words` dominates every other feature** at −4.361. Message brevity is the
  single strongest security feature, which is consistent with the assessment's §2 finding
  (median 86 words against 180) — but it is also the feature most entangled with the
  corpus pairing, since the benign class is long human discussion threads. It is doing
  real work and should be treated as partly a source artifact.

The strongest **lexical** weights toward phishing are `your` +2.47, `account` +1.89,
`emailaddr` +1.79, `urltoken emailaddr` +1.68, `please` +1.52, `urltoken urltoken` +1.45
— second-person address, account vocabulary, politeness and link structure, which is a
recognisable phishing register. Toward legitimate they are `it` −1.40, `that` −1.11,
`but` −1.08, `the` −1.08, `re` −1.05, `wrote` −0.96: ordinary conversational English.

## 7. Strengths

- Recall of 0.86–0.96 (threshold-dependent) at precision above 0.93 on messages that had
  already evaded 2024-era perimeter filtering.
- Interpretable: every coefficient maps to a named indicator, and the ranking reproduces
  the independent prevalence analysis (ρ = 0.912).
- Honest about its own floor: twelve hand-built features with no vocabulary at all score
  F1 0.620 (`MODEL_DEVELOPMENT.md` §4), so the model is not merely a corpus fingerprint.
- Cheap: trains in seconds on a laptop, needs no GPU, no API and no network, and can run
  inside a mail gateway without sending message content to a third party.

## 8. Limitations

1. **The corpus pairing inflates the result.** The benign class is 2003 SpamAssassin mail
   and the phishing class is 2024 (DEC-005). Headers are discarded and corpus identity,
   footers and list tags are stripped (DEC-007), but the benign class remains human
   discussion while the phishing class is machine-generated solicitation. Some of the
   separation measured here is that difference, and §6's `len:log_words` weight is where
   it shows most clearly. **Treat every figure as an upper bound.**
2. **Dataset age.** The benign class is 23 years old. Legitimate mail in 2026 looks
   nothing like 2003 mailing lists, so precision against modern inbox traffic is untested.
3. **English only.** Two of twelve false negatives were Japanese and Chinese phishing that
   the model barely scored. Its coverage is the language of its training data.
4. **Single-recipient corpus.** The phishing is one researcher's inbox: opportunistic
   campaigns, not targeted spear-phishing against a named organisation. The strongest
   structural feature, `link:recipient_in_url`, is partly a property of that collection
   method (`MODEL_DEVELOPMENT.md` §2).
5. **No adversarial evaluation.** Every message was written against the defences of its
   day, not against this model. The features are published in this repository, and most
   are trivially evadable: the pattern lexicons are keyword lists, so synonym substitution,
   homoglyphs (already present and unlabelled in the vocabulary), image-only messages or
   padding a message to 200 words would each degrade detection. A keyword-and-register
   model should be assumed to lose to an attacker who reads it.
6. **Threshold not calibrated.** §4's 0.42 comes from one split's scores.
7. **Residual non-attack signal** remains in the model and should be assumed to inflate
   results slightly: Spanish tokens (only the phishing class has them) and MIME/flattening
   residue (`cid`, `base64`, `png`).

## 9. Real-world applicability

As built, this is **a scoring component, not a product**. A defensible deployment would:

- place it after SPF/DKIM/DMARC and reputation filtering, scoring only what survives, and
  **quarantine rather than delete** at the operating threshold — §5 shows the withheld
  mail is renewal reminders and list notifications, which people need;
- retrain on the organisation's own benign traffic before trusting any number here, which
  removes limitations 1–3 at a stroke and is the single highest-value change;
- surface *which* indicators fired, not a score. §6 makes that possible, and §5 shows why
  it matters: "urgency only" is a weak alert, while "urgency + credential request + link"
  is a strong one;
- monitor recall drift explicitly. §3 shows recall is the unstable metric even across
  splits of one corpus; against live campaigns it will decay as wording shifts.

What it should **not** be used for: automatic deletion, a compliance claim of phishing
protection, or any decision about a person. The 12 delivered phishing messages in §5 are
the reason the human-facing controls in `[[MitigationStrategy]]` are not optional.
