# Evaluation & Interpretation

**Project:** AI/ML-Based Vulnerability Assessment and Threat Analysis System (IT113)
**Milestone:** M3 · **Date:** 2026-11-20
**Reproduce:** `python -m scripts.evaluate` · **Evidence:** `reports/model/evaluation.json`,
`reports/model/errors.md`, `reports/model/confusion_matrix.png`, `reports/model/threshold_curve.png`

Model under evaluation: TF-IDF + 12 security features → logistic regression
(`reports/MODEL_DEVELOPMENT.md`). Held-out split: **413 messages, 85 phishing (20.6 %)**,
campaign-aware so no resend of a training message is scored as held out.

An independent code review of this milestone found one critical and eight important defects
— all in the claims, none in the code. §10 lists what changed; the short version is that
§5 and §6 were tidier than the data, and the corrected findings are more interesting than
the tidy ones.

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

*Interpretation.* Precision is stable (±0.0132); **recall is the unstable metric**
(±0.0466, range 0.8462–0.9481), which matters because recall is the security-critical one.
Depending on the split, between 5 % and 15 % of phishing gets through. The headline split
(seed 42, F1 0.8957) is near the bottom of the range, so §2 is a mildly pessimistic single
sample rather than a flattering one.

**How much weight this spread carries.** Repeated hold-out is a legitimate stability check
but it is weaker than k-fold cross-validation in three measured ways, and the numbers above
should be read with all three in mind:

- The five held-out sets **overlap** (pairwise 16.79 %–23.95 % of each set), so the five
  estimates are not independent, which biases the sample standard deviation downward.
- **655 of 2,024 messages (32.36 %) are never held out in any of the five runs**, where
  5-fold cross-validation would score every message exactly once.
- A standard deviation from five samples is itself imprecise: a 95 % confidence interval
  for the true recall standard deviation runs roughly 0.028–0.134, so "±0.0466" could be
  three times wider.

The positive rate also drifts slightly between splits (0.2058 for seed 42 against
0.1901–0.1921 for the others), so precision is not measured at a perfectly constant
prevalence.

k-fold is not used because the split must hold two properties at once — stratified on a
20 % positive class, and whole campaigns on one side — and no sklearn grouped splitter
stratifies. `StratifiedGroupKFold` was measured producing a fold 72.5 % positive against a
19 % base rate (`[[30_DECISIONS]]` DEC-008), so the project's own splitter is re-run under
five seeds instead.

## 4. Choosing the threshold from the cost of being wrong

0.5 is an arbitrary default. The cost-minimising thresholds, for a range of judgements
about how much worse a delivered phish is than a withheld legitimate message:

| FN:FP cost | Threshold | Precision | Recall | Phish delivered | Legitimate blocked |
|---|---|---|---|---|---|
| (default) | 0.50 | 0.9359 | 0.8588 | 12 | 5 |
| 1:1 | 0.4039 | 0.9318 | 0.9647 | **3** | 6 |
| 5:1 | 0.4039 | 0.9318 | 0.9647 | 3 | 6 |
| 10:1 | 0.2808 | 0.8400 | 0.9882 | **1** | 16 |
| 25:1 | 0.2808 | 0.8400 | 0.9882 | 1 | 16 |

The thresholds are reported as **midpoints between adjacent achievable scores**, not as
observed scores. That is deliberate and was a review finding: every optimum of a
`score >= threshold` sweep lands exactly on some message's score, and the first version of
this section recommended "0.42" when the true optimum was 0.415120 — the score of a
held-out Japanese phishing message. Published to two decimals, the recommendation crossed
that message and delivered it, so the metrics printed beside the recommendation (recall
0.9647, 3 delivered) belonged to a threshold nobody would have set. At 0.42 the real
figures were recall 0.9529 and 4 delivered. The midpoint 0.4039 rounds safely to 0.40.

*Interpretation.* Moving from 0.50 to **0.4039 stops nine more phishing messages for one
additional blocked legitimate message** (12 → 3 delivered, 5 → 6 blocked). It is not free —
one more person loses a legitimate message — but a 9-for-1 exchange is favourable at *any*
cost ratio from 1:1 upward, which is why the optimum is already below 0.5 even when the two
errors are weighted equally.

The step to 0.2808 catches two more phishing messages for ten more blocked ones. The
break-even is exactly **5:1**: cost at 0.4039 is `3r + 6` and at 0.2808 is `1r + 16`, which
are equal at r = 5, so 0.2808 is the better choice for every ratio above 5 — which is why
5:1 shows as a tie in the table rather than as a preference for the higher threshold.

**Recommendation:** operate at **0.40**. It is cost-optimal for ratios from 1:1 up to 5:1
(tied with 0.2808 at exactly 5:1), it is better on every aggregate metric than the default
(F1 0.9480 against 0.8957, accuracy 0.9782 against 0.9588), and it keeps the
blocked-legitimate rate at 1.8 % (6 of 328), which is defensible to the people whose mail
is withheld. An organisation that prices a delivered phish above five withheld messages
should use 0.28 instead, and should quarantine rather than delete at that setting.

All figures here come from one split's scores, so the threshold is indicative, not
calibrated. A deployment would re-derive it on its own traffic.

## 5. Error analysis

All 17 held-out errors are listed in `reports/model/errors.md`; the modes below account for
every one of the 12 false negatives. Median false-negative length 132 words; **7 of the 12
fired no attack pattern at all**; 9 carried a URL. Two messages
(`5781d8ce-2ae1-4aa1-bcd0-5f73463eb2c4@mtasv.net` and
`3a683a27-a6dc-40d8-aff3-b2b9a4ba2521@mtasv.net`) are the same campaign, so the 12 misses
are 11 distinct lures.

### False negatives — 12 phishing messages delivered

**A. Portal and file-share invitations the lure pattern does not match (4 of 12).**
`pattern:file_share_lure` carries the highest measured lift in the project (138.4) and the
largest coefficient (+2.2855), and it misses this entire family:

- `20240312144842.E6963EE9AFC0BC57@inshieldnt.com` (0.464) — *"You have a Document Via
  DOCUSIGN"*, body *"Kindly view the attached document"*. The pattern's branch is
  `view (?:the )?(?:document|file)`, which cannot span "view **the attached** document".
- `JoslrPruZR3tJm6zhgkVIA@notifications.google.com` (0.483) — *"Invitation to join …
  MEETING WITH WITTHH"*. "Invitation to join" is not in the pattern.
- both `@mtasv.net` messages (0.492, 0.493) — *"NET FIIX has invited you to the client
  portal"*. "Has invited you" is not in the pattern either.

All four score 0.46–0.49, i.e. just under the default threshold and **all four are caught
at the recommended 0.40**. This is the cheapest available improvement: three phrases added
to one regex.

**B. Homoglyph obfuscation (2 of 12, the `@mtasv.net` pair, also counted in A).** Each
carries **119 Cyrillic characters** substituted into English words (*"Аutоmаtіс
рауmеnt"* with Cyrillic А, u, t, о, m, а, і, с). Every such word is a distinct token to the
vectorizer, so the phishing register in §6 is invisible in them. `[[FeatureEngineering]]`'s
rule that a feature nobody can name cannot become a finding applies directly: homoglyph
substitution is a real, named attack technique and deserves an explicit feature rather than
being scattered across unnamed vocabulary.

**C. Pattern vocabulary near-misses in high-lift patterns (3 of 12).** The lexicons are
one word away from firing:

- `20240119063318.424326C79E742877@reco-transformers.com` (0.480) — *"Swift copy of USD
  15945.75"*. `invoice_payment_fraud` matches `swift code`, not `swift copy`. **No pattern
  fires at all** on this message.
- `1a789d06-9018-f64b-670e-54919a783f3b@petloverschat.com` (0.486) — *"re: required: update
  your information"* with *"Your account is suspended"*. `credential_harvesting`'s
  `[^.\n]{0,40}` bridge cannot cross the newline between subject and body, and
  `urgency_deadline_pressure` requires "will be suspended", not "is suspended".
- `20240911201211.8DA7F821EA4A90CC@medwayus.net` (0.432) — *"This is the IT Manager for
  monkey.org"*. `authority_impersonation` matches "IT support" and "IT department" but not
  the role **title** "IT Manager".

**D. Long messages, where the length feature overwhelms the evidence (2 of 12).** These are
the two lowest-scoring false negatives and the two longest, and the cause is not the weak
patterns they fired but `len:log_words`:

| message | words | `len:log_words` contribution | all security | TF-IDF | logit |
|---|---|---|---|---|---|
| `or3i1eqvcidtpwmp-…@septifix.best` (0.195) | 400 | **−2.721** | −2.185 | −0.043 | −1.418 |
| `rjrvro88k7tiizl6-…@medicinalgardenkit.za.com` (0.330) | 442 | **−2.766** | −1.159 | −0.362 | −0.710 |

The security lesson is therefore not "this family of lure gets through" but **padding a
lure to 400 words evades the model** — the same conclusion §8.5 reaches about evasion, from
the other direction.

**E. Non-English phishing (2 of 12).** `20240128034443427777@wvbflyh.cn` (0.415) is a
Japanese SMBC credential-reauthentication notice, 26 words;
`26372024015301B4A2F85FCD-4146ECB9E1@iguyfydraerstdfygufdtrserdtfhjhgfcfng.com` (0.449) is
Chinese, 24 words. Neither fires any pattern, because every lexicon in `src/patterns.py` is
English.

Two things keep this from being the headline gap it first appears to be: these are the
**4th and 6th highest-scoring** of the 12 false negatives — three English misses score lower
— and the Japanese message **is caught at the recommended 0.40 threshold**. The model is not
blind to them; it is merely unconvinced, and their shortness (24–26 words) works in their
favour through `len:log_words`. The real exposure is that nothing in the feature set
*addresses* non-English phishing, so performance on a multilingual mail stream is untested
rather than merely degraded.

**F. Phishing written as ordinary correspondence (1 of 12).**
`4uoofykr7aus.HPeLQ3AFoM8b2bc6rmt11Q2@tracking.unicornexpmail.shop` (0.285), subject
*"Request for Reimbursement"*, opens *"Dear Sir/Ma'am, I, Stefan Heidrich, write this letter
to you to request a refund"* — 96 words of plausible prose, no pattern fired. Advance-fee
and refund fraud imitates ordinary business correspondence, which is exactly what the model
has learned to call legitimate (§6).

### False positives — 5 legitimate messages withheld

Median length 209 words; **all five fired `pattern:urgency_deadline_pressure`**, and one
(the SourceForge reminder) additionally fired `delivery_pretext`:

1. `7910726.0.27May2002215326@mp.opensrs.net` (0.786) — an automated domain **renewal
   reminder**: *"due to expire within the next 60 days … please contact"*.
2. `E17wX3l-0004o7-00@usw-sf-list2.sourceforge.net` (0.625) — a SourceForge **mailing-list
   membership reminder** with password-reminder language.
3. and 4. `OneIncomeLiving-1412@groups.msn.com` and `OneIncomeLiving-1405@groups.msn.com`
   (0.581, 0.552) — MSN Groups **discussion notifications**, whose "New Message … Reply to
   Sender" structure is the same transactional shape as a file-share lure.
5. `D0A7D6543169D3119B3E00902789397E044219E7@oasis006.msc.ie` (0.505) — *"[ILUG] Quake 3"*,
   a genuine support question whose troubleshooting language tripped the urgency lexicon.

*Interpretation.* The false positives are not noise: they are **legitimate mail that
genuinely shares the phishing register** — expiry notices, membership reminders and
transactional notifications. Urgency is the pattern common to all five, and it is the
lowest-lift of the strong patterns (6.4 against 138.4 for the file-share lure).
**Finding for `[[MitigationStrategy]]`: never alert on urgency alone.** Required in
combination with a credential, file-share or payment cue it is valuable; on its own it
blocks renewal reminders. The arithmetic supports this directly — removing urgency's
contribution drops all five below the decision boundary (0.786 → 0.424, 0.625 → 0.251,
0.581 → 0.218, 0.552 → 0.198, 0.505 → 0.170). Those are the sigmoid of each message's logit
less urgency's coefficient of 1.6067, which is its *full* contribution here: the pattern
features are binary and the scaler maps them to [0, 1], so a fired pattern contributes
exactly its coefficient.

## 6. Feature importances, mapped back to the attack patterns

| Feature | Coefficient | Mean &#124;contribution&#124; | Measured lift | Assessment § |
|---|---|---|---|---|
| `pattern:file_share_lure` | +2.2855 | 0.0553 | 138.4 | 3B |
| `pattern:credential_harvesting` | +2.2171 | 0.0537 | 76.6 | 3A |
| `pattern:invoice_payment_fraud` | +1.7989 | 0.0305 | 39.7 | 3C |
| `pattern:urgency_deadline_pressure` | +1.6067 | 0.1439 | 6.4 | 3D |
| `pattern:authority_impersonation` | +1.3426 | 0.0195 | 11.4 | 3E |
| `link:recipient_in_url` | +1.2218 | 0.0858 | 4.8 | 3G |
| `pattern:delivery_pretext` | +0.5360 | 0.0441 | 1.2 | 4 (rejected) |
| `pattern:lookalike_or_opaque_link` | +0.2899 | 0.0105 | 2.0 | 3G |
| `pattern:brand_impersonation` | +0.2836 | 0.0522 | 1.8 | 4 (rejected) |
| `link:text_host_mismatch` | +0.1793 | 0.0024 | 0.88 | 3G |
| `pattern:callback_lure_phone_number` | +0.0215 | 0.0009 | 1.2 | 4 (rejected) |
| `len:log_words` | **−4.3612** | **2.3266** | — | §2 baseline |

**Coefficients are not effect sizes here, and the mean contribution column is why.** The
security block is scaled to [0, 1] while TF-IDF values are L2-normalised and mostly under
0.1, so a coefficient from one block cannot be compared with one from the other. Measured
on the held-out split, `len:log_words` moves the logit by **2.33 on average — more than the
entire 50,000-term lexical block combined (1.86)**, and the largest single lexical term
moves it by 0.041. A reader comparing "+2.47 for `your`" with "−4.36 for length" would
conclude the lexical register dominates; the opposite is true. Note also that
`link:text_host_mismatch`'s +0.1793 is the effect of going from 0 to 5 deceptive anchors
(≈0.036 each), not of a binary flag like its table neighbours.

**The weights rank the patterns in nearly the order M1 measured their prevalence.**
Spearman rank correlation between coefficient and measured lift across the nine patterns is
**ρ = 0.912**, with an exact two-sided permutation p of **0.0014** over all 9! orderings.
(`scipy.stats.spearmanr`'s t-approximation reports 0.0006, which is about twice as
optimistic as the exact test at n = 9; the exact figure is the one to quote.)

**What that correlation is and is not.** It is a **consistency check, not independent
confirmation.** The lifts and the coefficients are computed from the same 2,024 messages
through the same regexes — `src/patterns.py` says so explicitly, and sharing one definition
is deliberate — and a logistic coefficient on a binary feature is close to a re-estimate of
that feature's class-conditional prevalence ratio on that corpus. Rank agreement is
therefore nearly a mathematical consequence of the construction. What it does establish is
that nothing in the pipeline **broke** the correspondence: the model did not route around
the documented indicators, and the features named in the assessment are the ones carrying
the weights. It is also a standing regression check — if that correlation collapses in a
later run, something upstream has changed. With n = 9 and only 8 distinct lift values, and
with Spearman discarding magnitude entirely, it says nothing about whether a lift-138
pattern is weighted proportionally to a lift-6 one.

Two readings require care:

- **`urgency` outranks `authority` despite a lower lift** (6.4 against 11.4) because it is
  far more frequent (29.6 % of phishing against 4.2 %), and by mean contribution it is the
  largest of all the pattern features (0.1439). Lift measures how distinctive a cue is; a
  coefficient also reflects how often it is available. §5 shows the cost of that weight:
  every false positive came through it.
- **The three patterns the assessment published as rejected are not quite the three the
  model ignores.** The three smallest coefficients are `callback_lure_phone_number`
  (+0.0215), `brand_impersonation` (+0.2836) and `lookalike_or_opaque_link` (+0.2899) — and
  `lookalike_or_opaque_link` is a *kept* §3G pattern, while the rejected
  `delivery_pretext` (+0.5360) sits above both. The correspondence is close but one pattern
  off in each direction, and `brand_impersonation` carries a larger mean contribution
  (0.0522) than several patterns with bigger coefficients because it fires so much more
  often.

The strongest **lexical** weights toward phishing are `your` +2.47, `account` +1.89,
`emailaddr` +1.79, `urltoken emailaddr` +1.68, `please` +1.52, `urltoken urltoken` +1.45 —
second-person address, account vocabulary, politeness and link structure, a recognisable
phishing register, though each contributes little individually (§6 above). Toward legitimate
they are `it` −1.40, `that` −1.11, `but` −1.08, `the` −1.08, `re` −1.05, `wrote` −0.96:
ordinary conversational English.

## 7. Strengths

- Recall of 0.86 at the default threshold and 0.96 at the recommended one, at precision
  above 0.93, on messages that had already evaded 2024-era perimeter filtering.
- Interpretable: every coefficient maps to a named indicator, and the ranking is consistent
  with the prevalence analysis (ρ = 0.912, §6 — a consistency check, not independent
  evidence).
- Honest about its own floor: twelve hand-built features with no vocabulary at all score
  F1 0.620 (`MODEL_DEVELOPMENT.md` §4), so the model is not merely a corpus fingerprint.
- Cheap: trains in seconds on a laptop, needs no GPU, no API and no network, and can run
  inside a mail gateway without sending message content to a third party.

## 8. Limitations

1. **The corpus pairing inflates the result.** The benign class is 2003 SpamAssassin mail
   and the phishing class is 2024 (DEC-005). Headers are discarded and corpus identity,
   footers and list tags are stripped (DEC-007), but the benign class remains human
   discussion while the phishing class is machine-generated solicitation. Some of the
   separation measured here is that difference, and §6's `len:log_words` contribution — more
   than the entire lexical block — is where it shows most clearly. **Treat every figure as
   an upper bound.**
2. **Dataset age.** The benign class is 23 years old. Legitimate mail in 2026 looks nothing
   like 2003 mailing lists, so precision against modern inbox traffic is untested.
3. **English only.** Two of twelve false negatives were Japanese and Chinese phishing that
   no feature in the model addresses (§5E). Its coverage is the language of its training
   data.
4. **Single-recipient corpus.** The phishing is one researcher's inbox: opportunistic
   campaigns, not targeted spear-phishing against a named organisation. The strongest
   structural feature, `link:recipient_in_url`, is partly a property of that collection
   method (`MODEL_DEVELOPMENT.md` §2).
5. **No adversarial evaluation.** Every message was written against the defences of its day,
   not against this model. The features are published in this repository and most are
   trivially evadable: §5D shows padding a lure to 400 words already defeats it, §5B shows
   homoglyph substitution already in use, and the pattern lexicons are keyword lists that
   synonym substitution defeats (§5C shows three live examples where a single word's
   difference was enough). A keyword-and-register model should be assumed to lose to an
   attacker who reads it.
6. **Threshold not calibrated.** §4's 0.40 comes from one split's scores.
7. **Stability is weaker evidence than cross-validation** (§3): five overlapping draws, a
   third of the corpus never held out, and a standard deviation estimated from five samples.
8. **Residual non-attack signal** remains in the model and should be assumed to inflate
   results slightly: Spanish tokens (only the phishing class has them) and MIME/flattening
   residue (`cid`, `base64`, `png`).

## 9. Real-world applicability

As built, this is **a scoring component, not a product**. A defensible deployment would:

- place it after SPF/DKIM/DMARC and reputation filtering, scoring only what survives, and
  **quarantine rather than delete** at the operating threshold — §5 shows the withheld mail
  is renewal reminders and list notifications, which people need;
- retrain on the organisation's own benign traffic before trusting any number here, which
  removes limitations 1–3 at a stroke and is the single highest-value change;
- surface *which* indicators fired, not a score. §6 makes that possible and §5 shows why it
  matters: "urgency only" is a weak alert, while "urgency + credential request + link" is a
  strong one;
- monitor recall drift explicitly. §3 shows recall is the unstable metric even across splits
  of one corpus; against live campaigns it will decay as wording shifts.

What it should **not** be used for: automatic deletion, a compliance claim of phishing
protection, or any decision about a person. The 12 delivered phishing messages in §5 are the
reason the human-facing controls in `[[MitigationStrategy]]` are not optional.

## 10. What the independent review changed

| Finding | Severity | Effect on the published result |
|---|---|---|
| The recommended threshold was an observed score, so rounding it to 0.42 crossed a held-out message and the metrics beside it belonged to a different operating point | **Critical** | Thresholds are now midpoints between achievable scores: 0.4039 and 0.2808, recommended as 0.40 |
| The break-even ratio for the looser threshold was stated as 10:1 | Important | It is **5:1**; 0.28 is better for every ratio above 5 |
| §5's taxonomy described 6 of the 12 false negatives, because `errors.md` printed only the six worst | Important | All 17 errors are now listed, and §5 accounts for all 12 — adding two modes it had missed: four portal/file-share invitations the top-lift pattern does not match, and two homoglyph-obfuscated messages |
| Mode "weak pattern" credited the patterns for two misses the length feature caused | Important | Reframed with the logit decomposition; the lesson is that padding a lure evades the model |
| Non-English phishing described as "nearly invisible" | Important | They are the 4th and 6th highest-scoring misses, and one is caught at the recommended threshold; claim narrowed |
| "The three rejected patterns are the three the model ignores" | Important | False: the three smallest coefficients include a kept pattern, and a rejected one ranks above both |
| ρ = 0.912 presented as independent confirmation, with an optimistic p | Important | Reframed as a consistency check (shared corpus, shared regexes), with the exact permutation p of 0.0014 |
| Coefficients compared across two differently-scaled blocks | Important | Mean absolute contribution added; length outweighs the whole lexical block |
| The ±0.0466 spread quoted with more confidence than five samples support | Important | §3 now states the overlap, the 32.36 % never held out, and the interval on the standard deviation |

Seven further observations were graded Minor; five were fixed in the same pass (the
truncated top-lexical lists, the two missing lift values in the artifact, the
threshold-curve grid missing its own dashed lines, the tautological disjointness assert
replaced by a campaign-straddle check, and `stability()` reloading the corpus). Two are
recorded rather than changed: the 12 false negatives are 11 distinct lures, and
`cost_optimal_threshold` is quadratic in the test-set size, which is irrelevant at 413 rows.
