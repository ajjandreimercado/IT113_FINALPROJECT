# Decisions

Authoritative decision log. AI records entries; humans approve intent-affecting decisions.
See `AGENTS.md` → Ownership.

**ID format:** `DEC-001`, `DEC-002`, …
**Status:** `proposed` | `accepted` | `superseded` | `rejected`

---

## Index

| ID | Status | Date | Title |
|----|--------|------|-------|
| DEC-010 | accepted | 2026-11-20 | A mitigation the corpus cannot evidence says so; citations carry provenance |
| DEC-009 | accepted | 2026-11-20 | Threshold chosen from error cost; stability by repeated hold-out |
| DEC-008 | accepted | 2026-11-20 | Campaign-aware split: resends of one message stay on one side |
| DEC-007 | accepted | 2026-11-20 | Normalize corpus identity and era markers; report a leakage-free floor |
| DEC-006 | accepted | 2026-11-20 | Logistic regression as the chosen model, naive Bayes as the baseline |
| DEC-005 | accepted | 2026-11-20 | Nazario 2024 phishing + SpamAssassin 2003 ham, headers discarded |
| DEC-004 | accepted | 2026-11-20 | Milestone structure mirrors the instructor rubric |
| DEC-003 | accepted | 2026-11-20 | Hybrid brain layout: `systems/code/` + `systems/research/` |
| DEC-002 | accepted | 2026-11-20 | LLMs are a documented analysis assistant, not a runtime dependency |
| DEC-001 | accepted | 2026-11-20 | Phishing email/SMS text classification as the threat domain |

---

## Template

```markdown
### DEC-XXX: Title
- **Status:** proposed
- **Date:** YYYY-MM-DD
- **Reason:**
- **Impact:**
- **Supersedes:** none
```

---

## Decisions

### DEC-010: A mitigation the corpus cannot evidence says so; citations carry provenance
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** Independent review found that M-02 (SPF/DKIM/DMARC) had been traced to two findings
  that cannot support it. `[[DataPipeline]]` discards every header by design (DEC-005), so the
  corpus holds **no** evidence about From-domain spoofing; Assessment §3E measures what phishing
  bodies say and §3C's forged-thread finding measures `In-Reply-To` absence, neither of which DMARC
  inspects. The corpus's phishing also authenticated correctly, so DMARC would have stopped none of
  it. Deleting the mitigation would have been wrong — domain spoofing is a route this corpus is
  blind to, not one it rules out — and keeping the false trace would have broken the
  `[[MitigationStrategy]]` invariant against generic filler.
- **Impact:** Two rules now hold for `reports/MITIGATION_STRATEGY.md`. (a) A control recommended
  without corpus evidence is **labelled as such**, with the reason the corpus cannot measure it; two
  qualify (M-02, and M-17's false-positive cost). Controls declined on judgement rather than
  measurement move to §7.1 for the same reason. (b) Every framework citation carries **provenance**
  (§11): verified against a primary source, or cited at family level because it could not be. ISO/IEC
  27001:2022 Annex A sub-numbers for supplier relationships and incident management are cited at the
  A.5 family level on that basis. The same review found NIST SP 800-61r2 superseded by r3 (April
  2025) after it had been cited ten times, and RFC 7489 obsoleted by RFC 9989/9990/9991 (May 2026) —
  which is why provenance is now recorded rather than assumed.
- **Supersedes:** none

### DEC-009: Threshold chosen from error cost; stability by repeated hold-out
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** Two methodology choices in M3 that an examiner may question.
  (1) **Threshold.** 0.5 is an arbitrary default and measurably a worse operating point here:
  at 0.42 the model delivers 3 phishing messages instead of 12 while blocking 6 legitimate
  messages instead of 5 — not free, but a 9-for-1 exchange that is favourable at any cost
  ratio from 1:1 upward, and better on every aggregate metric (F1 0.9480 against 0.8957).
  The threshold is
  therefore reported as the cost-minimising point across false-negative:false-positive ratios
  of 1:1, 5:1, 10:1 and 25:1, with 0.42 recommended (optimal for 1:1 through 5:1). Fixing a
  single cost ratio would be inventing an organisational judgement the project cannot measure.
  (2) **Stability.** k-fold cross-validation is not used because the split must be stratified
  on a 20 % positive class *and* keep whole campaigns on one side, and no sklearn grouped
  splitter stratifies — `StratifiedGroupKFold` was measured producing a 72.5 %-positive fold
  (DEC-008). Five repeated hold-outs with the project's own splitter give the spread without
  giving up either property.
- **Amended after review (2026-11-20):** two corrections. (a) The threshold must be reported as a
  **midpoint between adjacent achievable scores**, never an observed score: the optimum 0.415120
  was exactly the score of a held-out phishing message, so publishing "0.42" crossed it and the
  metrics quoted beside the recommendation belonged to a different operating point. The
  recommended threshold is **0.4039 (reported as 0.40)**. (b) The break-even against the looser
  0.2808 threshold is **5:1**, not the 10:1 first published: cost 3r + 6 against 1r + 16 are
  equal at r = 5, so 0.28 is better for every ratio above 5.
- **Impact:** `reports/EVALUATION.md` §3-§4 and `reports/model/evaluation.json` carry both.
  Measured spread over five seeds: F1 0.9177 +/- 0.0289, recall 0.8917 +/- 0.0466. Recall is
  the unstable metric and it is the security-critical one, so any single-split recall figure
  must be quoted with that spread. The recommended threshold is indicative, not calibrated: a
  deployment re-derives it on its own traffic. Review also established how much weaker repeated
  hold-out is than k-fold, and `reports/EVALUATION.md` §3 now states it: the five held-out sets
  overlap 16.79-23.95 %, **32.36 % of the corpus is never held out at all**, and a standard
  deviation from five samples has a 95 % confidence interval of roughly 0.028-0.134.
- **Supersedes:** none

### DEC-008: Campaign-aware split: resends of one message stay on one side
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** Independent review measured that campaign resends straddled the plain stratified
  split. `[[DataPipeline]]` deduplicates only messages that are byte-identical after whitespace
  normalization, but a resend differs solely in a tracking URL or reference number — exactly what
  DEC-007's normalization replaces with a placeholder — so 39 rows became identical in the
  modelling text, and at cosine 0.9 a third of held-out phishing had a training twin. Scoring a
  message whose twin was trained on is memorisation reported as generalisation.
- **Impact:** `corpus.split()` groups messages at cosine 0.9 over normalized text
  (1,860 groups over 2,024 rows, largest 11) and draws whole groups per class until each class's
  quota is filled. No campaign straddles the split. `StratifiedGroupKFold` was tried first and
  rejected: its first fold produced a test set 72.5 % positive against a 19 % base rate even with
  every group a singleton, so the split is hand-rolled. Measured cost: F1 0.900 → 0.896, and the
  train/test gap widened to 8 F1 points because the held-out rows are now genuinely unseen.
  The split remains the only one any downstream system may use.
- **Supersedes:** none

### DEC-007: Normalize corpus identity and era markers; report a leakage-free floor
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** The first trained model scored 98.27 % accuracy by identifying the corpus rather
  than the attack. Its strongest weights were the phishing recipient's own name and domain
  (`monkey`, `monkey org`, `jose`), `https` against `http` (2024 against 2003), the literal
  `2024`, and the hostnames of the 2003 mailing lists that make up the benign class — all
  perfect source markers, and all forbidden by the `[[FeatureEngineering]]` invariant against
  dataset-of-origin proxies. DEC-005 removed header leakage; this removes the body-text form of
  the same problem.
- **Impact:** `src/features.py::normalize` runs before vectorization and strips quoted RFC822
  header lines, email addresses, URLs and numbers to placeholders, and **deletes** recipient
  identity outright — a placeholder for it became the single strongest weight, because only
  phishing names this recipient at all. Measured cost: accuracy 98.27 % → 96.05 %, F1 0.954 →
  0.900; that gap was the leakage. A third variant trained on the 12 security features with no
  vocabulary at all is reported alongside as the leakage-free floor (F1 0.620), since it has
  nothing to leak through.
- **Amended after review (2026-11-20):** this decision originally claimed the residual
  mailing-list signal could not be removed by normalization. That was wrong about its strongest
  part: the ILUG/Mailman footer block and the `[ILUG]` subject tag are machine-generated
  boilerplate, and stripping trailing footers and subject tags cut `ilug` from 471 legitimate
  messages to 27, `irish` from 485 to 68 and `mailman` from 1,093 to 11. What genuinely remains
  is conversational register (`it`, `that`, `wrote`) — the benign class is human discussion and
  the phishing class is machine-generated solicitation — plus Spanish tokens and MIME residue.
  Final measured cost of all normalization: accuracy 98.27 % → 95.88 %, F1 0.954 → 0.896.
- **Supersedes:** none

### DEC-006: Logistic regression as the chosen model, naive Bayes as the baseline
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** `[[ThreatClassifier]]` requires a justified choice against a considered alternative.
  Logistic regression gives one signed coefficient per feature, so M3 can map weights onto the
  attack patterns in `[[VulnerabilityAssessment]]`, and it emits probabilities, so the decision
  threshold can be argued from the asymmetric cost (a false negative is a delivered phish; a
  false positive is blocked legitimate mail). `class_weight="balanced"` handles the 19 % positive
  rate inside the loss instead of by resampling, which would duplicate rows across the split.
- **Impact:** Multinomial naive Bayes is trained on identical features and reported as the
  baseline: it recovers 51.76 % of phishing at threshold 0.5 against 85.88 % for logistic
  regression, so its perfect precision still means half of all phishing is delivered.
  **Amended after review:** the first published figure was 25.97 %, which was a wiring artifact —
  the security feature block was unscaled, and `len:log_words` (0–9.6) swamped 50,000 TF-IDF
  columns bounded by 1 in a count model. `MaxAbsScaler` now scales that block for both
  classifiers. The choice stands; the margin is half what was first reported. A linear SVM was considered and rejected for having no calibrated
  probabilities. Deep learning stays excluded by DEC-001/DEC-002 (TASK-005 remains iceboxed).
  Held-out figures for all three variants live in `reports/model/metrics.json`, regenerated by
  `python -m scripts.train`.
- **Supersedes:** none

### DEC-005: Nazario 2024 phishing + SpamAssassin 2003 ham, headers discarded
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** Chosen by the human over a same-era spam-vs-ham corpus. Pairing real hand-classified 2024
  phishing (CC-BY-4.0) with SpamAssassin ham gives a true phishing-vs-legitimate framing, which is what
  rubric components A, C and D are scored on; a spam-vs-ham corpus would have weakened every
  attack-pattern claim. Including `hard_ham` (legitimate mail that resembles spam) makes the false-positive
  cost in [[Evaluation]] real rather than rhetorical. Recent phishing also removes half of the
  "public corpora age badly" caveat carried from DEC-001.
- **Impact:** The two classes come from different collectors and different years, so the loader keeps
  **Subject + body only** and discards every other header: `Received` chains, `MIME-Version`, `X-Spam-*`
  and `Date` would let a classifier separate 2003 mail from 2024 mail instead of legitimate mail from
  phishing. The residual confound — writing and formatting style drift — cannot be parsed away and is
  disclosed in `reports/VULNERABILITY_ASSESSMENT.md` §6 and must be re-examined when M3 inspects feature
  importances. Discarded headers also move two kinds of evidence out of the model's reach and into
  [[MitigationStrategy]]: forged `RE:` threads (no `In-Reply-To`) and attachment metadata.
- **Supersedes:** none

### DEC-004: Milestone structure mirrors the instructor rubric
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** The project is graded against five weighted rubric components totaling 100 points. Mapping M1–M5 one-to-one onto those components means milestone completion criteria are the grading criteria, removing any gap between "done" and "scores well."
- **Impact:** `[[50_ROADMAP]]` milestones are not engineering phases; M5 (report) carries real weight and cannot be treated as cleanup. Reordering milestones would desynchronize them from the rubric.
- **Supersedes:** none

### DEC-003: Hybrid brain layout: `systems/code/` + `systems/research/`
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** 30 of 100 rubric points (Mitigation 15 + Documentation 15) are report-shaped rather than code-shaped, plus Interpretation under Evaluation. A flat systems layout would leave the written deliverable untracked until the deadline.
- **Impact:** One unified brain, systems split into 1-level category subfolders. Filenames stay globally unique so `[[wikilinks]]` and `systems_in_scope` resolve without paths.
- **Supersedes:** none

### DEC-002: LLMs are a documented analysis assistant, not a runtime dependency
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** Rubric A rewards "effective and justified use of AI/LLMs for threat and feature discovery," which is satisfied by using an LLM during analysis and documenting it. Putting an LLM call in the detection path would add an API key, cost, latency, and a live failure mode during the 2026-12-16 defense for no additional rubric credit.
- **Impact:** The shipped system is pure scikit-learn and runs offline. LLM-assisted findings must be cross-checked against raw data samples before entering the report (rubric A "Validation of Findings"). AI usage must be disclosed in the report per rubric E.
- **Supersedes:** none

### DEC-001: Phishing email/SMS text classification as the threat domain
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** Chosen by the human over network intrusion, log anomaly detection, and malware classification. Public corpora are freely licensed and small; text features are human-readable, so feature importances double as explainable attack indicators — directly serving rubric C "Results Interpretation" and rubric D "Relevance to Findings."
- **Impact:** Fixes the pipeline as NLP text classification. Metrics must be framed asymmetrically (a false negative is a delivered phish; a false positive is blocked legitimate mail). Known limitation to disclose: public phishing corpora age badly and will understate performance against current campaigns.
- **Supersedes:** none
