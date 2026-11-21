# AI / LLM Usage Log

Required by the project rubric, component E (*Academic & Ethical Compliance*), and by the
`[[VulnerabilityAssessment]]` invariant that every AI-generated finding is validated against raw data
before it enters the report. Logged as the work happened, not reconstructed afterwards.

**Policy in force:** `[[30_DECISIONS]]` DEC-002 — an LLM is a documented analysis assistant. No LLM
runs inside the detection pipeline; the shipped system is scikit-learn only and works offline.

---

## Entry 1 — 2026-11-20 · Milestone M1, analysis and drafting

**Tool:** Claude Opus 5, via Claude Code (CLI agent with file and shell access to this repository).
**Operators:** Mercado, Gonzaga.
**Scope:** dataset selection, loader implementation, exploratory analysis, and the first draft of
`reports/VULNERABILITY_ASSESSMENT.md`.

### What the LLM was asked to do

1. Verify that candidate public phishing corpora were reachable, licensed and usable, and recommend one
   with its trade-offs stated.
2. Implement the acquisition and parsing pipeline test-first.
3. Read a sample of real phishing subjects from the retrieved corpus and propose candidate attack
   patterns for the inventory.
4. Express each proposed pattern as a regular expression, measure its prevalence in **both** classes,
   and draft the assessment from the measured results.

### What it produced, and how each claim was handled

| LLM output | Verification performed | Outcome |
|---|---|---|
| Recommended Nazario 2024 phishing + SpamAssassin 2003 ham, with the temporal confound flagged as the main risk | Both hosts, file listings, the `LICENSE.txt` (CC-BY-4.0) and the corpus `README.txt` were fetched and read before the recommendation | **Accepted** by the human operators; recorded as `DEC-005` |
| Eight candidate attack patterns, proposed after reading 40 randomly sampled phishing subjects | Each turned into a regex in `scripts/probe.py` and measured against both classes | **4 accepted as strong** (lift 39.7–138.4), **4 demoted** to §4 "rejected indicators" (lift 0.89–1.83) |
| "Phishing messages contain more URLs than legitimate mail" — the LLM's stated prior before measuring | `scripts/explore.py` measured 86.75 % (phishing) against 96.95 % (legitimate) | **Rejected as false for this corpus** and reported as an inverted indicator in §4 |
| "Brand impersonation is a strong signal" | Measured lift 1.83 — the 2003 ham is technical mailing lists that discuss the same brands constantly | **Demoted to weak**; kept as context, and relabelled brand *mention* rather than impersonation |
| Quoted sample evidence for each accepted pattern | Each cited `message_id` was re-read from `data/processed/corpus.csv` and the regex match span printed, to confirm the quote exists in that message and is not a paraphrase | **Accepted** — spot-checks run on credential harvesting, invoice fraud and the lookalike link |
| Claim that `RE:` prefixes in phishing are forged continuity | Not accepted on assertion. Measured on raw mail: 34 of 35 reply-prefixed phishing messages have no `In-Reply-To`/`References`, against 149 of 980 in the legitimate class | **Accepted after measurement**, with the legitimate-class rate reported alongside |

### A defect the LLM introduced, and how it was caught

The first version of the HTML handler stripped tags together with their attributes, deleting every
`href` and `src` target — the single most security-relevant artifact in a phishing email. No test
failed. It was caught by reading a measurement that made no sense: in the pre-fix run the phishing class
appeared to carry URLs in only 32.8 % of messages while legitimate mail carried them in 92.6 %. The
cause was found, a failing test was written first
(`tests/test_corpus.py::test_html_link_targets_survive_tag_stripping`), the parser was fixed, and the
frozen corpus counts were re-measured.

---

## Entry 2 — 2026-11-20 · Independent AI code review of M1

**Tool:** a second Claude Opus 5 agent, run with no access to the first agent's conversation — it was
given only the committed diff, the plan, the milestone criteria and the execution ledger.

**Why:** the first agent wrote both the pipeline and the report that interprets the pipeline's output.
Self-review by the author of a measurement is not review.

### What the review found, and what changed

| Finding | Severity | Resolution |
|---|---|---|
| `_body` preferred any `text/plain` part over the HTML part. In `multipart/alternative` phishing the plain part is often a one-token decoy (`"normal"`, `"."`) beside a 9,000-character HTML payload, so the retained body was the decoy — and three campaigns collapsed into identical decoy text and were discarded as duplicates | **Critical** | Fixed test-first (`test_stub_plain_part_does_not_hide_the_html_payload`). Phishing rows 382 → **385**, phishing URL share 81.15 % → **86.75 %**, median words 76.5 → **84.0**. Every figure in the assessment re-measured |
| The "lookalike host" probe matched its keywords anywhere in a URL, including paths, so legitimate mailing-list paths such as `lists.ximian.com/mailman/listinfo/updates` were counted as lookalike hosts | **Important** | Regex anchored to the host component. Phishing hits 67 → **30**, lift 1.85 → **2.0**. §3G now states what is measured |
| Pattern D was titled "urgency **and authority**" but the regex contained no authority terms — an asserted claim with no measurement behind it | **Important** | Split. D is now "urgency and deadline pressure"; **authority impersonation is measured separately** as pattern E (16 phishing / 6 legitimate, lift 11.35) |
| The invoice regex placed `\b` outside the alternation group, so no plural could ever match, while the report described "invoices, remittance advices, purchase orders" | **Important** | Regex corrected. Phishing hits 51 → **56** (13.35 % → 14.55 %) |
| The attachment table claimed 28 phishing messages carried "macro-capable or executable-class" attachments, while the paragraph beneath it correctly argued HTML attachments are not executables | **Important** | Row relabelled. The report now states explicitly that **zero** messages in either class carry a macro or executable attachment, and gives the breakdown (`.html` 25, `.zip` 2, `.svg` 1) |
| §2 attributed the characters-per-word gap to attacker padding; the gap is produced by the loader's HTML path, which appends link targets as long single tokens | **Important** | Restated as a pipeline property with an explicit instruction not to use the feature in M2 without re-measuring, and added as limitation 2 |
| One cited `Message-ID` had the wrong TLD (`@cyclesmith.biz` for `.bike`) — a citation a grader could not verify | **Important** | Corrected, and `tests/test_report_figures.py::test_every_quoted_message_id_exists_in_the_corpus` now fails if any id quoted in the report is absent from the corpus |

Nine further observations were graded Minor and deliberately deferred rather than fixed; they are listed
in the execution ledger. Two are worth knowing when reading the figures: the proximity regexes for
patterns A and B cannot span a wrapped line, so those two counts are slight under-counts (disclosed as
limitation 7); and `fetch()` records SHA-256 digests without verifying them against the values in
`data/PROVENANCE.md`.

---

## Entry 3 — 2026-11-20 · Milestone M2, features and model

**Scope:** the campaign-aware split, 12 security features, the classifier and its baselines.

| LLM output | Verification performed | Outcome |
|---|---|---|
| Proposed `link:text_host_mismatch` and `link:recipient_in_url` as structural features | Both measured in each class before adoption (lift 3.11 and 4.77 as first measured) | **Accepted**; the first was later re-measured at **0.88** once review exposed that it was counting parser artifacts, and is now published as weak |
| Proposed URL count and distinct link hosts as further features | Measured: median 2 against 2, and 1 against 2 | **Rejected before implementation** — no class signal |
| First trained model, reported at 98.27 % accuracy | Coefficients inspected, as the project's own invariant requires | **Rejected as leakage.** Top weights were the recipient's name and domain, `https` against `http`, the literal `2024`, and 2003 mailing-list hostnames |
| Claim that the residual mailing-list signal "cannot be removed by normalization" | Independent review tested it | **False.** A fixed footer block and an `[ILUG]` subject tag were removable; stripping them cut one list token from 471 legitimate messages to 27 |
| Naive-Bayes baseline reported at recall 0.26 | Independent review re-ran it with the feature block scaled | **Wrong by wiring, not by algorithm** — an unscaled feature spanning 0–9.6 swamped 50,000 TF-IDF columns. Corrected to 0.5176; the conclusion held, the margin halved |

## Entry 4 — 2026-11-20 · Milestone M3, evaluation

**Scope:** metrics, stability, threshold selection, error analysis, importance mapping.

| LLM output | Verification performed | Outcome |
|---|---|---|
| Recommended operating threshold published as "0.42" | Independent review recomputed the metrics at exactly 0.42 | **Wrong.** The true optimum, 0.415120, was the score of a held-out phishing message; at 0.42 that message is delivered and recall is 0.9529, not the 0.9647 printed beside the recommendation. Thresholds are now midpoints between achievable scores |
| Claim that moving the threshold was "better on both error types" | Checked against the table beside it | **False** — it blocks one more legitimate message. Corrected before review, by re-reading the numbers |
| Break-even ratio for the looser threshold given as 10:1 | Arithmetic rechecked | **5:1.** An organisation pricing a delivered phish at six withheld messages was being told the wrong thing |
| Error taxonomy presented as covering 12 false negatives | Review counted the listing | **Covered only 6** — the script printed the six worst. Two whole failure modes were missing, including homoglyph obfuscation. Both verified by re-firing the regexes before publication |
| Spearman 0.912 offered as independent confirmation that the model tracks the assessment | Review examined the inference | **Overstated.** Both quantities come from the same corpus through the same expressions; reframed as a consistency check, and the p-value replaced with an exact permutation test (0.0014 rather than 0.0006) |
| Six "mean contribution" values in a draft table | Figure-audit test rebuilt them from the artifact | **Fabricated** — written from plausibility rather than read from the JSON. Corrected, and the audit extended so the class of error cannot recur. Disclosed in the report because the mechanism catching it is part of the method |

## Entry 5 — 2026-11-20 · Milestone M4, mitigations

**Scope:** 17 mitigations, their framework citations and their practicality assessments.

| LLM output | Verification performed | Outcome |
|---|---|---|
| DMARC recommended, traced to two measured findings | Review checked whether the measurements could support it | **They cannot.** The pipeline discards every header, so the corpus holds no evidence about sender spoofing at all, and the phishing it contains authenticated correctly. The mitigation now states this and is recommended on standards grounds; two new mitigations answer the findings it had borrowed |
| NIST SP 800-61r2 cited ten times, structuring four sections | Checked against the publisher | **Superseded in April 2025** by Revision 3 |
| RFC 7489 cited for DMARC | Checked against the RFC Editor | **Obsoleted in May 2026** by RFC 9989, 9990 and 9991 |
| "MITRE ATT&CK mitigation for T1566" cited for an MFA control | Technique page fetched and read | **Misattributed** — M1032 is not in T1566's mitigation list; it mitigates T1078 |
| Commercial threat-intelligence feeds rejected "because the corpus's lures are generic" | Review examined the reasoning | **Backwards, and not a measurement.** Shared-indicator feeds work best against generic campaigns. Moved to a section for judgements, separate from the measurement table |
| Several practicality claims labelled "no licence cost" | Vendor documentation fetched and quoted | **Two were wrong**: time-of-click link rewriting needs a paid add-on, and self-service quarantine release is admin-only by default for exactly the quarantines being recommended |

Because three of these six were citations written from memory, the mitigation document now
carries a **citation-provenance section** recording which standards were verified against a
primary source and which are cited at family level because they could not be.

## Entry 6 — 2026-11-20 · Milestone M5, report and presentation

**Scope:** this report, the ethics statement, the submission PDF and the defence deck.

The report was assembled from the four milestone artifacts. No new measurement was performed
for it, and no figure was re-derived by hand: an automated audit rebuilds every number the
report cites from the stored JSON artifacts, so the document cannot drift from the data it
describes. One figure failed that audit on the first run — an attack-pattern lift written as
11.4 where the artifact says 11.35 — and was corrected.

---

## Project-wide: responsibility and ethics

### Division of responsibility

- **Human:** chose the threat domain (`DEC-001`), approved the dataset and its stated risk (`DEC-005`),
  approved the milestone plan before implementation.
- **LLM (agent 1):** wrote the pipeline, features, model, analysis scripts, tests and every written
  artifact across M1-M5; ran every measurement.
- **LLM (agent 2):** reviewed each of M1-M4 in a fresh context, with access only to the committed
  changes and the written requirements, and re-ran independent measurements to size each finding.
  **It found a defect graded critical in all four.**
- **Verification:** every number in `reports/` is produced by a committed script
  (`python -m scripts.explore`, `python -m scripts.probe`) and reproducible from `data/PROVENANCE.md`.
  `tests/test_report_figures.py` rebuilds each figure cited in the assessment from those artifacts and
  fails if the prose drifts. No figure in the report was typed by hand or recalled from conversation.

### Ethical handling of the corpus

The corpus contains real phishing messages with live-at-the-time URLs and real email addresses. No link
in the corpus was opened, no address in it was contacted, and raw files are not committed to the
repository. Attribution for the Nazario corpus (CC-BY-4.0) is recorded in `data/PROVENANCE.md` as the
licence requires.
