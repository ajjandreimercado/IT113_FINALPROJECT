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

### Division of responsibility

- **Human:** chose the threat domain (`DEC-001`), approved the dataset and its stated risk (`DEC-005`),
  approved the milestone plan before implementation.
- **LLM (agent 1):** wrote the loader, tests, analysis scripts and the assessment; ran every measurement.
- **LLM (agent 2):** reviewed the result in a fresh context and re-ran independent measurements against
  the raw corpus to size each finding.
- **Verification:** every number in `reports/` is produced by a committed script
  (`python -m scripts.explore`, `python -m scripts.probe`) and reproducible from `data/PROVENANCE.md`.
  `tests/test_report_figures.py` rebuilds each figure cited in the assessment from those artifacts and
  fails if the prose drifts. No figure in the report was typed by hand or recalled from conversation.

### Ethical handling of the corpus

The corpus contains real phishing messages with live-at-the-time URLs and real email addresses. No link
in the corpus was opened, no address in it was contacted, and raw files are not committed to the
repository. Attribution for the Nazario corpus (CC-BY-4.0) is recorded in `data/PROVENANCE.md` as the
licence requires.
