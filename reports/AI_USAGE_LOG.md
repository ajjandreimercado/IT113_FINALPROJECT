# AI / LLM Usage Log

Required by the project rubric, component E (*Academic & Ethical Compliance*), and by the
`[[VulnerabilityAssessment]]` invariant that every AI-generated finding is validated against raw data
before it enters the report. Logged as the work happened, not reconstructed afterwards.

**Policy in force:** `[[30_DECISIONS]]` DEC-002 — an LLM is a documented analysis assistant. No LLM
runs inside the detection pipeline; the shipped system is scikit-learn only and works offline.

---

## Entry 1 — 2026-11-20 · Milestone M1

**Tool:** Claude Opus 5, via Claude Code (CLI agent with file and shell access to this repository).
**Operators:** Mercado, Gonzaga.
**Scope of the session:** dataset selection, loader implementation, exploratory analysis, and the first
draft of `reports/VULNERABILITY_ASSESSMENT.md`.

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
| Eight candidate attack patterns, proposed after reading 40 randomly sampled phishing subjects | Each turned into a regex in `scripts/probe.py` and measured against 382 phishing and 1,637 legitimate messages | **4 accepted as strong** (lift 6.6–139.3), **4 demoted to §4 "rejected indicators"** (lift 1.1–1.9) |
| "Phishing messages contain more URLs than legitimate mail" — the LLM's stated prior before measuring | `scripts/explore.py` measured 81.15 % (phishing) vs 96.82 % (legitimate) | **Rejected as false for this corpus** and reported as an inverted indicator in §4 |
| "Brand impersonation is a strong signal" | Measured lift 1.68 — the 2003 ham is technical mailing lists that discuss the same brands constantly | **Demoted to weak**; kept only as context, not as a finding |
| Quoted sample evidence for each accepted pattern | Each cited `message_id` was re-read from `data/processed/corpus.csv` and the regex match span printed, to confirm the quote exists in that message and is not a paraphrase | **Accepted** — three spot-checks printed in session (credential harvesting, invoice fraud, lookalike link) |
| Claim that `RE:` prefixes in phishing are forged continuity | Not accepted on assertion. Measured on raw mail: 34 of 35 reply-prefixed phishing messages have no `In-Reply-To`/`References`, against 149 of 980 in the legitimate class | **Accepted after measurement**, with the legitimate-class rate reported alongside |

### A defect the LLM introduced, and how it was caught

The first version of the HTML handler stripped tags together with their attributes, deleting every
`href` and `src` target — the single most security-relevant artifact in a phishing email. No test
failed. It was caught by reading a measurement that made no sense: the phishing class appeared to carry
URLs in only 32.8 % of messages while legitimate mail carried them in 92.6 %. The cause was found, a
failing test was written first
(`tests/test_corpus.py::test_html_link_targets_survive_tag_stripping`), the parser was fixed, and the
frozen corpus counts were re-measured. Disclosed in §5 of the assessment because it is direct evidence
that AI-written data pipelines require measurement review, not code review alone.

### Division of responsibility

- **Human:** chose the threat domain (`DEC-001`), approved the dataset and its stated risk (`DEC-005`),
  approved the milestone plan before implementation.
- **LLM:** wrote the loader, tests, analysis scripts and the assessment draft; ran every measurement.
- **Verification:** every number in `reports/` is produced by a committed script
  (`python -m scripts.explore`, `python -m scripts.probe`) and reproducible from `data/PROVENANCE.md`.
  No figure in the report was typed by hand or recalled from the conversation.

### Ethical handling of the corpus

The corpus contains real phishing messages with live-at-the-time URLs and real email addresses. No link
in the corpus was opened, no address in it was contacted, and raw files are not committed to the
repository. Attribution for the Nazario corpus (CC-BY-4.0) is recorded in `data/PROVENANCE.md` as the
licence requires.
