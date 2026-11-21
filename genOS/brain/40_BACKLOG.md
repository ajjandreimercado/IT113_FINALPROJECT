# Backlog

Durable ad-hoc queue for non-milestone work (bugs, ideas). AI-owned. See `AGENTS.md` → Ownership.
**Do not duplicate milestone criteria here.** Planned milestones live strictly in `[[50_ROADMAP]]`.

**Columns:** Todo | Done | Icebox | Rejected
**In-progress work lives only in** `brain/20_PROGRESS.yaml` → `working_on` — not here.

---

## Todo

- [TASK-008] Extend `file_share_lure` with the three phrases M3 found it missing: "view the
  attached", "invitation to join", "has invited you" (4 of 12 held-out false negatives;
  ref `[[MitigationStrategy]]` M-15)
- [TASK-009] Add role *titles* to `authority_impersonation` — "IT Manager", "Director",
  "Registrar", "Bursar" — not only department names (ref M-04, M-15)
- [TASK-010] Add a `has_homoglyph` feature: Cyrillic/Greek lookalikes inside Latin words
  (2 of 12 held-out false negatives carried 119 Cyrillic characters each)
- [TASK-011] Fix the three single-word near-misses: "swift copy" beside "swift code",
  "is suspended" beside "will be suspended", and let the credential-proximity bridge cross
  the subject/body newline
- **Note on TASK-008 to TASK-011:** each changes the measured figures in
  `reports/MODEL_DEVELOPMENT.md` and `reports/EVALUATION.md`, so any of them requires
  re-running `scripts.train` and `scripts.evaluate` and updating both reports. Deliberately
  not done inside M3 or M4, which would have invalidated the figures those milestones were
  being graded on.
- [TASK-004] Confirm submission channel — the spec gives a date, time, and filename but no upload destination

## Done

- [TASK-006] CLI demo for the defence — `python -m scripts.demo`, ~20s cold start. Scores
  real held-out messages including two deliberate misses, and explains a pasted message by naming
  the indicators that fired (which is mitigation M-10 in miniature)
- [TASK-003] Decide Python environment and pin dependencies — `requirements.txt`, five exact pins
- [TASK-001] Record group member surnames (Mercado, Gonzaga) in `[[00_PROJECT]]` Constraints
- [TASK-002] Initialize git in the repository root and make a first commit

## Icebox

- [TASK-005] Transformer/BERT baseline for comparison — only if classical models underperform and time remains after M4 (ref: DEC-001)

## Rejected

- [TASK-007] LLM inference inside the detection pipeline (ref: DEC-002)
