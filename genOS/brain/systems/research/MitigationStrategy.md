# MitigationStrategy

## Purpose
Convert assessment and model findings into practical, framework-aligned mitigations an organization could actually adopt.

## Status
`active` — 15 mitigations written, each traced to a measured finding, with a
rejected-controls section and a full traceability matrix. Independent code review not yet
run, so M4 stays active.

## Responsibilities
- Mitigation set traced item-by-item to a specific threat from [[VulnerabilityAssessment]] or a finding from [[Evaluation]]
- Alignment mapping to security policy, best practice, or incident-response frameworks (e.g. NIST IR lifecycle, SPF/DKIM/DMARC, security awareness training, reporting workflow)
- Practicality assessment per recommendation: cost, disruption, and who owns it

## Dependencies
- [[VulnerabilityAssessment]]
- [[Evaluation]]

## Runtime References
- `reports/MITIGATION_STRATEGY.md` — the mitigation set, §7 rejections, §8 traceability
- `tests/test_mitigation_figures.py` — rebuilds every figure the document cites from
  `reports/eda/*.json` and `reports/model/evaluation.json`, and recomputes the
  urgency-removal arithmetic M-09 rests on

## Invariants
- No generic filler. Every mitigation names the finding it answers (rubric D "Relevance to Findings"); "train your users" with no cited pattern is not a mitigation.
- Framework alignment is explicit and correctly cited — a named control, not a gestured-at standard.
- Recommendations are sized for a stated organization type. Aspirational controls nobody could fund score as impractical.
- Model limitations from [[Evaluation]] propagate here: if recall is weak, the mitigation set must include compensating non-ML controls.

## Notes
- The model is a detection aid, not a control. Mitigations should assume it fails some of the time, because [[Evaluation]] will have measured exactly how often.
- Stated organisation profile (section 1): a Philippine state university campus, ~500 staff,
  ~8,000 students, one M365/Workspace tenancy, IT team of 3-4 generalists, no SOC, no security
  budget. Every practicality judgement is relative to it; changing the profile changes the
  recommendations.
- Nine of the 15 mitigations (M-01 to M-07, M-13, M-14) work whether or not the model runs,
  which is the invariant about weak recall being compensated by non-ML controls.
- Verified framework citations: NIST SP 800-61r2 phases, SP 800-177r1, SP 800-63B,
  RFC 7208/6376/7489/8617, MITRE ATT&CK T1566/T1566.001/T1566.002, NIST CSF 2.0 functions,
  CIS Controls v8 safeguards 9.2/9.3/9.5/9.6/9.7 and 14.1/14.2/14.9, ISO/IEC 27001:2022
  Annex A A.6.3/A.6.8/A.8.7. A.5.24's exact title was NOT verifiable from a primary source,
  so incident-management controls are cited at the A.5 family level on purpose.

## Future Changes
- M5 lifts §9 (the three highest-value controls) into the report's recommendations section and
  §10 into its limitations.
- If the organisation profile in §1 changes, the practicality column and §9 must be redone;
  the findings and the traceability matrix do not change.
