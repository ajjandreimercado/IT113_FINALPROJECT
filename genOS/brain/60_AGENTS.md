# AI Workforce

Authoritative source of truth for the project's AI workforce.
AI-maintained. See `integrations/agency_agents.md` for the selection protocol.

Installed via `guides/scripts/install_agent.py` into `.agents/skills/<slug>/SKILL.md` and `.cursor/rules/<slug>.mdc` at the repository root.

## Core Agents
<!-- Essential for the entire lifecycle. -->
- **security-threat-intelligence-analyst** — attack-pattern identification and threat framing. Owns the vocabulary in [[VulnerabilityAssessment]] that M3 and M4 depend on.
- **testing-reality-checker** — guards the "every number comes from a committed run" invariant in [[Evaluation]]. Installed specifically because fabricated or remembered metrics are the dominant failure mode of AI-assisted academic work.
- **engineering-technical-writer** — [[ProjectReport]] structure and prose. Active from M2 onward, not just at M5.

## Milestone Agents
<!-- Needed for specific milestones. -->
- **security-threat-detection-engineer** — M2/M3. Detection modeling, feature rationale, and security-framed evaluation in [[FeatureEngineering]], [[ThreatClassifier]], [[Evaluation]].
- **security-incident-responder** — M4. Framework alignment for [[MitigationStrategy]] (IR lifecycle, mail authentication controls, reporting workflow).

## Optional Specialists
- _TBD_

## Deferred Agents
<!-- Useful but delayed; revisit via `kickoff workforce`. -->
- **academic-statistician** — deferred. Evaluation uses scikit-learn classification metrics, not inferential statistics. Revisit only if M3 adds significance testing between models.
- **engineering-data-engineer** — deferred. A single CSV does not need ETL engineering.

## Removed Agents
<!-- Rejected from the `ai-data` profile's defaults. -->
- **engineering-ai-engineer** — rejected. Covers LLM client wrappers and prompt engineering; no LLM exists in the detection path per `[[30_DECISIONS]]` DEC-002.
- **engineering-database-optimizer** — rejected. Covers vector indexing and embedding caching; the project has no vector store.

## Workforce Rationale
The `ai-data` profile's `recommended_agents` assume LLM/RAG infrastructure that DEC-002 explicitly excludes. Replaced with agents from the catalog's `security/` category, which the profile does not reference but which map directly onto rubric components A (25 pts), B+C (45 pts), and D (15 pts). `testing-reality-checker` and `engineering-technical-writer` cover the two remaining cross-cutting risks: invented evidence and a weak write-up.

Engineering restraint (**ponytail**) and execution rigor (**Superpowers**: brainstorming, writing-plans, test-driven-development, verification-before-completion) ship with genOS and are already active at the repository root.

## Last Workforce Review
2026-11-20 — Day 0 Phase 3. Next review at M2 start, or via `kickoff workforce`.
