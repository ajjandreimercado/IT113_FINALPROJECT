# Systems Architecture

This directory defines the high-level components ("Systems") of the project. AI-maintained. See `AGENTS.md` → Ownership.

## What is a System?
In genOS, a "System" is a core architectural pillar of the project. It represents a discrete area of functionality with a specific purpose, defined boundaries, and clear responsibilities.

## Single Source of Truth
**Status and system knowledge live only in each `brain/systems/<Name>.md`.**
- Do not put Status in this README file.
- The `Systems Index` table below is for navigation only.
- Store only design intent, invariants, dependencies, and notes that cannot be reliably inferred from the implementation source.
- **Do not duplicate implementation details** unless strictly necessary for cross-system understanding.

## Relationship to Other Brain Files
- **PROJECT**: Defines the vision. Systems implement the vision.
- **ROADMAP**: Defines milestones. A milestone might require updating or creating a system.
- **DECISIONS**: Architectural choices that shape the system.
- **PROGRESS**: Tracks execution state. `systems_in_scope` tells the agent which systems to load.
- **Implementation**: The actual codebase. Systems documents are semantic truth; the codebase is implementation truth.

## Naming Conventions
- Use PascalCase for system names.
- Keep names concise and descriptive.

## One Responsibility
- Every system must have exactly **one** primary responsibility.
- If a system handles multiple disparate domains, it must be split.

## Directory Structure & Categorization
This project uses **1-level category subfolders** per `[[30_DECISIONS]]` DEC-003:
- `code/` — the implemented AI/ML pipeline
- `research/` — the graded written deliverables

**Critical Invariant — Globally Unique Names:** Every system filename must remain unique across all folders, so `[[wikilinks]]` and `systems_in_scope: [Evaluation]` resolve without path ambiguity.

## AI Maintenance
- Create new systems by duplicating `SYSTEM.md`.
- Keep the `Systems Index` table updated.
- Update a system document when its design intent, invariants, dependencies, or Status changes.
- **Do not** update system documents for pure code edits or minor bug fixes.

---

## Systems Index

| System | Category | File |
|--------|----------|------|
| [[DataPipeline]] | code | `code/DataPipeline.md` |
| [[FeatureEngineering]] | code | `code/FeatureEngineering.md` |
| [[ThreatClassifier]] | code | `code/ThreatClassifier.md` |
| [[Evaluation]] | code | `code/Evaluation.md` |
| [[VulnerabilityAssessment]] | research | `research/VulnerabilityAssessment.md` |
| [[MitigationStrategy]] | research | `research/MitigationStrategy.md` |
| [[ProjectReport]] | research | `research/ProjectReport.md` |
