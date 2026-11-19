# DataPipeline

## Purpose
Own the path from a raw public phishing corpus to a clean, labeled, reproducibly split dataset that every other code system consumes.

## Status
`unstarted`

## Responsibilities
- Dataset acquisition, provenance recording (source URL, license, retrieval date), and local storage layout
- Cleaning and normalization: encoding, header/body separation, deduplication, null and malformed-row handling
- Label normalization to a single binary convention
- Fixed-seed train/test split, produced **once** and reused by all downstream systems

## Dependencies
- none (root of the code pipeline)

## Runtime References
- _TBD_ <!-- Set when the data module and dataset directory exist. -->

## Invariants
- The split happens **before** any fitting, vectorizing, or statistic that touches the target. No transformer is fit on test data.
- Random seeds are fixed and recorded; two runs on the same input produce the same split.
- Dataset provenance is recorded in the repo, never only in chat or in someone's memory.
- Raw downloaded data is never edited in place — cleaning writes a derived artifact.

## Notes
- Public phishing corpora carry real historical addresses and URLs. Treat them as toxic data: never render links live, never contact any address found in the corpus.
- Class imbalance is expected and must be measured, not assumed.

## Future Changes
- _TBD_
