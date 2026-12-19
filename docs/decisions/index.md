# Architecture decision records

Each non-trivial choice is recorded as a short ADR (context, decision, consequences).
ADRs are immutable once accepted; a later ADR supersedes an earlier one instead of
editing it.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-ruff-format-instead-of-black.md) | Use `ruff format` instead of black | Accepted |
| [0003](0003-ollama-http-client.md) | Talk to Ollama with an injected httpx client | Accepted |
| [0004](0004-pysigma-2-defer-kusto-backend.md) | Target pySigma 2.x and defer the Kusto backend | Accepted |
| [0005](0005-deterministic-llm-response-cache.md) | Deterministic LLM response cache | Accepted |
| [0006](0006-mit-licence.md) | License the code under MIT | Proposed |
| [0007](0007-dataset-manifest-and-labels.md) | Dataset manifest, pinned sources and the label language | Accepted |
| [0008](0008-sqlite-event-store.md) | SQLite event store and the pySigma SQLite executor | Accepted |
| [0009](0009-zircolite-cross-check.md) | Zircolite as an out-of-tree executor cross-check | Accepted |
| [0010](0010-report-ingestion-libraries.md) | Report ingestion with trafilatura and pypdfium2 | Accepted |
| [0011](0011-attack-stix-data.md) | ATT&CK from the pinned STIX bundle, with revocation and tactic aliases | Accepted |
| [0012](0012-vector-index-and-chunking.md) | A numpy vector index instead of Chroma, and estimated-token chunking | Accepted |
| [0013](0013-two-step-ttp-extraction.md) | Two-step TTP extraction and the extraction evaluation protocol | Accepted |
