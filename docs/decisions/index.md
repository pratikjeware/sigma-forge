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
| [0014](0014-field-dictionaries.md) | Field dictionaries: sources, matching and an eighth log source | Accepted |
| [0015](0015-sigma-check-offline.md) | `sigma check` in process, offline, on the pinned ATT&CK release | Accepted |
| [0016](0016-rule-draft-schema.md) | The model fills a structured rule draft; code writes the YAML | Accepted |
| [0017](0017-sigmahq-examples-and-repair-loop.md) | SigmaHQ examples by log source, leak guard, and the repair loop in plain Python | Accepted |
| [0018](0018-dev-held-out-split-and-dynamic-repair.md) | Dev/held-out split by event time, dynamic repair criteria and final-rule selection | Accepted |
| [0019](0019-plain-python-orchestration.md) | Orchestrate the repair loop in plain Python, not LangGraph | Accepted |
| [0020](0020-kql-sidecar-and-conversion-pipelines.md) | Convert to KQL in an isolated pySigma 1.x sidecar; choose pipelines by log source | Accepted |
| [0021](0021-output-layout-and-pull-request-workflow.md) | Output layout, test fixtures and the pull request workflow | Accepted |
| [0022](0022-sigma-bench-ablation-grid.md) | Sigma-Bench: an ablation grid of detection runs, stages as the repair ablation | Accepted |
| [0023](0023-promptfoo-prompt-regression-suite.md) | promptfoo prompt suite through Python hooks, and a prompt-fingerprint gate in CI | Accepted |
| [0024](0024-actionable-repair-feedback.md) | Actionable pySigma findings for repair, and stop when a repair repeats the draft | Accepted |
| [0025](0025-generation-prompt-and-per-stage-models.md) | Fix the generation prompt's condition and `all` guidance; default models per stage | Accepted |
| [0025](0025-streamlit-web-ui.md) | A local Streamlit UI over the `forge run` flow, bound to loopback | Accepted |
| [0026](0026-pip-audit-ignore-for-unfixed-pillow-advisory.md) | Ignore one unfixed Pillow advisory in pip-audit until a fix ships | Accepted |
| [0027](0027-map-suggested-log-sources.md) | Map loosely suggested log sources to field dictionaries | Accepted |
| [0028](0028-condition-feedback-and-logic-checks.md) | Per-condition test feedback, logic checks and a prompt that requires only what is known | Accepted |
| [0029](0029-event-catalogues.md) | Event catalogues: show and check the vendor's real event IDs and names | Accepted |
| [0030](0030-match-datasets-by-behaviour.md) | `forge run` tests a rule only on data of the same behaviour | Accepted |
| [0031](0031-prune-blocking-conditions.md) | Leave out the conditions that dev tests show block a rule | Accepted |
