# Design (condensed)

This page condenses the project plan in the repository `README.md`. Where the two
differ, the README is authoritative and changes go through an
[architecture decision record](decisions/index.md).

## Problem

LLMs draft detection rules quickly, but the drafts are often wrong in quiet ways:

- **Hallucinated fields** that do not exist in the target log source
  (for example `CommandLine` in AWS CloudTrail).
- **Wrong log source** or wrong event IDs.
- **Bad logic**: too broad (noisy) or too narrow (a *zero-hit* rule that never fires).
- **Wrong ATT&CK mapping.**

## Approach

```text
Threat report ─► TTP extraction ─► Sigma draft ─► static validation ─► replay against attack logs
             ─► precision/recall on benign + malicious data ─► repair loop ─► multi-SIEM conversion ─► PR
```

1. **Ingest** HTML, PDF or Markdown reports into clean, chunked text.
2. **Extract TTPs** with a local LLM constrained to a JSON schema, grounded by retrieval
   over MITRE ATT&CK.
3. **Generate Sigma rules** as structured JSON (converted to YAML in code, never asked of
   the model as raw YAML), grounded by similar SigmaHQ rules and a per-logsource
   **field dictionary**.
4. **Validate statically**: `sigma check`, field existence per logsource, ATT&CK tags.
5. **Execute** each rule against labelled attack datasets and benign baselines
   (pySigma SQLite backend, cross-checked with Zircolite).
6. **Score** TP, FP, FN, precision, recall, F1 and a zero-hit flag on a **held-out split**
   that the repair loop never sees.
7. **Repair** using validator errors and FP/FN samples (at most 3 iterations).
8. **Convert** passing rules to Splunk SPL, Elastic Lucene / ES|QL and Microsoft KQL.
9. **Emit** a branch and pull request with the rule, tests, conversions and a score table.
   A human always reviews.

## Goals and non-goals

Goals: structured TTP extraction, grounded rule generation, static and dynamic
validation, a self-repair loop, multi-SIEM conversion, a public benchmark
("Sigma-Bench"), and a CLI, Streamlit UI and PR output.

Non-goals: replacing human review, and depending on paid LLM APIs (optional adapters only).

## Key design choices

| Choice | Why |
|---|---|
| Local LLMs via Ollama | $0 cost, private, reproducible; JSON-schema constrained output |
| JSON → YAML in code | Avoids indentation errors; makes validation deterministic |
| Field dictionaries | The main defence against hallucinated fields |
| Held-out split | Prevents the repair loop from overfitting the test data |
| Response cache keyed by (model, prompt hash) | Benchmarks re-run bit-for-bit (`forge bench --cached`) |
| Plain Python state machine | Explicit, testable control flow including the repair loop, without a framework ([ADR 0019](decisions/0019-plain-python-orchestration.md)) |

## Milestones

| Milestone | Scope | Acceptance |
|---|---|---|
| **M0** Foundations | Tooling, CI, docs, Ollama and Sigma toolchain | `sigma convert -t splunk` works; Ollama returns JSON-schema output |
| M1 Datasets & execution | Dataset manifest, loader, SQLite executor, Zircolite cross-check | Known-good rule recall ≥ 0.9; zero matches on unrelated benign set |
| M2 Ingestion & extraction | HTML/PDF ingest, ATT&CK RAG, TTP extractor, gold set | Extraction F1 ≥ 0.6 |
| M3 Generation & static validation | SigmaHQ RAG, field dictionaries, validators, static repair | ≥ 85% pass static validation after repair |
| M4 Dynamic testing & repair | Executor node, scorer, dynamic repair, held-out split | Repair measurably improves held-out F1 |
| M5 Conversion & PR workflow | SPL / Lucene / KQL, emitter, `forge run --pr` | URL in → PR with rule, tests, conversions, scores |
| M6 Sigma-Bench | 30–50 reports, ablations, promptfoo | Results table and charts |
| M7 UI & publication | Streamlit app, docs, blog post | v1.0.0 release |

The task-level breakdown lives in the [backlog](backlog.md).

## Evaluation metrics

See [Evaluation](evaluation.md) for definitions of extraction F1, static pass rate,
field-hallucination rate, dynamic precision and recall, zero-hit rate, noise score,
repair gain and cost.
