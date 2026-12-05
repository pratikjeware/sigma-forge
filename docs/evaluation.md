# Evaluation

No benchmark numbers exist yet: datasets arrive in M1 and Sigma-Bench in M6. This page
defines the metrics now so every later milestone measures the same thing.

## Metrics

| Metric | Definition |
|---|---|
| Extraction F1 | Technique-level match of extracted TTPs against gold TTPs, per report |
| Static pass rate | Share of rules passing `sigma check`, the field validator and the tag validator |
| Field hallucination rate | Share of rules (before repair) referencing at least one field not in the logsource's dictionary |
| Dynamic precision / recall | Event-level, measured on the held-out split only |
| Zero-hit rate | Share of rules with 0 true positives on matching attack data |
| Noise score | False positives per 10,000 benign events |
| Repair gain | ΔF1 between the final rule and the single-shot rule |
| Cost | Wall-clock seconds and tokens per rule |

## Reproducibility rules

- Evaluation LLM calls use temperature 0 and a fixed seed (`FORGE_SEED`).
- Responses are cached by (model, request hash); `forge bench --cached` (M6) must
  reproduce the committed `bench/results/` exactly.
- The held-out split is never shown to the repair loop, and a test asserts it (M4).

## M0 measurements

M0 records local model throughput with `forge llm check`. Those numbers depend on the
machine and are kept in the [M0 report](milestones/M0.md), not presented as benchmark
results.
