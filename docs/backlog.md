# Backlog

The task-level backlog for milestones M1 to M7, derived from the README plan. Each
milestone is tracked as a GitHub issue with the same checklist; work items that are
not code (and anything that would otherwise become a `TODO` in the source) live here.

## Carried over from M0

- [ ] Record tokens/sec for the 2–3 candidate models on the maintainer's Mac with
      `forge llm check` and add the table to the [M0 report](milestones/M0.md).
- [ ] Enable GitHub Pages (source: GitHub Actions) and set the repository variable
      `DEPLOY_DOCS=true` so `.github/workflows/docs.yml` publishes the site.
- [ ] Enable private vulnerability reporting (Settings > Code security), which `SECURITY.md` points to.
- [ ] Enable branch protection on `main` (PR + passing CI checks required), per AGENTS.md A.4.
- [ ] Re-add `pysigma-backend-kusto` once a release supports pySigma 2.x
      ([ADR 0004](decisions/0004-pysigma-2-defer-kusto-backend.md)); needed by M5.
- [ ] Make `sigma check` usable offline (it downloads MITRE reference data at run time);
      needed by the M3 validators and for reproducible CI.
- [ ] Confirm the code licence ([ADR 0006](decisions/0006-mit-licence.md)).
- [ ] Evaluate migrating the docs from MkDocs Material (end of life May 2027) to its successor, Zensical.

## M1 — Datasets & execution engine

- [ ] `datasets/manifest.yaml` with ≥ 40 attack datasets (`technique_id`, `logsource`, `path`, `license`, `malicious_filter`).
- [ ] `datasets/download.py`: idempotent, checksummed, data never committed.
- [ ] `forge/execute/loader.py`: flatten JSON into one SQLite table per logsource, keep a raw JSON column.
- [ ] `forge/execute/sqlite_exec.py`: pySigma SQLite backend with a field-mapping pipeline; return matched row IDs.
- [ ] Cross-validate against Zircolite on 20 SigmaHQ rules.
- [ ] Ground-truth labels per dataset (malicious event IDs; benign = the rest + benign datasets).
- Acceptance: known-good SigmaHQ rule recall ≥ 0.9 on its dataset; zero matches on an unrelated benign set.

## M2 — Ingestion & TTP extraction

- [ ] HTML (trafilatura) and PDF (pymupdf) ingestion with size limits; ~1500-token chunks with overlap.
- [ ] ATT&CK RAG index (name, description, detection notes, data sources).
- [ ] TTP extractor with JSON-schema output; dedupe across chunks.
- [ ] Hand-labelled gold TTPs for 15 reports; precision / recall / F1.
- [ ] Technique validators: exists, not deprecated, tactic matches.
- Acceptance: extraction F1 ≥ 0.6 on the gold set with the best model.

## M3 — Rule generation & static validation

- [ ] SigmaHQ RAG index filtered by logsource.
- [ ] Field dictionaries for 7 logsources.
- [ ] Generator → `RuleDraft` → YAML via `ruamel.yaml`; auto-fill `id`, `date`, `author`, `status`.
- [ ] Validator chain: `sigma check`, fields, tags, IOC-only lint.
- [ ] Static repair loop (≤ 3 iterations).
- [ ] promptfoo regression suite for prompts.
- Acceptance: ≥ 85% of generated rules pass static validation after repair.

## M4 — Dynamic testing, scoring & repair

- [ ] Executor node over attack + benign datasets for the logsource.
- [ ] Scorer: TP, FP, FN, precision, recall, F1, zero-hit, FP samples.
- [ ] Dynamic repair with ≤ 5 truncated FP/FN samples.
- [ ] Dev / held-out split; test asserting the repair loop never sees held-out data.
- [ ] Persist all iterations to SQLite.
- Acceptance: median held-out F1 reported; repair measurably beats single-shot.

## M5 — Conversion, output & PR workflow

- [ ] Converters: Splunk SPL, Elastic Lucene (and ES|QL), KQL.
- [ ] Optional OpenSearch hit-count cross-check.
- [ ] Emitter: rules, positive/negative tests, per-rule report.
- [ ] `forge run --url <report> --pr` opens a PR with a score table.
- Acceptance: URL in → PR with rule, tests, conversions and score table.

## M6 — Sigma-Bench

- [ ] 30–50 curated public reports with gold TTPs and gold rules.
- [ ] Experiments: models, RAG variants, repair variants.
- [ ] Metrics from [Evaluation](evaluation.md); `forge bench --cached` reproduces committed results.
- [ ] Charts committed to `bench/results/`.
- Acceptance: results table and charts in the README.

## M7 — UI, docs & publication

- [ ] Streamlit app showing pipeline steps, iteration diffs, scores and conversions.
- [ ] README results, limitations, quickstart; blog post.
- Acceptance: v1.0.0 release and demo.
