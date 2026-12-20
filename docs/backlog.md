# Backlog

The task-level backlog for milestones M1 to M7, derived from the README plan. Each
milestone is tracked as a GitHub issue with the same checklist; work items that are
not code (and anything that would otherwise become a `TODO` in the source) live here.

## Carried over from M0

- [x] Record tokens/sec for the 2–3 candidate models on the maintainer's Mac with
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

## M1 — Datasets & execution engine (done, see the [M1 report](milestones/M1.md))

- [x] `datasets/manifest.yaml` with ≥ 40 attack datasets (46 delivered).
- [x] `datasets/download.py` / `forge datasets download`: idempotent, checksummed, data never committed.
- [x] `forge/execute/loader.py`: one SQLite table per logsource, raw JSON column.
- [x] `forge/execute/sqlite_exec.py`: pySigma SQLite backend; returns matched row IDs.
- [x] Cross-validate against Zircolite on 20 SigmaHQ rules (20/20 agree).
- [x] Ground-truth labels per dataset.
- Acceptance met: 38/46 reference rules reach recall ≥ 0.9 with zero matches on the unrelated benign set.

### Carried over from M1

- [ ] Add OTRF Security-Datasets (zipped JSON, per-dataset licences) and Azure/GCP logs
      ([ADR 0007](decisions/0007-dataset-manifest-and-labels.md)).
- [ ] Dedicated benign corpora for CloudTrail, Okta and Windows Security: today's
      unrelated benign sets there hold 0 to 9 events per dataset (needed by M4 noise scores).
- [ ] Typed comparisons (`|gt`, `|lt`, `|gte`, `|lte`) compare text in the event store;
      store numbers as numbers or cast in the pipeline before a rule needs them.

## M2 — Ingestion & TTP extraction (see the [M2 report](milestones/M2.md))

- [x] HTML (trafilatura) and PDF (pypdfium2, [ADR 0010](decisions/0010-report-ingestion-libraries.md)) ingestion with size limits; 600-token chunks with overlap.
- [x] ATT&CK RAG index (name, description, detection analytics, log sources).
- [x] TTP extractor with JSON-schema output; dedupe across chunks ([ADR 0013](decisions/0013-two-step-ttp-extraction.md)).
- [x] Gold TTPs for 15 reports (authors' ATT&CK tables); precision / recall / F1.
- [x] Technique validators: exists, not deprecated, tactic matches (plus revoked-ID mapping and pre-compromise filter).
- Acceptance: extraction F1 ≥ 0.6 on the gold set with the best model. Met: held-out F1 0.632 with llama3.1:8b (all 15 reports 0.622).

### Carried over from M2

- [ ] Recall on compound sentences: split sentences that list several actions before
      the behaviour step, or try a larger model when the hardware allows.
- [ ] Faster extraction: batch the per-behaviour mapping calls or run them concurrently.
- [ ] A small committed LLM cache (or a cached integration test over a synthetic report)
      so CI exercises `forge extract` end to end without Ollama.
- [ ] Revisit the trafilatura import-time warning filter when urllib3 or trafilatura
      changes (issue #13).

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
