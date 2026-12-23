# Backlog

The task-level backlog for milestones M1 to M7, derived from the README plan. Each
milestone is tracked as a GitHub issue with the same checklist; work items that are
not code (and anything that would otherwise become a `TODO` in the source) live here.

## Carried over from M0

- [x] Record tokens/sec for the 2–3 candidate models on the maintainer's Mac with
      `forge llm check` and add the table to the [M0 report](milestones/M0.md).
- [x] Enable GitHub Pages (source: GitHub Actions) and set the repository variable
      `DEPLOY_DOCS=true` so `.github/workflows/docs.yml` publishes the site.
- [x] Enable private vulnerability reporting (Settings > Code security), which `SECURITY.md` points to.
- [x] Enable branch protection on `main` (PR + passing CI checks required), per AGENTS.md A.4.
- [x] KQL conversion for M5: the released `pysigma-backend-kusto` 1.0.1 still needs
      pySigma 1.x, so it runs in the isolated `toolchains/kusto` sidecar
      ([ADR 0020](decisions/0020-kql-sidecar-and-conversion-pipelines.md)). Moving it into
      the main environment waits on a release for pySigma 2.x (see M5 carry-overs).
- [x] Make `sigma check` usable offline (it downloads MITRE reference data at run time);
      needed by the M3 validators and for reproducible CI
      ([ADR 0015](decisions/0015-sigma-check-offline.md)).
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

## M3 — Rule generation & static validation (see the [M3 report](milestones/M3.md))

- [x] SigmaHQ RAG index filtered by logsource (exact numpy index; each benchmark task's
      reference rule is excluded from its examples).
- [x] Field dictionaries for 7 logsources, plus Windows `registry_set` for three labelled
      datasets ([ADR 0014](decisions/0014-field-dictionaries.md)).
- [x] Generator → `RuleDraft` → YAML via `ruamel.yaml`; auto-fill `id`, `date`, `author`, `status` ([ADR 0016](decisions/0016-rule-draft-schema.md)).
- [x] Validator chain: `sigma check` (offline, [ADR 0015](decisions/0015-sigma-check-offline.md)), fields, tags, IOC-only lint.
- [x] Static repair loop (≤ 3 iterations, [ADR 0017](decisions/0017-sigmahq-examples-and-repair-loop.md)).
- [x] Acceptance: ≥ 85% of generated rules pass static validation after repair. Met:
      1.000 with qwen2.5-coder:7b (see the [M3 report](milestones/M3.md)).

The promptfoo regression suite was listed here, but the README plan puts it in M6 with
the other benchmark work; it moved there.

### Carried over from M3

- [x] Decide LangGraph orchestration when M4 adds the executor and scorer nodes: plain
      Python ([ADR 0019](decisions/0019-plain-python-orchestration.md)).
- [ ] Generation tasks from extracted TTPs of real reports (M3 uses one hand-written
      task per labelled dataset, so M4 can score each rule on its dataset).
- [ ] Field dictionaries for more log sources (macOS, M365, Windows network and file
      events) as datasets for them are added.

## M4 — Dynamic testing, scoring & repair (see the [M4 report](milestones/M4.md))

- [x] Executor node over the task's dataset and the benign events of its table (`forge.score`).
- [x] Scorer: TP, FP, FN, precision, recall, F1, zero-hit, noise, FN and FP samples.
- [x] Dynamic repair with ≤ 5 truncated FN and FP samples each ([ADR 0018](decisions/0018-dev-held-out-split-and-dynamic-repair.md)).
- [x] Dev / held-out split by event time; canary tests asserting the repair loop never sees held-out data.
- [x] Persist all iterations to SQLite (`FORGE_RUNS_DB`).
- [x] SigmaHQ reference baseline on the same split (`forge bench reference`): held-out median F1 1.000.
- [x] Acceptance: median held-out F1 reported; repair measurably beats single-shot. Met:
      mean F1 +0.100, 5 better and 0 worse (see the [M4 report](milestones/M4.md)).

### Carried over from M4

- [ ] Dedicated benign corpora (carried from M1) matter more now: the held-out benign
      pools of Windows Security, CloudTrail and Okta hold 2 to 5 events, so their noise
      scores say little.
- [ ] More labelled events per technique: 8 datasets have a single malicious event, so
      their dev split has no positives and only false positives can trigger a repair.

## M5 — Conversion, output & PR workflow (see the [M5 report](milestones/M5.md))

- [x] Converters: Splunk SPL, Elastic Lucene and ES|QL in process; KQL through the
      pySigma 1.x sidecar ([ADR 0020](decisions/0020-kql-sidecar-and-conversion-pipelines.md)).
- [ ] Optional OpenSearch hit-count cross-check (carried over).
- [x] Emitter: rules, positive/negative tests, per-rule report, run summary
      ([ADR 0021](decisions/0021-output-layout-and-pull-request-workflow.md)).
- [x] `forge run <report> --pr` opens a PR with a score table.
- [x] Acceptance: URL in → PR with rule, tests, conversions and score table. Live run
      2026-12-22 ([PR #32](https://github.com/pratikjeware/sigma-forge/pull/32), 38
      rules); rule quality gaps are listed in the M5 report.

### Carried over from M5

- [ ] OpenSearch cross-check: index the event store in a local OpenSearch container and
      confirm each converted Lucene query returns the executor's hit count.
- [ ] Contribute pySigma 2.x support to `pySigma-backend-kusto` (or adopt its release)
      and retire the sidecar (ADR 0020).
- [ ] KQL for `windows/security` rules without an `EventID` (the `azure_monitor`
      pipeline cannot pick a table) and for non-Windows log sources.
- [ ] A test runner for the emitted `tests/<id>/*.json` fixtures in a detection repository.

## M6 — Sigma-Bench (see the [M6 report](milestones/M6.md))

- [ ] 30–50 curated public reports with gold TTPs and gold rules (15 from M2; the
      expansion needs pinned report snapshots).
- [x] Experiments: models, RAG variants, repair variants (`forge bench ablation`,
      [ADR 0022](decisions/0022-sigma-bench-ablation-grid.md)).
- [x] Metrics from [Evaluation](evaluation.md); `forge bench --cached` reproduces committed results.
- [x] Charts committed to `bench/results/` (drawn by `forge bench report`).
- [x] promptfoo regression suite for the extraction and generation prompts (moved from M3),
      with a CI gate on prompt changes ([ADR 0023](decisions/0023-promptfoo-prompt-regression-suite.md)).
- [x] First recorded prompt-suite run (`scripts/prompt_suite.sh`) and its `baseline.json`.
- [x] Acceptance: results table and charts in the README (runs 2026-12-21, [M6 report](milestones/M6.md)).

### Carried over from M6

- [ ] Held-out detection quality. Improved on 2026-12-23: mean held-out F1 0.398 → 0.635,
      rules matching no held-out attack event 56.5% → 32.6%
      ([M4 report](milestones/M4.md)); the SigmaHQ reference rules reach a mean of 0.919.
      Left: the 15 rules that still match nothing, and a test on attack variants and benign
      activity that are not from the same recordings, above all for rules that are only a
      program name.

- [x] Static repair cannot fix some drafts: pySigma's messages for `sigma.condition` and
      `sigma.invalid_modifier_combinations` did not say how to fix the rule, and a
      repeated draft made every later repair the same cached request. Findings now
      list the selections and use rule syntax, and a repeated draft ends the loop
      ([ADR 0024](decisions/0024-actionable-repair-feedback.md)).
- [x] Re-run the M3 generation and M4 detection benchmarks with ADR 0024's repair
      feedback (run 2026-12-21; [M3](milestones/M3.md), [M4](milestones/M4.md)).
- [ ] Prompt-suite known failures to fix (see `bench/promptfoo/baseline.json`): the
      Windows behaviour excerpt (llama3.1:8b quotes only "whoami /priv", too short to
      count as evidence) and `whoami /priv` mapped to T1069.001 instead of T1033.

- [ ] Candidate summaries in the mapping prompt (`forge.extract.extractor._summary`) cut
      the first sentence only at ". ", so 59 of 697 active techniques (T1561.001, for
      one) show a paragraph break and a word cut at 200 characters. Fixing it changes
      the mapping prompt, so the M2 extraction results must be re-run with it.

- [ ] Latency beyond generation time: cache prompt-processing time with each answer.

## M7 — UI, docs & publication (see the [M7 report](milestones/M7.md))

- [x] Streamlit app showing pipeline steps, iteration diffs, scores and conversions,
      with download and pull request (`forge ui`, [ADR 0025](decisions/0025-streamlit-web-ui.md)).
- [x] README quickstart and limitations (results block generated with the M6 runs).
- [ ] Blog post and CFP: written in `docs/publication/`, results included; publishing and
      submitting are the maintainer's step.
- [x] Acceptance: v1.0.0 release (2026-12-23) and a demo GIF recorded from a real run.

### Carried over from M7

- [ ] Per-call progress in the UI (an observer inside the generator).
- [ ] Show an earlier run's conversions and test events in Past runs.
