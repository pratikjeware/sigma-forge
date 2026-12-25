# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Converted queries follow the updated pySigma backends, compared on all 3,807 rules of the
  pinned SigmaHQ checkout (no rule gained or lost a conversion, the SQLite queries used for
  scoring are identical, and `sigma check` findings are unchanged):
  - ES|QL string matches are case-insensitive, as Sigma defines them. Queries converted
    before missed events whose case differed from the rule, so convert them again.
  - Lucene and ES|QL for Windows match Sysmon hashes in the ECS hash fields (for example
    `process.pe.imphash`) and registry DWORD values as decimal strings.
  - SPL matches the `?` wildcard with a regular expression instead of `*`.
- Dependencies: pySigma 2.4.0 → 2.5.0, pySigma-backend-splunk 3.0.1 → 3.3.0,
  pySigma-backend-elasticsearch 2.2.0 → 2.3.0, PyYAML 6.0.4 → 6.0.5, and
  `actions/upload-pages-artifact` 5.0.0 → 5.0.1 in the docs workflow.

### Security

- The backend updates fix rule values and field names that could change the structure of a
  converted query, including GHSA-22qm-6xm7-ghg8 and GHSA-rvxw-fc54-x7qr (Splunk),
  GHSA-qhh7-7wpq-g242 (Elasticsearch). PyYAML 6.0.5 bounds base-60 integer parsing
  (CVE-2026-142207).

## [1.0.0] - 2026-12-23

First release. All milestones M0 to M7 are built, the acceptance runs were made with
local models on the maintainer's Mac, and the results are committed in `bench/results/`.
Known limits are listed in the README; open work is in the
[backlog](docs/backlog.md), including the growth of the gold set from 15 to 30–50
reports (M6).

### Added

- Results section of the blog post draft and the CFP abstract, from the committed
  Sigma-Bench results.
- Demo GIF of the web UI (`docs/assets/demo.gif`, embedded in the README), recorded from
  a real `forge ui` run of the archived CISA AA23-136A advisory (M7).
- Second benchmark run (2026-12-22) after ADR 0025: M3 static pass rate 0.978 with
  qwen2.5-coder:7b (bar 0.85, met; was 0.522), M4 mean held-out F1 0.298 → 0.398 after
  repair (+0.100, met), all nine Sigma-Bench cells re-run, and the prompt-suite baseline
  at 8 of 10 cases. The first run's qwen2.5:7b-instruct M3 and M4 result files are
  replaced; the M3, M4 and M6 reports keep both runs.
- Logic checks on every rule: `logic.contradiction` (one event required to be two
  different events), `logic.event-id` (partial `EventID` match) and, for generated rules,
  `logic.report-text` (a command line searched for a phrase of the report)
  ([ADR 0028](docs/decisions/0028-condition-feedback-and-logic-checks.md)).
- Event catalogues for Windows Security (Microsoft's list) and Okta (every event type):
  the generation prompt shows the events closest to the behaviour, and an Okta event type
  that does not exist is a `fields.event` error
  ([ADR 0029](docs/decisions/0029-event-catalogues.md)).
- Pruning after dynamic repair: when no draft passes its dev test, the conditions that match
  no malicious dev event are left out and the shorter rule is validated and tested as one
  more attempt. The per-rule report says so
  ([ADR 0031](docs/decisions/0031-prune-blocking-conditions.md)).
- Third M3 and M4 benchmark run (2026-12-23, qwen2.5-coder:7b): mean held-out F1 of
  generated rules 0.398 → 0.635, rules matching no held-out attack event 26 → 15 of 46,
  static pass rate 0.978 → 1.000. The final mean F1 rises in all nine Sigma-Bench cells
  ([M6 report](docs/milestones/M6.md)). The held-out half holds later events of the same attack
  recordings ([M4 report](docs/milestones/M4.md)).
- Benchmark results from the maintainer's Mac (2026-12-21): M3 generation, M4 detection
  and the nine Sigma-Bench cells in `bench/results/`, the passing rules in
  `bench/rules/m3` and `bench/rules/m4`, the README results block and charts, and the
  findings in the M3, M4 and M6 reports. M3 (0.522 against 0.85) and the M4 repair gain
  are not met; M6's acceptance is.

### Security

- CI's `pip-audit` ignores CVE-2026-137940 (pillow 13.0.0 ImageMath). No fixed release
  exists yet, and Sigma Forge never reaches that code. The ignore is to be removed once
  Pillow ships a fix ([ADR 0026](docs/decisions/0026-pip-audit-ignore-for-unfixed-pillow-advisory.md),
  issue #30).

### Fixed

- `forge run` tests and repairs a rule only on a dataset of the behaviour its TTP
  names, not on any dataset of the same technique ID. The five held-out scores of 0.000 in
  the first live run came from datasets of other behaviours. Seven datasets with revoked
  technique IDs can now be picked
  ([ADR 0030](docs/decisions/0030-match-datasets-by-behaviour.md)).
- `forge run` and `forge generate` map a TTP's loosely suggested log source to a field
  dictionary: a missing product comes from the TTP's platform, and a reviewed alias
  table maps names such as `process`, `registry` and `security`. The per-rule report
  shows the mapping. The first live run (AA23-136A, llama3.1:8b) wrote no rule because
  none of its 61 TTPs matched exactly
  ([ADR 0027](docs/decisions/0027-map-suggested-log-sources.md)).
- The KQL sidecar reports a rule that pySigma-backend-kusto rejects with `ValueError`
  or `NotImplementedError` (for example an EventID wildcard such as `*4660*`) as a
  failed KQL conversion. Before, the sidecar crashed and `forge run` stopped.
- pySigma findings are sorted within each validator. `dangling_detection` built its
  issues from a set, so their order (and the repair prompt and its cache key) changed
  with each process's hash seed, and `forge bench --cached` could miss.

### Changed

- README, docs home page, evaluation page and the M4 and M7 reports state the results of
  the acceptance runs instead of "pending".
- The version links below point at commits for 0.1.0 to 0.8.0, which were never tagged.
- The generation prompts say that `all` goes only with `contains` and two or more values,
  and that conditions name the defined selections (`1 of selection_*` only for that
  prefix); these two mistakes caused 20 of M3's 22 failures
  ([ADR 0025](docs/decisions/0025-generation-prompt-and-per-stage-models.md)).
- Default models per stage: `FORGE_MODEL` (generation) is now `qwen2.5-coder:7b`, and the
  new `FORGE_EXTRACT_MODEL` (extraction) is `llama3.1:8b`; `forge run` records both and
  `forge doctor` checks both. The prompt suite uses the same models.

## [0.8.0] - 2026-12-20

Milestone M7 (UI, docs and publication). The v1.0.0 release and the demo wait for the
acceptance runs.

### Added

- Web UI: `forge ui [--port]` serves a Streamlit app on 127.0.0.1 only. **New run**
  shows the pipeline steps live and, per TTP, the evidence, dev and held-out scores,
  the final rule, every iteration with its findings, dev score and diff, the
  conversions and the test events; it writes the files, offers them as a zip and opens
  the pull request. **Past runs** browses `FORGE_RUNS_DB` read-only
  ([ADR 0025](docs/decisions/0025-streamlit-web-ui.md)).
- `forge.flow`: `run_report()` with step events and `pull_request()`, shared by
  `forge run` and the UI.
- `RunStore.open(read_only=True)`, `RunStore.runs()`, `attempts()` and `held_out()`.
- Optional dependency extra `ui` (Streamlit 1.68), included in the dev group.
- Docs: ADR 0025, `forge ui` in usage, the UI in architecture and the threat model,
  README limitations, a draft blog post and CFP abstract, and the
  [M7 report](docs/milestones/M7.md).

### Changed

- `forge run` delegates to `forge.flow`; its output is unchanged.
- pySigma findings are written for a reader and the repair turn: `sigma.condition`
  lists the rule's selections, and issue details use rule syntax
  (`detection_item='Image|all: a.exe'`) instead of Python reprs
  ([ADR 0024](docs/decisions/0024-actionable-repair-feedback.md)).
- The generator stops repairing when a repair returns the draft it was asked to fix,
  since the next request would be identical. M3 and M4 repair requests change, so
  those benchmarks need a re-run.

## [0.7.0] - 2026-12-20

Milestone M6 (Sigma-Bench). Ablation runs, the first prompt-suite run and the gold-set
expansion pending.

### Added

- `forge.bench.ablation` and CLI `forge bench ablation [--model] [--variant] [--only]
  [--out-dir] [--cached]`: the experiment grid of `bench/experiments.yaml` (3 models ×
  3 context variants), one detection run per cell, with static pass rate per stage,
  field hallucination, held-out F1 per stage, zero-hit rate, repair gain, calls, tokens
  and generation time ([ADR 0022](docs/decisions/0022-sigma-bench-ablation-grid.md)).
- `forge.bench.report`, `forge.bench.charts` and CLI `forge bench report [--check]`:
  summary, Markdown table, two SVG charts and the README results block, generated from
  the result files; `forge bench --cached` reproduces every cell and checks them all.
- `forge.bench.prompt_suite`, `bench/promptfoo/` and `scripts/prompt_suite.sh`: a
  promptfoo regression suite of ten cases over the extraction and generation prompts,
  each stage on the model the benchmarks chose for it and generation graded after
  static repair; CLI `forge bench prompts --record|--check` and a CI step that fails when a prompt
  changes without a recorded run; a run is refused if a case that passed in
  `bench/promptfoo/baseline.json` now fails ([ADR 0023](docs/decisions/0023-promptfoo-prompt-regression-suite.md)).
- Prompt files `generate_system_no_fields.md` and `generate_user_no_fields.md`, and
  `GeneratorConfig.show_fields`, for the variant without the field list.
- Settings `FORGE_EXPERIMENTS` and `FORGE_RESULTS_DIR`.
- Docs: ADRs 0022 and 0023, Sigma-Bench and prompt-suite sections in evaluation, usage,
  configuration and development, and the [M6 report](docs/milestones/M6.md).

### Changed

- `Attempt` records the generation time Ollama reported (`eval_duration_ns`).
- The detection run (`DetectionRun`, was private) takes its generator settings, so
  `forge bench detection` and `forge bench ablation` share it.
- matplotlib 3.11 is a runtime dependency (charts).

## [0.6.0] - 2026-12-20

Milestone M5 (Conversion, output and PR workflow). Acceptance run pending.

### Added

- `forge.convert`: conversion of validated rules to Splunk SPL, Elastic Lucene and
  ES|QL in process, and to Microsoft KQL through the released pySigma-backend-kusto
  1.0.1 in the isolated, locked `toolchains/kusto` environment (pySigma 1.5.1); the
  pipeline is chosen by log source and every conversion records its status, pipeline
  and field mapping ([ADR 0020](docs/decisions/0020-kql-sidecar-and-conversion-pipelines.md)).
- CLI `forge convert RULES... [--target ...]`.
- `forge.output`: rule and run records, positive and negative test events from the
  event store, Markdown per-rule reports and the run summary with the score table, the
  `rules/` `tests/` `reports/` layout (never overwriting a rule file) and the git/gh pull
  request workflow ([ADR 0021](docs/decisions/0021-output-layout-and-pull-request-workflow.md)).
- `forge.pipeline.DetectionPipeline` and CLI `forge run SOURCE [--out] [--target] [--pr]`:
  report in, rules with dev-split repair, held-out scores, conversions, tests and
  reports out, optionally as a pull request.
- `forge.proc`: the single place that runs programs, with argument lists, no shell,
  timeouts and bounded output.
- `logsource_table()` in the executor; `extract_report()` shared by `forge extract` and
  `forge run`; setting `FORGE_KUSTO_TOOLCHAIN_DIR`.
- CI: the KQL sidecar is set up for the tests and the toolchain smoke test (which now
  runs `forge convert`), pip-audit covers its lock file, Dependabot watches it.
- Docs: ADRs 0020 and 0021, M5 sections in usage, configuration, installation,
  architecture, threat model and development, and the [M5 report](docs/milestones/M5.md).

### Changed

- `pysigma-backend-elasticsearch` is a runtime dependency (it was in the toolchain group).
- `SplitScorers` (was a private helper of the detection commands) lives in `forge.score`.
- ADR 0004's KQL part is resolved by ADR 0020.

## [0.5.0] - 2026-12-20

Milestone M4 (Dynamic testing, scoring and repair). Acceptance run pending.

### Added

- `forge.execute.split`: every dataset split into dev and held-out halves by event time,
  separately for malicious and benign events ([ADR 0018](docs/decisions/0018-dev-held-out-split-and-dynamic-repair.md)).
- `forge.score`: event-level scorer bound to one dataset and one split: TP, FP (the
  dataset's and its table's other benign events), FN, precision, recall, F1, zero-hit,
  noise per 10,000 benign events, and up to five FN and FP samples rendered from the
  dictionary fields with bounded size.
- Dynamic repair in `RuleGenerator`: valid rules are tested on the dev split and sent
  back with counts and samples while recall is below 0.8 or they match benign events,
  at most three rounds (`forge.generate.dynamic`, prompt `dynamic_repair_user.md`); the
  final rule is the valid attempt with the best dev F1.
- `forge.runs`: append-only SQLite record of benchmark runs, every attempt and the
  held-out scores.
- `forge.bench.detection` and CLI `forge bench detection` (with `--cached`): held-out
  F1 of the single-shot, static-repair and final rules, repair gain, zero-hit rate and
  noise; `forge bench reference` (with `--check`): the SigmaHQ reference rules scored on
  the same split, committed as `bench/results/m4-reference.json` (held-out median F1
  1.000, mean 0.919); `forge score` for one rule.
- Settings: `FORGE_MAX_DYNAMIC_REPAIRS`, `FORGE_MIN_RECALL`, `FORGE_MAX_FALSE_POSITIVES`,
  `FORGE_RUNS_DB`.
- CI: the dataset job checks that `forge bench reference` reproduces the committed baseline.
- Docs: ADR 0018 and [ADR 0019](docs/decisions/0019-plain-python-orchestration.md), M4
  sections in usage, configuration, evaluation, architecture, threat model and
  development, and the [M4 report](docs/milestones/M4.md).

### Changed

- Orchestration stays a plain Python state machine; LangGraph is dropped from the plan
  (ADR 0019, README updated).
- `forge.cli_generate` exposes `GenerationContext`, `generation_context`,
  `generator_config` and `model_slug` for the M4 commands.

## [0.4.0] - 2026-12-20

Milestone M3 (Rule generation and static validation). Acceptance run pending.

### Added

- `field_dictionaries/`: eight field dictionaries (Windows process creation, Windows
  Security, Windows registry set, AWS CloudTrail, Azure sign-in logs, GCP audit, Okta,
  Linux auditd), each with its documentation sources and the date checked, and
  `forge.fields` to load, match (exact, `prefix.*` wildcards, case-only suggestions) and
  curate them ([ADR 0014](docs/decisions/0014-field-dictionaries.md)).
- `forge.validate`: the static validator chain: pySigma parsing and validators run
  offline against the pinned ATT&CK bundle ([ADR 0015](docs/decisions/0015-sigma-check-offline.md)),
  field dictionary check, ATT&CK tag checks and the IOC-only lint, with documented finding
  codes ([reference](docs/reference/validators.md)).
- `forge.generate`: the `RuleDraft` schema, YAML rendering with ruamel.yaml (auto-filled
  `id`, `date`, `author`, `status: experimental`) and the generator with up to three
  static repair turns ([ADR 0016](docs/decisions/0016-rule-draft-schema.md),
  [ADR 0017](docs/decisions/0017-sigmahq-examples-and-repair-loop.md)).
- `forge.rag.sigma_index`: the SigmaHQ rule corpus and example retriever, filtered by
  log source and excluding given rule IDs.
- `forge.bench.generation` and `bench/generation/tasks.yaml`: 46 generation tasks, one
  per labelled dataset, with static pass rate, single-shot pass rate, field
  hallucination rate and repair counts.
- CLI: `forge sigma index`, `forge fields list|reference|suggest`, `forge validate`,
  `forge generate`, `forge bench generation` (with `--cached`).
- Settings: `FORGE_FIELD_DICTIONARIES_DIR`, `FORGE_SIGMA_INDEX`,
  `FORGE_PYSIGMA_CACHE_DIR`, `FORGE_EXAMPLES_K`, `FORGE_MAX_REPAIRS`,
  `FORGE_GENERATE_NUM_CTX`, `FORGE_RULE_AUTHOR`, `FORGE_GENERATION_TASKS`.
- Docs: field dictionary and validator reference pages, M3 sections in usage,
  configuration, development, evaluation, installation, architecture and threat model,
  and the [M3 report](docs/milestones/M3.md).
- Dependency: `ruamel-yaml` (>=0.18,<0.20).

### Changed

- `VectorIndex.search` takes an optional `include` filter, and `load` names the command
  that rebuilds a stale index.
- The promptfoo regression suite moved from the M3 to the M6 backlog, matching the
  README plan.

## [0.3.0] - 2026-12-19

Milestone M2 (Ingestion and TTP extraction).

### Added

- `forge.ingest`: bounded report fetching (http/https only, size cap enforced while
  streaming, timeout, at most 5 redirects), HTML to text with trafilatura, PDF to text
  with pypdfium2 (page limit), Markdown/text passthrough, a section filter that drops
  indicator lists, defender guidance and boilerplate, and paragraph-packing chunking
  with overlap ([ADR 0010](docs/decisions/0010-report-ingestion-libraries.md)).
- `forge.attack`: ATT&CK Enterprise 19.2 from the pinned STIX bundle (SHA-256 checked),
  with detection analytics and log sources from v18+ detection strategies, revoked-ID
  resolution and legacy tactic aliases (`defense-evasion`); validators for malformed,
  unknown, deprecated and pre-compromise techniques and for the tactic
  ([ADR 0011](docs/decisions/0011-attack-stix-data.md)).
- `forge.rag`: an exact numpy vector index saved as `.npz` (no pickle) with corpus,
  model and document-hash metadata, and the ATT&CK technique retriever over
  nomic-embed-text embeddings ([ADR 0012](docs/decisions/0012-vector-index-and-chunking.md)).
- `forge.extract`: two-step TTP extractor (behaviours with grounded evidence quotes,
  then one mapping call per behaviour over its retrieved candidates), cross-chunk
  dedupe, and recorded rejection reasons
  ([ADR 0013](docs/decisions/0013-two-step-ttp-extraction.md)).
- `forge.models`: `TTP`, `Observable`, `LogSource` and the LLM answer schemas.
- `forge.bench` and `bench/gold/ttps.yaml`: 15 CISA advisories pinned as Internet
  Archive snapshots with the authors' ATT&CK technique IDs (5 dev, 10 test),
  answer-key removal, technique-level and exact-ID precision, recall and F1.
- CLI: `forge attack download|index`, `forge extract`, `forge bench extraction`
  (with `--cached`, which answers only from the LLM cache and checks the committed
  result).
- `OllamaClient.embed()` (`/api/embed`, cached), a `num_ctx` generation option and a
  cache-only mode.
- Settings `FORGE_ATTACK_BUNDLE`, `FORGE_ATTACK_INDEX`, `FORGE_EMBED_DOCUMENT_PREFIX`,
  `FORGE_EMBED_QUERY_PREFIX`, `FORGE_INGEST_MAX_BYTES`, `FORGE_INGEST_MAX_PDF_PAGES`,
  `FORGE_INGEST_TIMEOUT_S`, `FORGE_CHUNK_TOKENS`, `FORGE_CHUNK_OVERLAP_TOKENS`,
  `FORGE_CANDIDATES_K`, `FORGE_EXTRACT_NUM_CTX`, `FORGE_GOLD_TTPS`,
  `FORGE_REPORTS_CACHE_DIR`, `FORGE_MIN_CONFIDENCE` (default 0.85) and `FORGE_THINK`.
- `bench/results/m2-extraction-llama3.1-8b.json`: technique-level F1 0.632 on the 10
  held-out reports (0.622 on all 15), which meets the M2 acceptance bar of 0.6.
- Unusable model answers (schema violations, and Ollama aborting a looping generation)
  cost only that call: they are recorded as rejections, counted as `failed_calls`, and
  aborts are cached so `--cached` replays them.
- Docs: ADRs 0010–0013, M2 report, extraction evaluation protocol and results,
  architecture data flow and sequence for extraction, threat model rows for report
  fetching, parsers, ATT&CK data and gold snapshots.

### Changed

- README M2 plan, by ADR: pypdfium2 instead of PyMuPDF (AGPL), a numpy index instead
  of Chroma, 600-token chunks instead of ~1,500, and two-step extraction instead of one
  prompt per chunk.
- New runtime dependencies: `trafilatura`, `pypdfium2`, `numpy`.
- yamllint allows unbreakable `key: <URL>` lines.

## [0.2.0] - 2026-12-07

Milestone M1 (Datasets and execution engine), and the M0 on-Mac measurement.

### Added

- `datasets/manifest.yaml`: 46 labelled attack datasets from splunk/attack_data
  (Apache-2.0, pinned commit): 31 Windows Sysmon, 7 Windows Security, 4 AWS CloudTrail,
  4 Okta, each with SHA-256, log source, ATT&CK techniques, a SigmaHQ reference rule and
  a `malicious_filter` ground-truth label ([ADR 0007](docs/decisions/0007-dataset-manifest-and-labels.md)).
- `forge.datasets`: validated manifest model and an idempotent, size-capped,
  checksummed downloader; `datasets/download.py` wrapper.
- `forge.execute`: bounded parsers (defusedxml for Windows XML, JSON lines, JSON record
  files), a SQLite event store with one table per log source, a pySigma SQLite executor
  with Sysmon and table-routing pipelines, and rule evaluation (recall, false positives,
  matches on the unrelated benign set) ([ADR 0008](docs/decisions/0008-sqlite-event-store.md)).
- CLI: `forge datasets download|load|verify` and `forge execute`.
- Settings `FORGE_DATASETS_MANIFEST`, `FORGE_DATASETS_DIR`, `FORGE_EVENTS_DB`,
  `FORGE_SIGMA_RULES_DIR`, `FORGE_DATASET_TIMEOUT_S`.
- `scripts/zircolite_crosscheck.py` and `datasets/crosscheck.yaml`: the executor agrees
  with Zircolite v4.10.2 on 20/20 SigmaHQ rules
  ([ADR 0009](docs/decisions/0009-zircolite-cross-check.md)); CI job `executor-crosscheck`
  downloads, loads, verifies and cross-checks on every push.
- Docs: evaluation (datasets, labelling method, M1 results, reproduction), usage,
  configuration, architecture (data flow and sequence diagrams), threat model,
  development (adding a dataset), installation, ADRs 0007–0009, M1 report.

### Changed

- M0 report: live Ollama results on an Apple M5 (qwen2.5:7b-instruct 28.1,
  llama3.1:8b 26.3, qwen2.5-coder:7b 27.8 tokens/sec, all schema-valid); M0 is complete.
- `pysigma-backend-sqlite` moved from the toolchain group to runtime dependencies; added
  `pysigma-pipeline-sysmon`, `defusedxml` and `pyyaml`.

## [0.1.0] - 2026-12-05

Milestone M0 (Foundations).

### Added

- `uv` project (`pyproject.toml`, `uv.lock`) for Python 3.12 with runtime, `dev`,
  `docs` and `toolchain` dependency groups.
- `forge` CLI with `version`, `doctor` (pySigma Splunk conversion + Ollama model check)
  and `llm check` (JSON-schema structured output and tokens/sec).
- Typed settings (`FORGE_*` env vars, `.env`), `.env.example`, text/JSON logging.
- `OllamaClient` with JSON-schema structured output, pydantic validation, bounded
  response size, timeouts and a deterministic on-disk response cache.
- Sigma toolchain: sigma-cli 4.x with Splunk, Elasticsearch and SQLite backends;
  `scripts/toolchain_smoke.sh` converts pinned SigmaHQ rules.
- Quality gates: ruff (lint + format), yamllint, mypy --strict, deptry, pytest with
  coverage, bandit, semgrep, pip-audit, gitleaks; pre-commit hooks and GitHub Actions CI;
  GitHub Pages docs workflow; Dependabot.
- MkDocs Material site: design, architecture, threat model, installation, usage,
  configuration, development, evaluation, backlog, ADRs 0001–0006, M0 report.
- `LICENSE` (MIT, proposed in ADR 0006), `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`.

### Changed

- README M0 plan: black replaced by `ruff format` (ADR 0002); the Kusto backend is
  deferred until it supports pySigma 2.x (ADR 0004).

[Unreleased]: https://github.com/pratikjeware/sigma-forge/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/pratikjeware/sigma-forge/releases/tag/v1.0.0
[0.8.0]: https://github.com/pratikjeware/sigma-forge/compare/d7f8491...39072fc
[0.7.0]: https://github.com/pratikjeware/sigma-forge/compare/313b8db...d7f8491
[0.6.0]: https://github.com/pratikjeware/sigma-forge/compare/1f0e2b7...313b8db
[0.5.0]: https://github.com/pratikjeware/sigma-forge/compare/d291113...1f0e2b7
[0.4.0]: https://github.com/pratikjeware/sigma-forge/compare/1e53c8c...d291113
[0.3.0]: https://github.com/pratikjeware/sigma-forge/compare/42689e9...1e53c8c
[0.2.0]: https://github.com/pratikjeware/sigma-forge/compare/de7d945...42689e9
[0.1.0]: https://github.com/pratikjeware/sigma-forge/commits/de7d945
