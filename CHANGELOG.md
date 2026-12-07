# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/pratikjeware/sigma-forge/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/pratikjeware/sigma-forge/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/pratikjeware/sigma-forge/releases/tag/v0.1.0
