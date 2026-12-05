# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/pratikjeware/sigma-forge/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/pratikjeware/sigma-forge/releases/tag/v0.1.0
