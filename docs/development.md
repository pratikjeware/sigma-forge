# Development

Read `AGENTS.md` in the repository root first: it defines the prime directives
(patch-free build, verify before use, docs as a deliverable), the workflow per task and
the Definition of Done. This page is the practical how-to.

## Setup

```bash
uv sync                       # all dependency groups from uv.lock
uv run pre-commit install     # run the hooks on every commit
```

## Repository layout (M2)

```text
forge/                 package (see Architecture for the module map)
  cli.py               Typer CLI entry point (`forge`)
  cli_datasets.py      `forge datasets ...` and `forge execute`
  cli_extract.py       `forge attack ...`, `forge extract` and `forge bench extraction`
  models.py            TTP, Observable, LogSource and the raw LLM answer shapes
  cli_support.py       exit codes, settings loading, error reporting for commands
  config.py            typed settings
  errors.py            ForgeError base class
  logging_config.py    text / JSON logging
  toolchain.py         pySigma self-check
  llm/                 Ollama client, response cache, smoke check
  datasets/            manifest model and downloader
  execute/             parsers, SQLite event store, pySigma executor, evaluation
  ingest/              bounded fetch, HTML/PDF/Markdown conversion, section filter, chunking
  attack/              ATT&CK STIX catalogue, pinned bundle download, technique validators
  rag/                 numpy vector index and the ATT&CK technique retriever
  extract/             two-step TTP extractor and its prompt templates (prompts/*.md)
  bench/               gold sets, snapshot fetching, metrics, extraction benchmark
bench/
  gold/ttps.yaml       15 reports with their authors' ATT&CK technique IDs (dev/test split)
  results/             committed benchmark results (JSON), one file per model
datasets/
  manifest.yaml        the 46 labelled datasets (data itself is never committed)
  crosscheck.yaml      dataset ids used for the Zircolite cross-check
  download.py          thin wrapper around `forge datasets download`
  data/                downloaded files (git-ignored)
tests/
  factories.py         synthetic events, manifest entries and rules for tests
  attack_factories.py  synthetic ATT&CK STIX bundle, catalogue and a minimal PDF builder
  unit/                fast tests, all I/O mocked
  integration/         real sigma-cli and the cached-LLM path, still offline
  fixtures/            project-authored Sigma rules and a synthetic HTML advisory
scripts/
  toolchain_smoke.sh   converts pinned SigmaHQ rules with sigma-cli (and checks them out)
  zircolite_crosscheck.py  executor vs Zircolite on the cross-check pairs
vendor/                git-ignored checkouts (SigmaHQ, Zircolite)
.forge-cache/          git-ignored: LLM cache, ATT&CK bundle and index, report snapshots
docs/                  this site (MkDocs Material)
```

## Quality gates

Every gate from AGENTS.md A.4 runs in CI (`.github/workflows/ci.yml`). Run them locally
before pushing:

| Gate | Command |
|---|---|
| Format | `uv run ruff format --check .` |
| Lint (incl. complexity ≤ 10) | `uv run ruff check .` |
| YAML lint | `uv run yamllint --strict .` |
| Types | `uv run mypy` (strict, configured in `pyproject.toml`) |
| Dependencies | `uv run deptry .` |
| Tests + coverage | `uv run pytest -q --cov=forge --cov-fail-under=85` |
| Code security | `uv run bandit -c pyproject.toml -r forge -ll` and `uvx --from semgrep==1.188.0 semgrep scan --metrics=off --config p/python --error forge tests` |
| Dependency vulns | `uv export --frozen --all-groups --no-emit-project -o /tmp/req.txt && uv run pip-audit --strict --disable-pip --require-hashes -r /tmp/req.txt` |
| Secrets | `gitleaks git .` (also a pre-commit hook) |
| Docs | `uv run mkdocs build --strict` |
| Sigma toolchain | `scripts/toolchain_smoke.sh` |
| Datasets and executor cross-check | `uv run forge datasets download && uv run forge datasets load && uv run forge datasets verify && uv run python scripts/zircolite_crosscheck.py` (setup in [Evaluation](evaluation.md#reproducing-the-m1-numbers)) |

`uv run pre-commit run -a` runs format, lint, YAML lint, mypy, deptry and gitleaks in one go.

## Tests

- Unit tests mock every external system: `respx` stands in for the Ollama server and
  for dataset downloads, and an in-memory class implements `ResponseCache`. No test
  needs a running model or network access.
- Dataset tests use `tests/factories.py`, which builds small synthetic Sysmon XML and
  CloudTrail events (harmless commands, placeholder hosts) and matching manifest
  entries; no test reads downloaded attack data.
- `tests/conftest.py` clears `FORGE_*` variables and runs each test in a temporary
  directory, so a developer's `.env` never leaks into results.
- Integration tests (`-m integration`) drive the real sigma-cli `convert` command and
  the CLI's cached-LLM path; they need no network.
- Each feature needs positive, negative and edge-case tests. Coverage must stay ≥ 85%
  overall and ≥ 95% on detection and scoring code once it exists.

## Adding a CLI command

1. Put the logic in a pure, injectable function in the relevant module and unit-test it.
2. Add a thin Typer command in `forge/cli.py` with a docstring that includes an
   `Example:` line (it becomes the `--help` text).
3. Raise a module-specific `ForgeError` subclass on failure; the command converts it to
   exit code 1. Configuration problems exit with 2.
4. Document the command in `usage.md` with real output, and any new setting in
   `configuration.md` and `.env.example`.

## Adding a dataset

1. Pick a file from the pinned splunk/attack_data commit whose format the parser reads
   (`xml_wineventlog`, `json_lines` or `json_records`) and whose licence is Apache-2.0.
2. Take `sha256` and `size_bytes` from the file's Git LFS pointer (the pointer, not the
   media file, is what the Git tree stores).
3. Add an entry to `datasets/manifest.yaml`: a slug `id`, a short `description`, the
   `logsource`, `technique_ids` (verify them against ATT&CK) and, if SigmaHQ has a rule
   for the behaviour, its path as `reference_rule`.
4. Download and load it (`forge datasets download --only <id>` then `load --only <id>`)
   and read its events. Write the `malicious_filter` from what the events show, never
   by running the reference rule ([ADR 0007](decisions/0007-dataset-manifest-and-labels.md)).
5. Run `forge datasets verify --only <id>` and explain any shortfall in
   [Evaluation](evaluation.md). If the logsource is new, add it to
   `SUPPORTED_LOGSOURCES` in `forge/execute/sqlite_exec.py` with a test.

## Changing the extraction prompts

The templates live in `forge/extract/prompts/` (`behaviours_*.md` for step 1,
`mapping_*.md` for step 2) and are filled by `fill()`, which replaces `{{name}}`
placeholders in one pass. Any prompt change changes every cache key, so:

1. Tune on the `dev` split only: `uv run forge bench extraction --split dev --model <tag>`.
2. Never look at `test` reports' outputs while tuning; run the whole set once at the end.
3. Commit the new `bench/results/*.json` with the prompt change and update the tables in
   [Evaluation](evaluation.md) and the README.

## Adding a gold report

1. Choose a public report whose authors published ATT&CK technique IDs, with a licence
   that allows fetching it for evaluation.
2. Find an Internet Archive snapshot (`https://archive.org/wayback/available?url=...`)
   and use its `id_` URL, which returns the original bytes.
3. Download it, compute its SHA-256, and transcribe the technique IDs from the authors'
   ATT&CK table *as published* (the evaluator maps revoked IDs).
4. Add the entry to `bench/gold/ttps.yaml` with `split: test` unless the dev split is
   being rebalanced on purpose, and check `prepare_eval_text` removes the table (run
   `forge bench extraction --only <id>` and confirm no ID survives in the chunks).

## Updating ATT&CK

Change `ENTERPRISE_19_2` in `forge/attack/download.py` to the new release (version,
URL, SHA-256 and size from `mitre-attack/attack-stix-data`), add any renamed tactic to
`LEGACY_TACTIC_ALIASES`, run `forge attack download` and `forge attack index`, re-run the
benchmarks and record the change in an ADR.

## Adding a setting

Add a typed, bounded field to `forge.config.Settings` with a safe default, document it
in the class docstring, `configuration.md` and `.env.example`, and test both a valid
override and an invalid value.

## Recording decisions

Any non-trivial choice (library, algorithm, threshold, trade-off) gets an ADR in
`docs/decisions/` using the template in [ADR 0001](decisions/0001-record-architecture-decisions.md),
and a line in `CHANGELOG.md`.

## Commit and PR conventions

Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`), one
logical change per PR, ideally under 400 changed lines, with the milestone's acceptance
criteria restated in the description.
