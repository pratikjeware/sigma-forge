# Development

Read `AGENTS.md` in the repository root first: it defines the prime directives
(patch-free build, verify before use, docs as a deliverable), the workflow per task and
the Definition of Done. This page is the practical how-to.

## Setup

```bash
uv sync                       # all dependency groups from uv.lock
uv run pre-commit install     # run the hooks on every commit
```

## Repository layout (M0)

```text
forge/                 package (see Architecture for the module map)
  cli.py               Typer CLI entry point (`forge`)
  config.py            typed settings
  errors.py            ForgeError base class
  logging_config.py    text / JSON logging
  toolchain.py         pySigma self-check
  llm/                 Ollama client, response cache, smoke check
tests/
  unit/                fast tests, all I/O mocked
  integration/         real sigma-cli and the cached-LLM path, still offline
  fixtures/            project-authored Sigma rules
scripts/
  toolchain_smoke.sh   converts pinned SigmaHQ rules with sigma-cli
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

`uv run pre-commit run -a` runs format, lint, YAML lint, mypy, deptry and gitleaks in one go.

## Tests

- Unit tests mock every external system: `respx` stands in for the Ollama server and an
  in-memory class implements `ResponseCache`. No test needs a running model.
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
