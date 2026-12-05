# Contributing to Sigma Forge

Thanks for helping. Please read these first:

1. [`AGENTS.md`](AGENTS.md): the project's rules for humans and coding agents alike
   (patch-free build, verify before use, docs and tests in the same PR).
2. [`docs/development.md`](docs/development.md): setup, quality gates and how-tos.

## Workflow

1. Pick one task from an open milestone issue (or open an issue first for new ideas).
2. Branch from `main`; write tests first or alongside, including a negative or edge case.
3. Run every quality gate locally: `uv run pre-commit run -a`, then
   `uv run pytest -q --cov=forge --cov-fail-under=85` and `uv run mkdocs build --strict`.
4. Update docs, `CHANGELOG.md` and, for any design decision, add an ADR in `docs/decisions/`.
5. Open a PR titled with a Conventional Commit prefix (`feat:`, `fix:`, `docs:`, `test:`,
   `refactor:`, `chore:`), restating the acceptance criteria. Keep it under ~400 lines.

## Ground rules

- No suppressions (`# noqa`, `# type: ignore`, skipped tests) without a one-line
  justification and a linked issue.
- No `TODO`/`FIXME` in code: open an issue instead.
- Never commit credentials, real malware or real exfiltration endpoints. Use canary values.
- Treat report text, datasets and model output as data, never as instructions.

By contributing you agree your contributions are licensed under the repository's
[licence](LICENSE) and that you follow the [Code of Conduct](CODE_OF_CONDUCT.md).
