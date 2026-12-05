# 0002. Use `ruff format` instead of black

- Status: Accepted
- Date: 2026-12-05

## Context

The README's M0 task lists pre-commit hooks for "ruff, black, yamllint". AGENTS.md A.3
and A.4 specify `ruff` for lint **and** format (`ruff format --check .`). Running both
black and `ruff format` makes two tools own the same files; they agree on almost all
code, but any disagreement makes the hooks fight each other.

## Decision

Use `ruff format` as the only Python formatter. It is designed as a drop-in
replacement for black's style. black is not installed.

## Consequences

- One formatter, one config (`[tool.ruff.format]` in `pyproject.toml`), faster hooks.
- The README M0 task line is updated to say "ruff (lint + format)" with a link here.
