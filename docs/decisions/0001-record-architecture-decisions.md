# 0001. Record architecture decisions

- Status: Accepted
- Date: 2026-12-05

## Context

AGENTS.md requires an ADR for every non-trivial choice, and requires that deviations
from the README plan are proposed as an ADR plus README update rather than made silently.

## Decision

Keep ADRs in `docs/decisions/NNNN-kebab-title.md`, numbered sequentially, using this
template:

```markdown
# NNNN. Title

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD

## Context
## Decision
## Consequences
```

Each ADR is linked from `docs/decisions/index.md` and the MkDocs nav.

## Consequences

Decisions are discoverable in the published docs. `mkdocs build --strict` fails if an
ADR file exists but is not in the nav, which keeps the index honest.
