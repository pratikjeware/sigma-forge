# 0006. License the code under MIT

- Status: Proposed (awaiting the maintainer's confirmation)
- Date: 2026-12-05

## Context

AGENTS.md requires a `LICENSE` file; the README does not name a licence. The project is
meant to be a public portfolio and research tool. Third-party content it uses keeps its
own licence: SigmaHQ rules are under the Detection Rule License (DRL) 1.1 and datasets
have their own terms, which is why rules and datasets are downloaded, not committed.

## Decision

Use the MIT licence for the code in this repository, held by "Sigma Forge contributors".

## Consequences

- Permissive reuse, compatible with the Python dependencies used so far.
- If the maintainer prefers Apache-2.0 (explicit patent grant) this ADR is superseded
  and `LICENSE` and `pyproject.toml` change in one commit.
- Any rule derived from SigmaHQ content and emitted by the tool must carry DRL 1.1
  attribution (handled by the emitter in M5).
