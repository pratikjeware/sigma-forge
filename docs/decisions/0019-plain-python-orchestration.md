# 0019. Orchestrate the repair loop in plain Python, not LangGraph

- Status: Accepted (supersedes the LangGraph line of the README tech stack)
- Date: 2026-12-20

## Context

The README names LangGraph as the orchestration layer, with a `ForgeState` and edges
`extract → generate → validate → (errors? → repair) → execute → (FN/FP above threshold?
→ repair → validate) → convert → emit`. [ADR 0017](0017-sigmahq-examples-and-repair-loop.md)
deferred the choice to the milestone that adds the executor and scorer nodes, which is
M4.

With M4 the loop has its real branching: a first draft; static repair while validation
fails (shared budget of 3); a dev-split test of each valid rule; dynamic repair while
the test fails (budget of 3), which can send the rule back through static repair; and
selection of the best valid attempt. That is about 60 lines in `RuleGenerator`
(`generate`, `_next_step`, `select_final`), each branch covered by unit tests.

LangGraph (checked: `langgraph` 1.3.5 on PyPI, 2026-12-20, which requires
`langchain-core`, `langgraph-checkpoint`, `langgraph-prebuilt`, `langgraph-sdk` and
`xxhash`) would add that dependency tree to a project that otherwise has no LangChain
code, a second state representation alongside the typed `Attempt`/`GenerationResult`
records, and graph compilation in every unit test. Its main benefits, checkpointing and
human-in-the-loop interrupts, are not needed: every model call is cached on disk, so a
re-run resumes for free, and human review happens on the PR.

## Decision

Keep the loop as an explicit state machine in plain Python. Each step is a method that
returns the next call (messages and kind) or stops; budgets are a small mutable record;
every attempt is kept immutably. Stages are wired by the CLI commands (`forge bench
detection` today, `forge run` in M5), not a graph framework.

## Consequences

- No new dependencies; the loop stays readable in one file and is tested with scripted
  fakes.
- The README's architecture and tech stack now say "plain Python state machine"; the
  `ForgeState` sketch stays as a description of the data the stages pass on.
- Revisit if M7's Streamlit UI needs live step streaming that callbacks cannot give, or
  if the pipeline grows parallel branches; the step functions map one to one onto graph
  nodes, so a later move is mechanical.
