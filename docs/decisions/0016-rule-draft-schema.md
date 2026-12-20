# 0016. The model fills a structured rule draft; code writes the YAML

- Status: Accepted
- Date: 2026-12-20

## Context

README section 8: "Converting LLM JSON → Sigma YAML in code (instead of asking for raw
YAML) avoids indentation errors and makes validation deterministic", with `ruamel.yaml`
and auto-filled `id`, `date`, `author` and `status: experimental`. A Sigma `detection`
is a free-form mapping (selection names to field/modifier keys to values), which a JSON
schema can only describe as arbitrary nested objects, so constrained decoding would not
stop invented modifiers or malformed keys.

## Decision

`RuleDraft` describes a detection as a list of named selections, each a list of field
conditions (`field`, `modifiers`, `values`), plus a condition string. Modifiers are an
enum of pySigma 2.4 names (`contains`, `startswith`, `endswith`, `all`, `re`, `cidr`,
`windash`); numeric comparisons are left out until the event store compares numbers as
numbers (M1 backlog). Selection names follow `^[a-z][a-z0-9_]{0,39}$`. Sizes are bounded.

The model never writes the log source (the generator sets the dictionary's), `id`,
`date`, `author` or `status`. Code builds the `detection` mapping (a single value
becomes a scalar; a plain digit string without modifiers becomes an integer, as Sigma
writes event IDs), and `ruamel.yaml` (round-trip dumper, SigmaHQ key order, block style)
writes the rule. Duplicate selection names or a repeated `field|modifiers` key inside
one selection are reported as a `draft.structure` error and go to the repair loop.

The repair turn is a conversation: the first user message, the failed draft as the
assistant's answer, then the errors. Only the latest failed draft is kept, so the prompt
does not grow with each round.

## Consequences

- Indentation, quoting and unknown-modifier errors cannot happen.
- One selection cannot express an OR of maps (`- {a: 1}` / `- {b: 2}`); the model uses
  two selections and `or` instead.
- Keyword (full-text) selections cannot be expressed, which matches the field validator
  and the executor, neither of which supports them.
- New runtime dependency: `ruamel.yaml` 0.19.
