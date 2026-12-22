# 0025. Fix the generation prompt's condition and `all` guidance; default models per stage

- Status: Accepted
- Date: 2026-12-21

## Context

The first benchmark runs (2026-12-21, [M3](../milestones/M3.md), [M6](../milestones/M6.md))
missed M3's bar: 0.522 of qwen2.5:7b-instruct's rules passed static validation against
0.85. Of the 22 failing rules, 12 ended with `sigma.condition` and 8 with
`sigma.invalid_modifier_combinations`. Both match what the generation system prompt
said:

- "add the modifier `all` when every value must match": pySigma 2.4.0's
  `InvalidModifierCombinationsValidator` flags a field-bound `all` without `contains`
  (it can never match), and `all` with `windash`. Models put `all` on single values.
- "or uses `1 of selection_*` / `all of selection_*`": models wrote `all of selections`
  or `1 of selection` patterns that name no selection they had defined.

Sigma-Bench also showed qwen2.5-coder:7b ahead in every context (0.83 static pass with
SigmaHQ examples, mean held-out F1 0.310 with the field list), while M2 chose
llama3.1:8b for extraction (F1 0.632). One `FORGE_MODEL` served both stages, so
`forge run` extracted with a model no benchmark had chosen.

## Decision

1. **Prompt.** Both generation system prompts (with and without the field list) now say
   that `all` goes only with `contains` and two or more values, never alone, with one
   value or with `windash`; and that the condition names the selections exactly as
   defined, with `1 of selection_*` / `all of selection_*` only for selections named
   with that prefix.
2. **Per-stage default models.** `FORGE_MODEL` (generation, detection, `forge run`'s
   rules) defaults to `qwen2.5-coder:7b`; a new `FORGE_EXTRACT_MODEL` (extraction
   commands and `forge run`'s extraction) defaults to `llama3.1:8b`. `forge run` records
   both models; `forge doctor` checks both are installed.

## Consequences

- Every generation request changes, so the M3, M4 and M6 runs and the prompt suite are
  re-run with this change, and the committed qwen2.5:7b-instruct M3 and M4 results are
  replaced by the new default model's.
- The extraction default is unchanged in practice for anyone who followed the M2
  instructions (`--model llama3.1:8b`); M2 results are unaffected (no extraction prompt
  changed).
- Whether the prompt fix closes the gap is measured, not assumed; the M3 and M6 reports
  record the result. Measured on 2026-12-22: M3 static pass 0.522 → 0.978 (qwen2.5-coder:7b;
  0.913 for qwen2.5:7b-instruct with the same prompt), M4 repair gain +0.009 → +0.100, and
  static pass with SigmaHQ examples 0.54–0.83 → 0.89–1.00 across the M6 grid. Median
  held-out F1 is still 0.000.
