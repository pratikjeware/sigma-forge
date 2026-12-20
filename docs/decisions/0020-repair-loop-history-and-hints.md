# 0020. Repair loop keeps the whole conversation; validator messages say how to fix

- Status: Accepted
- Date: 2026-12-20
- Amends: [ADR 0017](0017-sigmahq-examples-and-repair-loop.md)

## Context

The first M3 benchmark run (qwen2.5:7b-instruct, 46 tasks, 2026-12-20) passed 23 tasks
(0.50; acceptance needs 0.85). The repair loop fixed none of the 23 failures. Replaying
every attempt from the LLM cache showed why:

- **Repeated requests.** Each repair sent the first turn, the latest draft and its
  errors. 45 of the 69 repair answers were identical to the draft before them, and an
  identical draft produces an identical next request, which at temperature 0 (and
  through the response cache) returns the identical answer. Repairs 2 and 3 were mostly
  replays.
- **Messages that do not say how to fix.** 13 failures were conditions naming
  selections that do not exist (`all of selection_*` over selections called
  `process_image` and `command_line`, or `all of selections`). pySigma's message,
  "Selector ... doesn't match any detection", does not list the real names, and the
  model kept swapping `1 of` and `all of`. 8 failures put `all` on a single value as if
  it meant exact match; pySigma's message came with a multi-kilobyte `repr` of the
  detection item. 2 failures wrote `\*` after path separators (an escaped wildcard).
- **A gap in the field check.** `requestParameters.*` was accepted as a field name
  because the dictionary entry `requestParameters.*` allows keys below it; Sigma field
  names are literal, so the rule would match a key named `*`.
- **The prompt invited the `all` mistake**: it said "add the modifier all when every
  value must match".

## Decision

1. **Keep the conversation.** Each repair appends the model's answer and its errors to
   the conversation so far, so every turn is a new request and the model sees every
   earlier attempt. The repair prompt says an unchanged rule fails again. At most three
   repairs, as before; four drafts fit easily in the 8,192-token context. Dynamic
   repairs (M4, [ADR 0018](0018-dev-held-out-split-and-dynamic-repair.md)) still start
   from the first turn; a static repair after a dynamic one continues the dynamic
   repair's conversation.
2. **Actionable messages.** Condition errors list the rule's selection names and an
   example condition built from them. pySigma issue details are rendered as
   `field|modifiers: [values]` and cut at 300 characters. The issues models get wrong
   most often (`all` without `contains`, escaped wildcards, numbers as strings) carry a
   one-sentence fix hint, keyed by pySigma issue class.
3. **New error `fields.pattern`** for field names containing `*` or `?`.
4. **Prompt.** Selections are named `selection_<what>` / `filter_<what>`; each field
   appears once per selection; no modifier is the exact match and `all` only goes with
   `contains` on two or more values; no `*` in field names or right after a backslash;
   the condition uses the names exactly as written.

## Consequences

- Prompt and message changes change every cache key, so the benchmark is re-run and
  the first run is kept in the M3 report as the baseline.
- Repair requests grow with each turn (the whole history is re-sent).
- The hints are tied to pySigma 2.4 issue class names; a renamed class loses its hint
  (the message is still sent) and the unit tests for the hints fail, which flags it.
