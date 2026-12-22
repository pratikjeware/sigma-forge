# 0024. Actionable pySigma findings for repair, and stop when a repair repeats the draft

- Status: Accepted
- Date: 2026-12-20

## Context

Static repair (M3) sends a draft's validator findings back to the model as the next
user turn. The first recorded prompt-suite run ([ADR 0023](0023-promptfoo-prompt-regression-suite.md))
showed two generation cases where qwen2.5:7b-instruct returned the same draft through
all three repairs:

- `sigma.condition` for `all of selections`: pySigma's message names the bad selector
  but not the selections the rule has.
- `sigma.invalid_modifier_combinations` for `eventType|all`: the message carried the
  issue's `detection_item` as a Python repr of about 1,500 characters
  (`SigmaDetectionItem(field=..., modifiers=[<class ...>], ...)`).

Because calls run at temperature 0 and are cached, a repair that returns the draft it
was asked to fix makes the next repair request identical to the last one, so every
remaining repair is the same cached answer.

Checked against pySigma 2.4.0: every issue class of the installed validators and its
attribute types (`str`, `UUID`, `SigmaDetectionItem`, `SigmaRuleTag`, `SigmaString`,
`SigmaLogSource`, and a set of modifier classes), and `sigma.modifiers.reverse_modifier_mapping`.

## Decision

1. **Findings say what to change, in rule syntax.** `sigma.condition` messages end with
   the rule's selection names. Issue attributes are written as they appear in a rule:
   a detection item as `'field|modifier: values'`, a set of modifiers by their Sigma
   names, anything else as `str()`. This changes the finding text everywhere (CLI,
   reports, repair turns), not only for repair.
2. **A repair that returns the same draft ends the loop.** The generator stops instead
   of sending an identical request; the attempt is kept, so the result reports the
   repairs actually tried.

## Consequences

- Repair requests that carry these findings change, so their cache entries do too: the
  M3 generation and M4 detection benchmarks must be re-run with this change before
  their results are compared with earlier ones.
- Fewer wasted calls: a stuck repair costs one call, not `FORGE_MAX_REPAIRS`.
- Measured with the prompt suite (2026-12-20, maintainer's Mac): the baseline is
  unchanged, 6 passing and 4 known failures. The CloudTrail case now stops after 1
  repair (was 3) with the same draft; the Okta case changed its condition on the first
  repair and stopped after 2, still with a lone `all` modifier. Clearer feedback alone
  does not get qwen2.5:7b-instruct to fix these drafts; it saves calls and makes the
  findings readable. Rewriting the model's condition or modifiers in code was not
  done: it would silently change what the model wrote, which the repair loop and the
  benchmarks are meant to measure. (Amended by [ADR 0031](0031-prune-blocking-conditions.md):
  code may leave out conditions that dev tests show block the rule.)
