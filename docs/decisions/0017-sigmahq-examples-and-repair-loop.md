# 0017. SigmaHQ examples by log source, leak guard, and the repair loop in plain Python

- Status: Accepted (repair turns amended by [ADR 0018](0018-repair-loop-history-and-hints.md))
- Date: 2026-12-20

## Context

M3 asks for a SigmaHQ retrieval index ("embed title + description + detection block;
filter by logsource at query time"), a generator and a static repair loop of at most
three iterations. The README names LangGraph for orchestration. M4 will score the
generated rules on the labelled datasets, each of which has a reference SigmaHQ rule.

## Decision

- **Index.** One document per SigmaHQ detection rule under the pinned `rules/` (3,163
  rules; deprecated and unsupported ones skipped), embedded with nomic-embed-text into
  the same exact numpy index as ATT&CK (ADR 0012). The index stores only rule IDs; the
  corpus parsed from the checkout provides log sources and the example text.
- **Filter.** Only rules whose `(product, category, service)` equals the target log
  source are ranked, so examples always use the right fields. The prompt shows three
  (`FORGE_EXAMPLES_K`) as compact YAML (title, log source, detection, tags).
- **Leak guard.** `forge bench generation` excludes each task's reference rule (the
  dataset's `reference_rule` in the manifest) from the examples, so the model is never
  shown the rule its output will be compared with. Other SigmaHQ rules for the same
  behaviour can still be retrieved, as they would be in real use; M4 reports results
  with that caveat.
- **Loop.** `RuleGenerator` is a plain Python loop: draft, render, validate, and while
  errors remain send them back, at most `FORGE_MAX_REPAIRS` (≤ 3) times. A model answer
  that does not match the schema ends the loop for that TTP, because asking again at
  temperature 0 returns the same cached answer. Adopting LangGraph is deferred to the
  milestone that wires the whole pipeline (extract → generate → execute → repair →
  convert, M4/M5), where it can be judged against a plain state machine with real
  branching; a three-step loop does not need a framework.
- **Tasks.** The benchmark uses one task per labelled dataset (46), each a TTP with the
  current technique, tactic, log source and a short hand-written behaviour
  statement, so the same rules can be replayed in M4.

## Consequences

- Building the index needs Ollama (a few minutes for ~3,200 rules); embeddings are
  cached like chat answers.
- The README's LangGraph line stays a plan, not a fact, until M4/M5 decides it.
- Task statements are hand-written (drafted with an AI coding assistant for maintainer
  review), not extracted from reports; this
  isolates rule generation from extraction errors. End-to-end runs from report to rule
  come with M5.
