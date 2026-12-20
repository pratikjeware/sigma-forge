# 0023. promptfoo prompt suite through Python hooks, and a prompt-fingerprint gate in CI

- Status: Accepted
- Date: 2026-12-20

## Context

AGENTS.md requires that a promptfoo regression suite passes before prompt changes are
merged, and the README asks for a small fixed set that runs nightly or locally, because
a local model in CI is heavy. Sigma Forge's prompts are templates filled in code
(`generation_messages`, `behaviour_messages`, `mapping_messages`), answered with
Ollama's JSON-schema output, and their results only mean something after code-side
checks (quote grounding, ATT&CK candidates, the static validator chain).

promptfoo 0.128.0 (npm, checked 2026-12-20) supports Python prompt functions, Python
providers (`call_api(prompt, options, context)`) and Python assertions returning a
`GradingResult`; it expands list-valued test variables into one test per item.

## Decision

1. **The suite reuses the pipeline's code.** `bench/promptfoo/promptfooconfig.yaml`
   holds ten cases (two behaviour listings on authored excerpts, three technique
   mappings with fixed candidates, five first rule drafts across all five log sources
   with fixed SigmaHQ examples). `bench/promptfoo/hooks.py` re-exports three functions
   of `forge.bench.prompt_suite`, which build the real messages, ask Ollama with the
   stage's schema through `OllamaClient` (same options, so the same cache), and grade
   with the pipeline's own checks. Each case sits under one `case` variable so promptfoo
   does not expand its lists.
2. **Fixed inputs, no retrieval.** Candidates and examples are named in the case, so a
   change in results comes from a prompt or a model, not from an index rebuild.
3. **A fingerprint gate instead of a model in CI.** `scripts/prompt_suite.sh` runs the
   suite with a pinned promptfoo through `npx` and, if every case passes, `forge bench
   prompts --record` writes `bench/promptfoo/last-pass.json`: the model and a SHA-256 of
   every prompt file and of the suite. CI runs `forge bench prompts --check`, which fails
   when any of them changed since that record. A prompt change therefore needs a passing
   local run, committed with it.

## Consequences

- CI needs no model and no Node.js. The gate shows the prompts did not change after a
  recorded passing run; it cannot show the run happened, so a change to
  `last-pass.json` is reviewed like code.
- The suite checks prompt health on a few cases, not benchmark quality; the benchmark
  numbers stay with `forge bench`.
- promptfoo's own cache is turned off (`--no-cache`); Sigma Forge's cache answers
  repeated runs, and telemetry and update checks are disabled in the script.
