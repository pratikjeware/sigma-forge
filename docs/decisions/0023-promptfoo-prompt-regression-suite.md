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
   mappings with fixed candidates, five rule generations across all five log sources
   with fixed SigmaHQ examples). `bench/promptfoo/hooks.py` re-exports three functions
   of `forge.bench.prompt_suite`, which build the real messages, ask Ollama with the
   stage's schema through `OllamaClient` (same options, so the same cache), and grade
   with the pipeline's own checks. Each case sits under one `case` variable so promptfoo
   does not expand its lists.
2. **Fixed inputs, no retrieval.** Candidates and examples are named in the case, so a
   change in results comes from a prompt or a model, not from an index rebuild.
3. **A fingerprint gate instead of a model in CI.** `scripts/prompt_suite.sh` runs the
   suite with a pinned promptfoo through `npx`, and `forge bench prompts --record`
   writes `bench/promptfoo/baseline.json`: the models, the passing cases, the known
   failures with the grader's reasons, and a SHA-256 of every prompt file and of the
   suite. CI runs `forge bench prompts --check`, which fails when any of them changed
   since that record. A prompt change therefore needs a local run with no regression,
   committed with it.
4. **A regression baseline, not all-pass.** A run is refused if any case that passed in
   the committed baseline now fails, and if it had errors (the model server, not the
   model). Cases the models fail are recorded as known failures with their reasons
   rather than dropped or changed until they pass, so the suite keeps showing the
   weakness and starts guarding a case as soon as it passes. "The suite passes", the
   AGENTS.md gate, means no regression against the baseline.
5. **Each stage is checked as the pipeline uses it.** The provider names a model per
   stage (`config.models`): llama3.1:8b for the extraction prompts, the model M2 chose,
   and qwen2.5:7b-instruct for generation, the model of M3 and M4. Generation cases run
   the rule generator with static repair (up to `FORGE_MAX_REPAIRS`, no dynamic repair)
   and grade the final draft, the M3 bar. The first call still sends exactly the
   generation prompt, and the repairs used are in the answer's metadata.

   Grading one model on prompts it is not used with, or a first draft the pipeline
   would repair, would make the gate fail on choices made elsewhere rather than on a
   prompt change.

   Evidence (2026-12-20, maintainer's Mac): the first run, all stages on
   qwen2.5:7b-instruct with first drafts only, passed 6 of 10. The second, with the
   models and repair above, also passed 6 of 10: llama3.1:8b quoted evidence too short
   to count in one behaviour case and mapped `whoami /priv` to T1069.001, and qwen2.5
   returned the same CloudTrail and Okta drafts through all three repairs, because the
   pySigma messages do not say how to fix them. These are model and repair weaknesses,
   not suite bugs, which led to point 4.

## Consequences

- CI needs no model and no Node.js. The gate shows the prompts did not change after a
  recorded run; it cannot show the run happened, so a change to `baseline.json` is
  reviewed like code, a new known failure most of all (a case can be moved there by
  re-recording a run with no previous baseline, which review must catch).
- The suite checks prompt health on a few cases, not benchmark quality; the benchmark
  numbers stay with `forge bench`.
- Changing a stage's model in the suite changes the suite file, so it needs a new
  recorded run, like a prompt change. A run needs both models pulled in Ollama.
- promptfoo's own cache is turned off (`--no-cache`); Sigma Forge's cache answers
  repeated runs, and telemetry and update checks are disabled in the script.
