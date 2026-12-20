# 0022. Sigma-Bench: an ablation grid of detection runs, stages as the repair ablation

- Status: Accepted
- Date: 2026-12-20

## Context

M6 asks for three experiments (README section 9): model A vs B vs C; no-RAG vs RAG
(SigmaHQ examples) vs RAG + field dictionary; single-shot vs static repair vs static +
dynamic repair. The metrics are extraction F1, static pass rate, held-out F1,
field-hallucination rate, zero-hit rate, average iterations, latency and tokens, with a
results table and charts in the README that `forge bench --cached` reproduces.

M4 already runs the full generation loop per task and scores three stages on the
held-out split: the first draft, where static repair ended and the final rule after
dynamic repair (ADR 0018). Static repair is not affected by a later dynamic phase, so
the `static` stage of a detection run is the rule a run with dynamic repair turned off
would have produced.

## Decision

1. **A cell is one detection run.** `bench/experiments.yaml` lists models and context
   variants; every (model, variant) pair runs the M4 detection benchmark over all
   generation tasks and is stored as `bench/results/m6-<model>-<variant>.json`. The
   repair ablation is read from the three stages of every cell, not from extra runs:
   three experiments cost one run per model and variant (9 runs for 3 × 3).
2. **Three context variants.** `no-rag`: no examples, no field list. `examples`: 3
   SigmaHQ examples of the log source, no field list. `examples-fields`: both, which is
   the M3/M4 configuration and sends byte-identical requests, so it reuses their cache.
3. **Hiding the field list changes two prompt lines, not the validator.** The variant
   uses `generate_system_no_fields.md` and `generate_user_no_fields.md`, which differ
   from the defaults only by the allowed-field list and the rule about it (a unit test
   holds them to that). The validator still checks fields, so static repair can feed a
   `fields.unknown` error back: the ablation measures what the prompt context does to
   first drafts (field-hallucination rate, single-shot pass rate and F1) and how much
   repair recovers, rather than a pipeline without its main guard.
4. **Cost from the server's own numbers.** Tokens (`eval_count`) and generation time
   (`eval_duration`) are what Ollama reported for each call; both are stored in the
   response cache, so a `--cached` run reproduces them exactly. Wall-clock time and
   prompt-processing time are not recorded: the first is not reproducible, the second
   is not in the cache entries already written by the M3/M4 runs.
5. **Generated, checked README numbers.** `forge bench report` builds
   `m6-summary.json`, `m6-results.md`, two SVG charts and the README block between
   `sigma-bench` markers from the cell files (plus the M2 extraction and M4 reference
   results when present). It refuses cells run with another variant than the file
   describes or over different task sets. `forge bench --cached` reruns every cell from
   the cache and then checks all of those files, byte for byte.
6. **Charts with matplotlib.** A bare `Figure` (no pyplot, no GUI backend), SVG with
   text kept as text, no date and a fixed ID salt, so the files are reproducible.
   Colours are the first three slots of a categorical palette validated for
   colour-vision deficiency; a chart with more series than that is refused rather than
   drawn with indistinct colours. matplotlib 3.11 is a runtime dependency (checked on
   PyPI 2026-12-20; pip-audit clean).

## Consequences

- A cell takes as long as an M4 detection run (one to a few hours on the maintainer's
  Mac), so the grid is run there and its results committed; CI checks the code with a
  mocked model.
- Extraction F1 enters the table per model from the M2 result files; extraction is not
  part of the context ablation.
- The latency column is generation time only. A full cost model (prompt processing,
  validation, execution) would need new cache fields and is left for later.
