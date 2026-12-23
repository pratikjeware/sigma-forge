# Conference talk proposal (CFP)

!!! note "Draft"
    For a detection-engineering or security-tooling track (for example a BSides,
    SANS DFIR or SecTor CFP). The numbers are from `bench/results/` (runs of
    2026-12-23); submission is the maintainer's step.

**Title:** Can local LLMs write detections that actually fire?

**Abstract (≈ 200 words).** LLM-written Sigma rules look plausible and fail quietly:
invented log fields, the wrong log source, rules that never match or match everything.
We built Sigma Forge, an open-source pipeline that turns a threat report into tested,
multi-SIEM detections with 7–8B models on a laptop, and an evaluation harness that
scores every step. Rules are validated with pySigma and per-log-source field
dictionaries, replayed against 46 labelled attack datasets split into dev and held-out
halves, repaired from their own missed and false-positive events, and scored only on
data the repair loop never saw. Sigma-Bench, the accompanying benchmark, crosses three
local models with three prompting contexts and three repair stages, and measures field
hallucination, static validity, held-out precision and recall, zero-hit rate and cost.
The best model's rules rise from a mean held-out F1 of 0.298 as first drafted to 0.635
after repair, against 0.919 for human-written SigmaHQ rules, and a third still catch
nothing. We will show which design choices matter, where small models still fail, and how
to reuse the harness to test your own rule-writing assistant. Everything is reproducible
from cached model answers with one command.

**Outline (30 minutes).**

1. Why "it produced YAML" is not a result (5 min).
2. The harness: field dictionaries, dev/held-out replay, repair loops, leak guards (10 min).
3. Sigma-Bench results: hallucination, repair gain, model and context ablations (10 min).
4. Live demo: report URL to pull request in the web UI; lessons and limitations (5 min).

**Takeaways.** A held-out evaluation protocol for LLM-generated detections; measured
effects of retrieval, field grounding and repair; an MIT-licensed tool to rerun it.
