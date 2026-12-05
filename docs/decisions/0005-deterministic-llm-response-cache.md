# 0005. Deterministic LLM response cache

- Status: Accepted
- Date: 2026-12-05

## Context

AGENTS.md requires temperature 0 for evaluation and caching keyed by (model, prompt
hash) so benchmarks can be reproduced with `forge bench --cached`.

## Decision

- Key: `sha256(model)[:16] + "-" + sha256(canonical JSON of the full request body)`.
  Hashing the whole body (messages, schema, options) rather than just the prompt means
  a schema or option change can never return a stale answer. The key is hex-only, so a
  model tag can never influence the file path.
- Only requests with temperature 0 are cached; sampled calls always hit the server.
- The cache stores the raw answer text and timings, **before** schema validation. A
  cached replay therefore reproduces schema failures exactly instead of silently
  re-querying the model.
- One JSON file per entry under `FORGE_CACHE_DIR`, written to a temp file and
  atomically renamed. Corrupt entries raise `CacheError` instead of being ignored.

## Consequences

- Reproducible runs as long as the cache directory is kept with the results.
- Cache entries are local and git-ignored; M6 decides which cached responses are
  committed alongside `bench/results/`.
- Timings from cached answers are not real measurements; `forge llm check` excludes
  them from tokens/sec.
