# 0003. Talk to Ollama with an injected httpx client

- Status: Accepted
- Date: 2026-12-05

## Context

The pipeline needs structured (JSON-schema constrained) output from local models, must
be unit-testable without a running model, and must treat the model server's output as
untrusted (bounded size, timeouts). Options considered:

1. The official `ollama` Python package.
2. A LangChain chat model wrapper.
3. A small client over `httpx` against the documented REST API.

## Decision

Option 3: `forge.llm.client.OllamaClient`, which receives an `httpx.Client` (base URL
and timeout configured by the caller) and an optional `ResponseCache`.

- `POST /api/chat` with `stream: false`, `format: <JSON schema from the pydantic model>`
  and `options: {temperature, seed}`; the reply's `message.content` is validated with
  the same pydantic model.
- `GET /api/tags` lists installed models.
- Bodies are streamed and rejected beyond `FORGE_LLM_MAX_RESPONSE_BYTES`.
- No automatic retries: AGENTS.md forbids retry loops that hide real errors. Failures
  raise `LLMConnectionError`, `LLMResponseError` or `LLMSchemaError`.

API fields verified against `docs/api.md` in `ollama/ollama` at commit `5823000cfc7c`
(2026-12-04).

## Consequences

- Tests mock the HTTP layer with `respx`; no model or network is needed in CI.
- We own a small amount of protocol code. If Ollama changes its API, the pydantic reply
  models fail loudly with `LLMResponseError` rather than mis-parsing.
- LangGraph (M3) will call this client from its nodes; it does not need a LangChain
  model wrapper.
- If retries become necessary (for example the server is loading a model), they will be
  added explicitly, bounded and logged, through a new ADR.
