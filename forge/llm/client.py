"""Minimal, typed client for the Ollama HTTP API with JSON-schema structured output.

Design notes:

* The HTTP transport is injected (an :class:`httpx.Client`), so unit tests mock the
  server and never need a running model (see ADR 0003).
* Structured output uses Ollama's ``format`` parameter with a JSON schema generated
  from a pydantic model; the reply is then validated against the same model, so a
  malformed answer fails loudly instead of flowing downstream.
* Deterministic calls (temperature 0) are cached by (model, request hash) for
  reproducible benchmarks.
* Response bodies are read with a hard size cap and every call has a timeout, because
  the server is an external process whose output we treat as untrusted data.

API fields verified against ``docs/api.md`` in ollama/ollama at commit
``5823000cfc7c`` (2026-12-04): ``POST /api/chat`` with ``format``/``options``/``stream``,
``message.content``, ``eval_count``, ``eval_duration``; ``GET /api/tags`` with
``models[].name``; ``think`` on ``/api/chat`` (checked against Ollama 0.40.21 with
qwen3:8b on 2026-12-19); ``POST /api/embed`` with ``input`` (list) and ``truncate``, replying
``embeddings`` (checked against Ollama 0.40.21 on 2026-12-19).
"""

import json
import logging
from dataclasses import dataclass
from typing import Final

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from forge.errors import ForgeError
from forge.llm.cache import CachedResponse, ResponseCache, cache_key

logger = logging.getLogger(__name__)

_NS_PER_S: Final = 1_000_000_000
# The error text Ollama returns (HTTP 500) when it stops a model that keeps repeating the
# same tokens; checked in the Ollama 0.40.21 binary on 2026-12-19.
_REPEAT_LIMIT: Final = "prediction aborted, token repeat limit reached"


class LLMError(ForgeError):
    """Base class for LLM client errors."""


class LLMConnectionError(LLMError):
    """The Ollama server could not be reached or timed out."""


class LLMResponseError(LLMError):
    """The server answered with an error status or a malformed or oversized body."""


class LLMGenerationAbortedError(LLMResponseError):
    """The server stopped a generation because the model kept repeating itself."""


class LLMCacheMissError(LLMError):
    """A cache-only client was asked for an answer that is not in the cache."""


class LLMSchemaError(LLMError):
    """The model's answer did not validate against the requested schema."""


class ChatMessage(BaseModel):
    """One chat message sent to the model."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    role: str
    content: str


class _ChatReplyMessage(BaseModel):
    content: str


class _ChatReply(BaseModel):
    model: str
    message: _ChatReplyMessage
    eval_count: int = 0
    eval_duration: int = 0


class _EmbedReply(BaseModel):
    model: str
    embeddings: list[list[float]]


class _ErrorReply(BaseModel):
    error: str


class _TagModel(BaseModel):
    name: str


class _Tags(BaseModel):
    models: list[_TagModel]


@dataclass(frozen=True, slots=True)
class StructuredResult[T: BaseModel]:
    """A validated structured answer plus generation statistics.

    Attributes:
        value: The parsed, validated answer.
        model: Model tag that produced it.
        eval_count: Generated tokens.
        eval_duration_ns: Generation time in nanoseconds.
        cached: Whether the answer came from the response cache.
    """

    value: T
    model: str
    eval_count: int
    eval_duration_ns: int
    cached: bool

    @property
    def tokens_per_second(self) -> float | None:
        """Generation throughput as Ollama documents it, or ``None`` if unknown."""
        if self.eval_duration_ns <= 0:
            return None
        return self.eval_count / self.eval_duration_ns * _NS_PER_S


@dataclass(frozen=True, slots=True)
class GenerationOptions:
    """Sampling options passed to Ollama's ``options`` field.

    Attributes:
        temperature: Sampling temperature; 0 makes calls deterministic and cacheable.
        seed: Random seed for the server-side sampler.
        num_ctx: Context window in tokens. ``None`` leaves the server default (4096 in
            Ollama 0.40), which silently truncates longer prompts from the start, so
            callers sending long report chunks must set it.
        think: Ollama's top-level ``think`` flag for reasoning models (qwen3 thinks by
            default, spending hundreds of tokens per answer). ``None`` leaves the
            model's default and is not sent, so existing cache keys are unchanged.
    """

    temperature: float = 0.0
    seed: int = 42
    num_ctx: int | None = None
    think: bool | None = None

    def as_payload(self) -> dict[str, object]:
        """The ``options`` object sent to Ollama (``num_ctx`` only when set).

        Example:
            >>> GenerationOptions(num_ctx=8192).as_payload()
            {'temperature': 0.0, 'seed': 42, 'num_ctx': 8192}
        """
        payload: dict[str, object] = {"temperature": self.temperature, "seed": self.seed}
        if self.num_ctx is not None:
            payload["num_ctx"] = self.num_ctx
        return payload


class OllamaClient:
    """Talks to one Ollama server.

    Example:
        >>> import httpx
        >>> client = OllamaClient(httpx.Client(base_url="http://127.0.0.1:11434"))
    """

    def __init__(
        self,
        http: httpx.Client,
        *,
        cache: ResponseCache | None = None,
        max_response_bytes: int = 4 * 1024 * 1024,
        cache_only: bool = False,
    ) -> None:
        """Create a client.

        Args:
            http: HTTP client whose ``base_url`` points at the Ollama server and whose
                timeout bounds every call.
            cache: Optional cache for deterministic responses.
            max_response_bytes: Reject response bodies larger than this.
            cache_only: Never call the server for chat or embeddings: answer from
                ``cache`` or raise :class:`LLMCacheMissError`. Used to check that a
                committed benchmark result is reproduced from cached answers alone.

        Raises:
            LLMError: If ``cache_only`` is set without a cache.
        """
        if cache_only and cache is None:
            msg = "A cache-only client needs a cache."
            raise LLMError(msg)
        self._http = http
        self._cache = cache
        self._max_bytes = max_response_bytes
        self._cache_only = cache_only

    def list_models(self) -> list[str]:
        """Return the tags of models available locally on the server.

        Raises:
            LLMConnectionError: If the server is unreachable.
            LLMResponseError: If the reply is an error or malformed.
        """
        body = self._request("GET", "/api/tags")
        try:
            return [m.name for m in _Tags.model_validate_json(body).models]
        except ValidationError as exc:
            msg = f"Unexpected /api/tags reply from Ollama: {exc.error_count()} validation errors"
            raise LLMResponseError(msg) from exc

    def chat_structured[T: BaseModel](
        self,
        model: str,
        messages: list[ChatMessage],
        schema: type[T],
        options: GenerationOptions | None = None,
    ) -> StructuredResult[T]:
        """Ask ``model`` for an answer constrained to ``schema``'s JSON schema.

        Args:
            model: Model tag, e.g. ``"qwen2.5:7b-instruct"``.
            messages: Conversation to send.
            schema: Pydantic model describing the expected answer.
            options: Sampling options; defaults to deterministic settings.

        Returns:
            The validated answer and generation statistics.

        Raises:
            LLMConnectionError: If the server is unreachable or times out.
            LLMResponseError: If the server returns an error or a malformed body.
            LLMSchemaError: If the answer does not validate against ``schema``.
            LLMGenerationAbortedError: If the server aborted the generation because the
                model repeated itself (cached like an answer, so reruns fail alike).
            LLMCacheMissError: If the client is cache-only and the answer is not cached
                (or the call is not deterministic, so it cannot be).
        """
        opts = options or GenerationOptions()
        payload: dict[str, object] = {
            "model": model,
            "messages": [m.model_dump() for m in messages],
            "format": schema.model_json_schema(),
            "options": opts.as_payload(),
            "stream": False,
        }
        if opts.think is not None:
            payload["think"] = opts.think
        cacheable = self._cache is not None and opts.temperature == 0.0
        key = cache_key(model, payload)
        cached = self._cache.get(key) if (cacheable and self._cache) else None
        if cached is not None:
            logger.debug("LLM cache hit", extra={"model": model, "cache_key": key})
            reply = cached
        else:
            self._require_server(model, key)
            reply = self._chat(model, payload)
            if cacheable and self._cache:
                self._cache.put(key, reply)
        if reply.aborted:
            msg = f"Ollama aborted generation for {model!r}: {_REPEAT_LIMIT}"
            raise LLMGenerationAbortedError(msg)
        return StructuredResult(
            value=_parse_answer(reply.content, schema),
            model=reply.model,
            eval_count=reply.eval_count,
            eval_duration_ns=reply.eval_duration_ns,
            cached=cached is not None,
        )

    def embed(self, model: str, inputs: list[str]) -> list[list[float]]:
        """Embed texts with an embedding model, one vector per input.

        Inputs longer than the model's context are truncated by the server. Embeddings
        are deterministic, so they are cached like temperature-0 chat answers.

        Args:
            model: Embedding model tag, e.g. ``"nomic-embed-text"``.
            inputs: Texts to embed (at least one).

        Returns:
            The vectors, in input order.

        Raises:
            LLMConnectionError: If the server is unreachable or times out.
            LLMResponseError: If the reply is an error, malformed, or has the wrong
                number of vectors.
            LLMCacheMissError: If the client is cache-only and the vectors are not
                cached.
        """
        if not inputs:
            msg = "embed() needs at least one input"
            raise LLMResponseError(msg)
        payload: dict[str, object] = {"model": model, "input": inputs, "truncate": True}
        key = cache_key(model, payload)
        cached = self._cache.get(key) if self._cache else None
        content: str | bytes
        if cached is not None:
            content = cached.content
        else:
            self._require_server(model, key)
            content = self._request("POST", "/api/embed", json_body=payload)
        try:
            vectors = _EmbedReply.model_validate_json(content).embeddings
        except ValidationError as exc:
            msg = f"Unexpected /api/embed reply from Ollama: {exc.error_count()} validation errors"
            raise LLMResponseError(msg) from exc
        if len(vectors) != len(inputs):
            msg = f"Ollama returned {len(vectors)} embeddings for {len(inputs)} inputs"
            raise LLMResponseError(msg)
        if cached is None and self._cache:
            # A body that validated as JSON is valid UTF-8, so decoding cannot fail here.
            text = content.decode("utf-8") if isinstance(content, bytes) else content
            entry = CachedResponse(model=model, content=text, eval_count=0, eval_duration_ns=0)
            self._cache.put(key, entry)
        return vectors

    def _require_server(self, model: str, key: str) -> None:
        if self._cache_only:
            msg = (
                f"No cached answer for model {model!r} (key {key[:24]}...): this run "
                "differs from the cached one (model, prompts, settings or report text). "
                "Run without --cached to query the model."
            )
            raise LLMCacheMissError(msg)

    def _chat(self, model: str, payload: dict[str, object]) -> CachedResponse:
        try:
            body = self._request("POST", "/api/chat", json_body=payload)
        except LLMGenerationAbortedError:
            return CachedResponse(
                model=model, content="", eval_count=0, eval_duration_ns=0, aborted=True
            )
        try:
            reply = _ChatReply.model_validate_json(body)
        except ValidationError as exc:
            msg = f"Unexpected /api/chat reply from Ollama: {exc.error_count()} validation errors"
            raise LLMResponseError(msg) from exc
        return CachedResponse(
            model=reply.model,
            content=reply.message.content,
            eval_count=reply.eval_count,
            eval_duration_ns=reply.eval_duration,
        )

    def _request(self, method: str, path: str, json_body: dict[str, object] | None = None) -> bytes:
        try:
            with self._http.stream(method, path, json=json_body) as resp:
                body = self._read_bounded(resp)
        except httpx.TimeoutException as exc:
            msg = (
                f"Ollama request {method} {path} timed out; "
                "raise FORGE_LLM_TIMEOUT_S or use a smaller model."
            )
            raise LLMConnectionError(msg) from exc
        except httpx.TransportError as exc:
            msg = f"Cannot reach Ollama at {self._http.base_url}: {exc}. Is `ollama serve` running?"
            raise LLMConnectionError(msg) from exc
        if resp.status_code != httpx.codes.OK:
            snippet = body[:300].decode("utf-8", errors="replace")
            msg = f"Ollama {method} {path} returned HTTP {resp.status_code}: {snippet}"
            if _is_repeat_abort(resp.status_code, body):
                raise LLMGenerationAbortedError(msg)
            raise LLMResponseError(msg)
        return body

    def _read_bounded(self, resp: httpx.Response) -> bytes:
        chunks: list[bytes] = []
        size = 0
        for chunk in resp.iter_bytes():
            size += len(chunk)
            if size > self._max_bytes:
                msg = f"Ollama response exceeded {self._max_bytes} bytes; refusing to read further."
                raise LLMResponseError(msg)
            chunks.append(chunk)
        return b"".join(chunks)


def _is_repeat_abort(status: int, body: bytes) -> bool:
    """Whether an error reply is Ollama stopping a model that repeats itself."""
    if status != httpx.codes.INTERNAL_SERVER_ERROR:
        return False
    try:
        return _ErrorReply.model_validate_json(body).error == _REPEAT_LIMIT
    except ValidationError:
        return False


def _parse_answer[T: BaseModel](content: str, schema: type[T]) -> T:
    try:
        return schema.model_validate_json(content)
    except ValidationError as exc:
        preview = json.dumps(content[:200])
        msg = (
            f"Model answer does not match schema {schema.__name__} "
            f"({exc.error_count()} errors); answer starts with {preview}"
        )
        raise LLMSchemaError(msg) from exc
