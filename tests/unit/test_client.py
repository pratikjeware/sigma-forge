import json
from collections.abc import Iterator

import httpx
import pytest
import respx
from pydantic import BaseModel

from forge.llm.cache import CachedResponse
from forge.llm.client import (
    ChatMessage,
    GenerationOptions,
    LLMCacheMissError,
    LLMConnectionError,
    LLMError,
    LLMGenerationAbortedError,
    LLMResponseError,
    LLMSchemaError,
    OllamaClient,
    StructuredResult,
)

BASE = "http://ollama.test"
MESSAGES = [ChatMessage(role="user", content="hi")]


class Answer(BaseModel):
    """Schema used as the structured-output target in these tests."""

    name: str
    score: int


class MemoryCache:
    """In-memory ResponseCache test double."""

    def __init__(self) -> None:
        """Start empty."""
        self.store: dict[str, CachedResponse] = {}

    def get(self, key: str) -> CachedResponse | None:
        """Return the stored entry, if any."""
        return self.store.get(key)

    def put(self, key: str, value: CachedResponse) -> None:
        """Store an entry."""
        self.store[key] = value


def chat_reply(
    content: str, eval_count: int = 50, eval_duration: int = 2_000_000_000
) -> dict[str, object]:
    return {
        "model": "m",
        "message": {"role": "assistant", "content": content},
        "done": True,
        "eval_count": eval_count,
        "eval_duration": eval_duration,
    }


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        yield router


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BASE, timeout=5) as client:
        yield client


def test_list_models(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.get("/api/tags").respond(json={"models": [{"name": "a:1"}, {"name": "b:2"}]})
    assert OllamaClient(http).list_models() == ["a:1", "b:2"]


def test_list_models_malformed(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.get("/api/tags").respond(json={"unexpected": True})
    with pytest.raises(LLMResponseError, match="/api/tags"):
        OllamaClient(http).list_models()


def test_chat_structured_sends_schema_and_options(
    mock: respx.MockRouter, http: httpx.Client
) -> None:
    route = mock.post("/api/chat").respond(json=chat_reply('{"name": "x", "score": 3}'))
    result = OllamaClient(http).chat_structured(
        "m", MESSAGES, Answer, GenerationOptions(temperature=0.0, seed=9)
    )
    assert result.value == Answer(name="x", score=3)
    assert result.tokens_per_second == pytest.approx(25.0)
    assert result.cached is False
    sent = json.loads(route.calls.last.request.content)
    assert sent["format"] == Answer.model_json_schema()
    assert sent["options"] == {"temperature": 0.0, "seed": 9}
    assert sent["stream"] is False
    assert sent["messages"] == [{"role": "user", "content": "hi"}]


def test_schema_mismatch_raises(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.post("/api/chat").respond(json=chat_reply('{"name": "x"}'))
    with pytest.raises(LLMSchemaError, match="Answer"):
        OllamaClient(http).chat_structured("m", MESSAGES, Answer)


def test_non_json_answer_raises(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.post("/api/chat").respond(json=chat_reply("sure! here is your json"))
    with pytest.raises(LLMSchemaError, match="sure! here"):
        OllamaClient(http).chat_structured("m", MESSAGES, Answer)


def test_malformed_chat_reply(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.post("/api/chat").respond(json={"model": "m"})
    with pytest.raises(LLMResponseError, match="/api/chat"):
        OllamaClient(http).chat_structured("m", MESSAGES, Answer)


def test_http_error_status(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.post("/api/chat").respond(404, json={"error": "model 'm' not found"})
    with pytest.raises(LLMResponseError, match=r"HTTP 404.*not found"):
        OllamaClient(http).chat_structured("m", MESSAGES, Answer)


def test_connection_refused(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.get("/api/tags").mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(LLMConnectionError, match="ollama serve"):
        OllamaClient(http).list_models()


def test_timeout(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.post("/api/chat").mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(LLMConnectionError, match="timed out"):
        OllamaClient(http).chat_structured("m", MESSAGES, Answer)


def test_oversized_response_is_rejected(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.get("/api/tags").respond(content=b"x" * 2048)
    with pytest.raises(LLMResponseError, match="exceeded 1024 bytes"):
        OllamaClient(http, max_response_bytes=1024).list_models()


def test_deterministic_calls_are_cached(mock: respx.MockRouter, http: httpx.Client) -> None:
    route = mock.post("/api/chat").respond(json=chat_reply('{"name": "x", "score": 1}'))
    client = OllamaClient(http, cache=MemoryCache())
    first = client.chat_structured("m", MESSAGES, Answer)
    second = client.chat_structured("m", MESSAGES, Answer)
    assert route.call_count == 1
    assert (first.cached, second.cached) == (False, True)
    assert second.value == first.value


def test_sampled_calls_bypass_cache(mock: respx.MockRouter, http: httpx.Client) -> None:
    route = mock.post("/api/chat").respond(json=chat_reply('{"name": "x", "score": 1}'))
    cache = MemoryCache()
    client = OllamaClient(http, cache=cache)
    for _ in range(2):
        client.chat_structured("m", MESSAGES, Answer, GenerationOptions(temperature=0.7))
    assert route.call_count == 2
    assert cache.store == {}


def test_failed_schema_answer_is_still_cached_for_reproducibility(
    mock: respx.MockRouter, http: httpx.Client
) -> None:
    # The cache records what the model said, not whether it was valid, so a cached
    # benchmark rerun reproduces the same failure instead of silently re-querying.
    mock.post("/api/chat").respond(json=chat_reply('{"bad": 1}'))
    cache = MemoryCache()
    with pytest.raises(LLMSchemaError):
        OllamaClient(http, cache=cache).chat_structured("m", MESSAGES, Answer)
    assert len(cache.store) == 1


@pytest.mark.parametrize("duration", [0, -1])
def test_tokens_per_second_unknown_without_duration(duration: int) -> None:
    result = StructuredResult(
        value=Answer(name="n", score=0),
        model="m",
        eval_count=5,
        eval_duration_ns=duration,
        cached=False,
    )
    assert result.tokens_per_second is None


def test_num_ctx_is_sent_only_when_set(mock: respx.MockRouter, http: httpx.Client) -> None:
    route = mock.post("/api/chat").respond(json=chat_reply('{"name": "x", "score": 3}'))
    OllamaClient(http).chat_structured("m", MESSAGES, Answer, GenerationOptions(num_ctx=8192))
    sent = json.loads(route.calls.last.request.content)
    assert sent["options"] == {"temperature": 0.0, "seed": 42, "num_ctx": 8192}


def embed_reply(vectors: list[list[float]]) -> dict[str, object]:
    return {"model": "e", "embeddings": vectors, "total_duration": 1, "prompt_eval_count": 2}


def test_embed_sends_inputs_and_caches(mock: respx.MockRouter, http: httpx.Client) -> None:
    route = mock.post("/api/embed").respond(json=embed_reply([[1.0, 2.0], [3.0, 4.0]]))
    cache = MemoryCache()
    client = OllamaClient(http, cache=cache)
    assert client.embed("e", ["a", "b"]) == [[1.0, 2.0], [3.0, 4.0]]
    assert client.embed("e", ["a", "b"]) == [[1.0, 2.0], [3.0, 4.0]]
    assert route.call_count == 1
    assert json.loads(route.calls.last.request.content) == {
        "model": "e",
        "input": ["a", "b"],
        "truncate": True,
    }
    assert len(cache.store) == 1


def test_embed_without_cache(mock: respx.MockRouter, http: httpx.Client) -> None:
    mock.post("/api/embed").respond(json=embed_reply([[1.0]]))
    assert OllamaClient(http).embed("e", ["a"]) == [[1.0]]


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        ({"model": "e"}, "/api/embed"),
        (embed_reply([[1.0]]), "1 embeddings for 2 inputs"),
    ],
)
def test_embed_bad_replies_are_not_cached(
    mock: respx.MockRouter, http: httpx.Client, reply: dict[str, object], message: str
) -> None:
    mock.post("/api/embed").respond(json=reply)
    cache = MemoryCache()
    with pytest.raises(LLMResponseError, match=message):
        OllamaClient(http, cache=cache).embed("e", ["a", "b"])
    assert cache.store == {}


def test_embed_needs_input(http: httpx.Client) -> None:
    with pytest.raises(LLMResponseError, match="at least one input"):
        OllamaClient(http).embed("e", [])


def test_cache_only_answers_from_cache(mock: respx.MockRouter, http: httpx.Client) -> None:
    chat = mock.post("/api/chat").respond(json=chat_reply('{"name": "x", "score": 1}'))
    embed = mock.post("/api/embed").respond(json=embed_reply([[1.0]]))
    cache = MemoryCache()
    warm = OllamaClient(http, cache=cache)
    warm.chat_structured("m", MESSAGES, Answer)
    warm.embed("e", ["a"])
    offline = OllamaClient(http, cache=cache, cache_only=True)
    assert offline.chat_structured("m", MESSAGES, Answer).cached
    assert offline.embed("e", ["a"]) == [[1.0]]
    assert (chat.call_count, embed.call_count) == (1, 1)


def test_cache_only_miss_never_calls_the_server(mock: respx.MockRouter, http: httpx.Client) -> None:
    chat = mock.post("/api/chat").respond(json=chat_reply('{"name": "x", "score": 1}'))
    embed = mock.post("/api/embed").respond(json=embed_reply([[1.0]]))
    offline = OllamaClient(http, cache=MemoryCache(), cache_only=True)
    with pytest.raises(LLMCacheMissError, match="No cached answer for model 'm'"):
        offline.chat_structured("m", MESSAGES, Answer)
    with pytest.raises(LLMCacheMissError):
        offline.embed("e", ["a"])
    with pytest.raises(LLMCacheMissError):
        offline.chat_structured("m", MESSAGES, Answer, GenerationOptions(temperature=0.7))
    assert (chat.call_count, embed.call_count) == (0, 0)


def test_cache_only_needs_a_cache(http: httpx.Client) -> None:
    with pytest.raises(LLMError, match="needs a cache"):
        OllamaClient(http, cache_only=True)


REPEAT_ABORT = {"error": "prediction aborted, token repeat limit reached"}


def test_repeat_abort_is_cached_and_replayed(mock: respx.MockRouter, http: httpx.Client) -> None:
    route = mock.post("/api/chat").respond(500, json=REPEAT_ABORT)
    cache = MemoryCache()
    client = OllamaClient(http, cache=cache)
    for _ in range(2):
        with pytest.raises(LLMGenerationAbortedError, match="token repeat limit"):
            client.chat_structured("m", MESSAGES, Answer)
    assert route.call_count == 1
    offline = OllamaClient(http, cache=cache, cache_only=True)
    with pytest.raises(LLMGenerationAbortedError):
        offline.chat_structured("m", MESSAGES, Answer)


@pytest.mark.parametrize(
    ("status", "body"),
    [(500, {"error": "model runner crashed"}), (500, {"detail": "x"}), (400, REPEAT_ABORT)],
)
def test_other_errors_are_not_aborts(
    mock: respx.MockRouter, http: httpx.Client, status: int, body: dict[str, str]
) -> None:
    mock.post("/api/chat").respond(status, json=body)
    with pytest.raises(LLMResponseError) as info:
        OllamaClient(http, cache=MemoryCache()).chat_structured("m", MESSAGES, Answer)
    assert not isinstance(info.value, LLMGenerationAbortedError)


@pytest.mark.parametrize(("think", "sent"), [(None, "absent"), (False, False), (True, True)])
def test_think_is_sent_only_when_set(
    mock: respx.MockRouter, http: httpx.Client, think: bool | None, sent: object
) -> None:
    route = mock.post("/api/chat").respond(json=chat_reply('{"name": "x", "score": 1}'))
    OllamaClient(http).chat_structured("m", MESSAGES, Answer, GenerationOptions(think=think))
    assert json.loads(route.calls.last.request.content).get("think", "absent") == sent
