from pathlib import Path

import pytest

from forge.llm.cache import CachedResponse, CacheError, FileResponseCache, cache_key

ENTRY = CachedResponse(model="m", content='{"a": 1}', eval_count=10, eval_duration_ns=5)


def test_cache_key_ignores_key_order_and_depends_on_model() -> None:
    a = cache_key("m", {"x": 1, "y": [1, 2]})
    assert a == cache_key("m", {"y": [1, 2], "x": 1})
    assert a != cache_key("other", {"x": 1, "y": [1, 2]})
    assert a != cache_key("m", {"x": 2, "y": [1, 2]})


def test_cache_key_is_filename_safe_for_any_model_tag() -> None:
    key = cache_key("../../etc/passwd:latest", {})
    assert set(key) <= set("0123456789abcdef-")


def test_round_trip_and_miss(tmp_path: Path) -> None:
    cache = FileResponseCache(tmp_path / "c")
    key = cache_key("m", {"p": 1})
    assert cache.get(key) is None
    cache.put(key, ENTRY)
    assert cache.get(key) == ENTRY
    assert [p.suffix for p in (tmp_path / "c").iterdir()] == [".json"]


def test_corrupt_entry_raises(tmp_path: Path) -> None:
    cache = FileResponseCache(tmp_path)
    key = cache_key("m", {})
    (tmp_path / f"{key}.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(CacheError, match="Corrupt cache entry"):
        cache.get(key)


@pytest.mark.parametrize("key", ["", "../escape", "ABC", "a/b"])
def test_malformed_keys_are_rejected(tmp_path: Path, key: str) -> None:
    cache = FileResponseCache(tmp_path)
    with pytest.raises(CacheError, match="malformed cache key"):
        cache.get(key)
    with pytest.raises(CacheError, match="malformed cache key"):
        cache.put(key, ENTRY)


def test_write_failure_raises_cache_error(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("", encoding="utf-8")
    cache = FileResponseCache(blocker / "sub")
    with pytest.raises(CacheError, match="Cannot write cache entry"):
        cache.put(cache_key("m", {}), ENTRY)


def test_failed_replace_leaves_no_temp_file(tmp_path: Path) -> None:
    cache = FileResponseCache(tmp_path)
    key = cache_key("m", {})
    (tmp_path / f"{key}.json").mkdir()  # a directory at the target makes replace() fail
    with pytest.raises(CacheError):
        cache.put(key, ENTRY)
    assert not list(tmp_path.glob("*.tmp"))
