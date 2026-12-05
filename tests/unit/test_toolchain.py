import pytest

from forge import toolchain
from forge.toolchain import (
    CANARY_RULE,
    ToolchainError,
    check_splunk_conversion,
    convert_to_splunk,
)


def test_canary_converts_to_expected_spl() -> None:
    assert check_splunk_conversion() == 'Image="*\\\\powershell.exe" CommandLine="* -enc *"'


def test_multiple_rules_yield_one_query_each() -> None:
    second = CANARY_RULE.replace(
        "5f0c6a52-1b1e-4f43-9d55-2f2b7a1e0c11", "0d9a3a0e-7c51-4d0e-8f43-7d3f0b9c2a10"
    )
    assert len(convert_to_splunk(f"{CANARY_RULE}---\n{second}")) == 2


@pytest.mark.parametrize(
    "rule",
    [
        "title: no detection\nlogsource:\n    product: windows\n",
        "detection:\n    sel:\n        a: b\n    condition: missing_identifier\n"
        "logsource:\n    product: windows\ntitle: t\n",
    ],
)
def test_invalid_rules_raise_toolchain_error(rule: str) -> None:
    with pytest.raises(ToolchainError, match="pySigma could not convert"):
        convert_to_splunk(rule)


class _WeirdBackend:
    def convert(self, collection: object) -> object:
        return "not a list"


def test_unexpected_backend_output_type_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(toolchain, "SplunkBackend", _WeirdBackend)
    with pytest.raises(ToolchainError, match="unexpected output type str"):
        convert_to_splunk(CANARY_RULE)


def test_canary_must_yield_exactly_one_query(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(toolchain, "convert_to_splunk", lambda _rule: ["a", "b"])
    with pytest.raises(ToolchainError, match="got 2"):
        check_splunk_conversion()
