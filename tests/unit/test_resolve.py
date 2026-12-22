import pytest

from forge.fields.dictionary import DictionaryLogSource, FieldDictionaries, FieldDictionary
from forge.fields.resolve import MatchKind, resolve_dictionary
from forge.models import TTP, LogSource, Platform
from tests.generation_factories import ttp


def dictionary(name: str, product: str, **rest: str) -> FieldDictionary:
    return FieldDictionary(
        name=name,
        logsource=DictionaryLogSource(product=product, **rest),
        description="d",
        fields=("x",),
    )


ALL = FieldDictionaries(
    (
        dictionary("proc", "windows", category="process_creation"),
        dictionary("reg", "windows", category="registry_set"),
        dictionary("sec", "windows", service="security"),
        dictionary("ct", "aws", service="cloudtrail"),
        dictionary("okta", "okta", service="okta"),
    )
)


def with_logsource(platform: Platform = "windows", **logsource: str) -> TTP:
    return ttp().model_copy(
        update={"platform": platform, "suggested_logsource": LogSource(**logsource)}
    )


@pytest.mark.parametrize(
    ("platform", "logsource", "name", "kind"),
    [
        ("windows", {"product": "windows", "category": "process_creation"}, "proc", "exact"),
        ("windows", {"category": "process_creation"}, "proc", "platform"),
        ("windows", {"category": "Process"}, "proc", "alias"),
        ("windows", {"category": "command-line"}, "proc", "alias"),
        ("windows", {"product": "Windows", "category": "registry"}, "reg", "alias"),
        ("windows", {"category": "security"}, "sec", "alias"),
        ("windows", {"service": "logon"}, "sec", "alias"),
        ("aws", {"category": "api"}, "ct", "only"),
        ("okta", {}, "okta", "only"),
    ],
)
def test_resolves(platform: Platform, logsource: dict[str, str], name: str, kind: str) -> None:
    found = resolve_dictionary(with_logsource(platform, **logsource), ALL)
    assert found is not None
    assert found.dictionary.name == name
    assert found.mapping is MatchKind(kind)


def test_unmapped_and_notes() -> None:
    assert resolve_dictionary(with_logsource("windows", category="network"), ALL) is None
    assert resolve_dictionary(with_logsource("linux", category="process"), ALL) is None
    exact = resolve_dictionary(
        with_logsource("windows", product="windows", category="process_creation"), ALL
    )
    assert exact is not None
    assert exact.note is None
    alias = resolve_dictionary(with_logsource("windows", category="registry"), ALL)
    assert alias is not None
    assert alias.note == (
        "The model suggested log source {'category': 'registry'}; mapped to "
        "windows/registry_set (alias match, ADR 0027)."
    )


def test_alias_without_its_dictionary() -> None:
    only_process = FieldDictionaries((dictionary("proc", "windows", category="process_creation"),))
    assert resolve_dictionary(with_logsource("windows", category="registry"), only_process) is None
