from pathlib import Path

import pytest
from sigma.rule import SigmaRule

from forge.fields.dictionary import (
    DictionaryLogSource,
    FieldDictionaries,
    FieldDictionary,
    FieldDictionaryError,
    load_dictionaries,
)
from forge.fields.events import EventCatalog
from forge.generate.generator import EVENTS_SHOWN, generation_messages
from forge.validate.fields import check_fields
from tests.generation_factories import ttp
from tests.rule_factories import rule_yaml

REPO = Path(__file__).resolve().parents[2]
FULL = EventCatalog(
    field="eventType",
    sources=(),
    events={"user.mfa.factor.deactivate": "", "user.session.start": "", "zone.delete": ""},
    complete=True,
)
OKTA = FieldDictionary(
    name="okta",
    logsource=DictionaryLogSource(product="okta", service="okta"),
    description="Okta",
    fields=("eventType", "actor.id"),
    events=FULL,
)


def okta_codes(condition: str, dictionary: FieldDictionary = OKTA) -> list[str]:
    detection = f"    a:\n        {condition}\n    condition: a\n"
    logsource = "    product: okta\n    service: okta\n"
    rule = SigmaRule.from_yaml(rule_yaml(detection=detection, logsource=logsource))
    return [f.code for f in check_fields(rule, FieldDictionaries((dictionary,)))]


def test_search_ranks_by_shared_rare_words() -> None:
    catalog = EventCatalog(
        field="EventID",
        sources=(),
        events={
            "4720": "A user account was created.",
            "4726": "A user account was deleted.",
            "1102": "The audit log was cleared.",
        },
    )
    assert catalog.search("An attacker deletes a user account", 2) == [
        "4726: A user account was deleted.",
        "4720: A user account was created.",
    ]
    assert catalog.search("nothing in common", 5) == []


@pytest.mark.parametrize(
    ("condition", "codes"),
    [
        ("eventType: user.mfa.factor.deactivate", []),
        ("eventType: USER.session.start", []),  # Sigma values are case-insensitive
        ("eventType|startswith: user.mfa.", []),
        ("eventType: user.mfa.factor_deactivated", ["fields.event"]),
        ("eventType|contains: factor_deactivated", ["fields.event"]),
        ("actor.id: user.mfa.factor_deactivated", []),
    ],
)
def test_events_outside_a_complete_catalogue_are_errors(condition: str, codes: list[str]) -> None:
    assert okta_codes(condition) == codes


def test_unknown_event_message_names_real_events() -> None:
    assert FULL.closest("*user.mfa.factor_deactivated*") == ["user.mfa.factor.deactivate"]


def test_incomplete_catalogue_never_rejects() -> None:
    partial = OKTA.model_copy(update={"events": FULL.model_copy(update={"complete": False})})
    assert okta_codes("eventType: made.up", partial) == []


def test_prompt_shows_matching_events_only_with_a_catalogue() -> None:
    shown = generation_messages(ttp(), OKTA, [])[1].content
    assert "Real eventType values" in shown
    assert "- user.session.start" in shown
    no_match = OKTA.model_copy(
        update={"events": EventCatalog(field="eventType", sources=(), events={"zzz.qqq": ""})}
    )
    without = OKTA.model_copy(update={"events": None})
    for dictionary in (no_match, without):
        assert "Real eventType values" not in generation_messages(ttp(), dictionary, [])[1].content
    hidden = generation_messages(ttp(), OKTA, [], show_fields=False)[1].content
    assert "Real eventType values" not in hidden


def test_committed_catalogues() -> None:
    dictionaries = load_dictionaries(REPO / "field_dictionaries")
    security, okta = dictionaries.by_name("windows_security"), dictionaries.by_name("okta")
    assert security is not None
    assert security.events is not None
    assert not security.events.complete
    assert okta is not None
    assert okta.events is not None
    assert okta.events.complete
    for d in dictionaries.dictionaries:
        if d.events is not None:
            assert d.events.sources
            assert d.allows(d.events.field)
    assert len(security.events.search("the account was changed", EVENTS_SHOWN)) == EVENTS_SHOWN


def test_catalogue_without_a_dictionary_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "events").mkdir()
    (tmp_path / "events" / "nope.yaml").write_text("field: x\n", encoding="utf-8")
    source = (REPO / "field_dictionaries" / "okta.yaml").read_text(encoding="utf-8")
    (tmp_path / "okta.yaml").write_text(source, encoding="utf-8")
    with pytest.raises(FieldDictionaryError, match="no field dictionary of the same name"):
        load_dictionaries(tmp_path)
    (tmp_path / "events" / "nope.yaml").rename(tmp_path / "events" / "okta.yaml")
    with pytest.raises(FieldDictionaryError, match="Invalid field dictionary"):
        load_dictionaries(tmp_path)
