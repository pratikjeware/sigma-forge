from pathlib import Path

import pytest
from sigma.rule import SigmaRule

from forge.attack.catalog import AttackCatalog
from forge.validate.attack_tags import ExpectedAttack, check_tags
from forge.validate.fields import check_fields
from forge.validate.findings import Severity
from forge.validate.ioc import check_ioc_only, is_ioc
from forge.validate.schema import MAX_RULE_BYTES, SigmaChecker, SigmaCheckError
from tests.attack_factories import catalog as make_catalog
from tests.attack_factories import write_bundle
from tests.rule_factories import checker, dictionaries, rule_yaml, validator


@pytest.fixture
def attack(tmp_path: Path) -> AttackCatalog:
    return make_catalog(tmp_path)


def codes(findings: object) -> list[str]:
    return [f.code for f in findings]  # type: ignore[attr-defined]


def parsed(text: str) -> SigmaRule:
    return SigmaRule.from_yaml(text)


# --- sigma check -----------------------------------------------------------------------


def test_valid_rule_passes_sigma_check(tmp_path: Path) -> None:
    result = checker(tmp_path).check(rule_yaml())
    assert result.rule is not None
    assert result.findings == ()


def test_sigma_check_reports_validator_issue(tmp_path: Path) -> None:
    result = checker(tmp_path).check(rule_yaml(tags="    - attack.t9999\n"))
    assert "sigma.attacktag" in codes(result.findings)
    assert all(f.severity is Severity.ERROR for f in result.findings)


def test_sigma_check_reports_parse_error(tmp_path: Path) -> None:
    result = checker(tmp_path).check(rule_yaml(detection="    condition: selection\n"))
    assert result.rule is None
    assert codes(result.findings) == ["sigma.parse"]


def test_sigma_check_reports_condition_error(tmp_path: Path) -> None:
    detection = "    selection:\n        Image: a.exe\n    condition: selection and\n"
    result = checker(tmp_path).check(rule_yaml(detection=detection))
    assert codes(result.findings) == ["sigma.condition"]


def test_condition_error_names_the_selections(tmp_path: Path) -> None:
    detection = (
        "    process_image:\n        Image|endswith: '\\a.exe'\n"
        "    command_line:\n        CommandLine|contains: x\n"
        "    condition: all of selection_*\n"
    )
    [finding] = checker(tmp_path).check(rule_yaml(detection=detection)).findings
    assert finding.code == "sigma.condition"
    assert "doesn't match any detection" in finding.message
    assert "named process_image, command_line" in finding.message


def test_all_without_contains_gets_short_details_and_a_hint(tmp_path: Path) -> None:
    detection = "    selection:\n        Image|all: a.exe\n    condition: selection\n"
    findings = checker(tmp_path).check(rule_yaml(detection=detection)).findings
    [finding] = [f for f in findings if f.code == "sigma.invalid_modifier_combinations"]
    assert "detection_item=Image|all: ['a.exe']" in finding.message
    assert "SigmaDetectionItem(" not in finding.message
    assert "'all' does not mean exact match" in finding.message


def test_escaped_wildcard_gets_a_hint(tmp_path: Path) -> None:
    detection = (
        "    selection:\n        CommandLine|contains: '\\Temp\\*'\n    condition: selection\n"
    )
    findings = checker(tmp_path).check(rule_yaml(detection=detection)).findings
    [finding] = [f for f in findings if f.code == "sigma.escaped_wildcard"]
    assert "drop the trailing *" in finding.message


def test_long_issue_details_are_truncated(tmp_path: Path) -> None:
    values = "".join(f"            - v{i:04d}\n" for i in range(200))
    detection = f"    selection:\n        CommandLine|all:\n{values}    condition: selection\n"
    findings = checker(tmp_path).check(rule_yaml(detection=detection)).findings
    [finding] = [f for f in findings if f.code == "sigma.invalid_modifier_combinations"]
    assert "...)" in finding.message
    assert len(finding.message) < 1000


def test_sigma_check_rejects_invalid_yaml_and_several_documents(tmp_path: Path) -> None:
    check = checker(tmp_path)
    assert codes(check.check("title: [unclosed").findings) == ["sigma.parse"]
    two = rule_yaml() + "---\n" + rule_yaml()
    assert "exactly one" in check.check(two).findings[0].message


def test_sigma_check_rejects_oversized_rule(tmp_path: Path) -> None:
    result = checker(tmp_path).check("#" * (MAX_RULE_BYTES + 1))
    assert codes(result.findings) == ["sigma.size"]


def test_checker_excludes_tlp_and_d3fend(tmp_path: Path) -> None:
    names = checker(tmp_path).validator_names
    assert "attacktag" in names
    assert not {"tlptag", "tlpv1_tag", "d3_fendtag"} & set(names)


def test_checker_needs_bundle_and_known_validators(tmp_path: Path) -> None:
    with pytest.raises(SigmaCheckError, match="forge attack download"):
        SigmaChecker(tmp_path / "missing.json", tmp_path)
    bundle = write_bundle(tmp_path / "b.json")
    with pytest.raises(SigmaCheckError, match="Unknown pySigma validators: nope"):
        SigmaChecker(bundle, tmp_path / "c", validators=["nope"])
    only = SigmaChecker(bundle, tmp_path / "c", validators=["attacktag"])
    assert only.validator_names == ["attacktag"]


# --- fields ----------------------------------------------------------------------------


def test_fields_pass_for_known_fields() -> None:
    assert check_fields(parsed(rule_yaml()), dictionaries()) == []


def test_unknown_field_gets_suggestion() -> None:
    detection = "    selection:\n        commandline|contains: x\n    condition: selection\n"
    [finding] = check_fields(parsed(rule_yaml(detection=detection)), dictionaries())
    assert finding.code == "fields.unknown"
    assert "`commandline` does not exist in windows/process_creation" in finding.message
    assert "`CommandLine`" in finding.message


def test_unknown_field_reported_once_and_without_hint_when_nothing_close() -> None:
    detection = "    a:\n        Zzzz: x\n    b:\n        Zzzz: y\n    condition: a or b\n"
    findings = check_fields(parsed(rule_yaml(detection=detection)), dictionaries())
    assert codes(findings) == ["fields.unknown"]
    assert "Did you mean" not in findings[0].message


def test_unsupported_logsource() -> None:
    rule = parsed(rule_yaml(logsource="    product: linux\n    service: auditd\n"))
    [finding] = check_fields(rule, dictionaries())
    assert finding.code == "fields.logsource"
    assert "linux/auditd" in finding.message
    assert "aws/cloudtrail" in finding.message


def test_keyword_items_are_rejected() -> None:
    detection = "    keywords:\n        - mimikatz\n    condition: keywords\n"
    findings = check_fields(parsed(rule_yaml(detection=detection)), dictionaries())
    assert codes(findings) == ["fields.keyword"]


@pytest.mark.parametrize("name", ["requestParameters.*", "requestParameters.user?ame"])
def test_field_names_with_wildcards_are_rejected(name: str) -> None:
    detection = f"    selection:\n        {name}: bob\n    condition: selection\n"
    rule = parsed(
        rule_yaml(detection=detection, logsource="    product: aws\n    service: cloudtrail\n")
    )
    [finding] = check_fields(rule, dictionaries())
    assert finding.code == "fields.pattern"
    assert "requestParameters.userName" in finding.message


def test_wildcard_fields_and_known_value_warnings() -> None:
    detection = (
        "    selection:\n"
        "        eventSource: iam.amazonaws.co\n"
        "        requestParameters.userName: bob\n"
        "    other:\n"
        "        eventSource|endswith: amazonaws.com\n"
        "    condition: selection or other\n"
    )
    rule = parsed(
        rule_yaml(detection=detection, logsource="    product: aws\n    service: cloudtrail\n")
    )
    [finding] = check_fields(rule, dictionaries())
    assert finding.code == "fields.value"
    assert finding.severity is Severity.WARNING


# --- tags ------------------------------------------------------------------------------


def test_tags_pass(attack: AttackCatalog) -> None:
    expected = ExpectedAttack("T1033", "discovery")
    assert check_tags(["attack.discovery", "attack.t1033"], attack, expected) == []


@pytest.mark.parametrize(
    ("tag", "code", "text"),
    [
        ("car.2016-04-002", "tags.namespace", "only ATT&CK tags"),
        ("attack.t9999", "tags.unknown-technique", "names no ATT&CK technique"),
        ("attack.t1562.001", "tags.revoked", "use attack.t1685 instead"),
        ("attack.t1000", "tags.deprecated", "deprecated"),
        ("attack.defense-evasion", "tags.tactic-format", "attack.defense-impairment or"),
        ("attack.defense_impairment", "tags.tactic-format", "use attack.defense-impairment"),
        ("attack.s0002", "tags.unknown", "neither"),
    ],
)
def test_bad_tags(attack: AttackCatalog, tag: str, code: str, text: str) -> None:
    findings = check_tags(["attack.t1685", tag], attack)
    assert code in codes(findings)
    assert any(text in f.message for f in findings)


def test_tactic_must_belong_to_a_tagged_technique(attack: AttackCatalog) -> None:
    [finding] = check_tags(["attack.execution", "attack.t1033"], attack)
    assert finding.code == "tags.tactic-mismatch"
    assert "their tactics are discovery" in finding.message


def test_expected_tags_are_required(attack: AttackCatalog) -> None:
    findings = check_tags(["attack.t1059"], attack, ExpectedAttack("T1033", "discovery"))
    assert codes(findings) == ["tags.missing-technique", "tags.missing-tactic"]
    assert "attack.t1033" in findings[0].message


def test_rule_without_technique_gets_a_warning(attack: AttackCatalog) -> None:
    [finding] = check_tags(["attack.discovery"], attack)
    assert finding.code == "tags.no-technique"
    assert not finding.blocking


# --- IOC lint --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("d41d8cd98f00b204e9800998ecf8427e", True),
        ("SHA256=" + "ab" * 32, True),
        ("*10.0.0.1*", True),
        ("2001:db8::/32", True),
        ("\\whoami.exe", False),
        ("CreateAccessKey", False),
    ],
)
def test_is_ioc(value: str, expected: bool) -> None:
    assert is_ioc(value) is expected


def test_ioc_only_rule_is_warned() -> None:
    detection = (
        "    selection:\n        Hashes|contains:\n"
        "            - d41d8cd98f00b204e9800998ecf8427e\n            - 'SHA1=" + "a" * 40 + "'\n"
        "    condition: selection\n"
    )
    [finding] = check_ioc_only(parsed(rule_yaml(detection=detection)))
    assert finding.code == "ioc.only"
    assert not finding.blocking
    assert check_ioc_only(parsed(rule_yaml())) == []


# --- chain -----------------------------------------------------------------------------


def test_chain_passes_good_rule(tmp_path: Path, attack: AttackCatalog) -> None:
    report = validator(tmp_path, attack).validate(rule_yaml(), ExpectedAttack("T1033", "discovery"))
    assert report.passed
    assert report.findings == ()


def test_chain_collects_all_validators(tmp_path: Path, attack: AttackCatalog) -> None:
    detection = (
        "    selection:\n"
        "        Hashes: d41d8cd98f00b204e9800998ecf8427e\n"
        "        Nope: x\n"
        "    condition: selection\n"
    )
    report = validator(tmp_path, attack).validate(
        rule_yaml(detection=detection, tags="    - attack.execution\n    - attack.t1033\n"),
        ExpectedAttack("T1033", "discovery"),
    )
    assert not report.passed
    assert set(codes(report.errors)) == {
        "fields.unknown",
        "tags.tactic-mismatch",
        "tags.missing-tactic",
    }
    assert codes(report.warnings) == []


def test_chain_stops_after_parse_error(tmp_path: Path, attack: AttackCatalog) -> None:
    report = validator(tmp_path, attack).validate("title: x\n")
    assert {f.code for f in report.findings} == {"sigma.parse"}


def test_fields_inside_lists_of_maps_are_checked() -> None:
    detection = (
        "    selection:\n"
        "        - Image|endswith: a.exe\n"
        "        - Bogus: b\n"
        "    condition: selection\n"
    )
    findings = check_fields(parsed(rule_yaml(detection=detection)), dictionaries())
    assert codes(findings) == ["fields.unknown"]
