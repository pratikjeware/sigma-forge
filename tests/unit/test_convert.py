from collections.abc import Sequence
from pathlib import Path

import pytest

from forge.convert.kusto import KustoSidecar, KustoToolchainError, kql_pipeline
from forge.convert.targets import (
    NATIVE_FIELDS,
    ConversionError,
    ConversionStatus,
    RuleConverter,
    Target,
    rule_logsource,
)
from forge.proc import CommandError, CommandResult
from tests.factories import BACKDOOR_KEY_RULE
from tests.rule_factories import rule_yaml

CLOUDTRAIL = (
    BACKDOOR_KEY_RULE.replace(
        "        userIdentity.arn|fieldref|contains: responseElements.accessKey.userName\n", ""
    )
    .replace("    filter_same_user:\n", "")
    .replace("selection and not filter_same_user", "selection")
)

SECURITY = "    product: windows\n    service: security\n"


class FakeRunner:
    """Returns scripted command results and records the calls."""

    def __init__(self, *results: CommandResult | Exception) -> None:
        """Queue the results (an exception is raised instead of returned)."""
        self.results = list(results)
        self.calls: list[tuple[list[str], str | None]] = []

    def __call__(
        self,
        args: Sequence[str],
        *,
        cwd: Path | None = None,
        stdin: str | None = None,
        timeout_s: float = 60.0,
    ) -> CommandResult:
        """Record the call and return the next result."""
        self.calls.append((list(args), stdin))
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


def sidecar_dir(tmp_path: Path) -> Path:
    (tmp_path / ".venv" / "bin").mkdir(parents=True)
    (tmp_path / ".venv" / "bin" / "python").write_text("")
    (tmp_path / "kql_convert.py").write_text("")
    return tmp_path


def test_kql_pipeline_by_logsource() -> None:
    assert kql_pipeline({"product": "windows", "category": "registry_set"}) == "microsoft_xdr"
    assert kql_pipeline({"product": "windows", "service": "security"}) == "azure_monitor"
    assert kql_pipeline({"product": "windows", "service": "sysmon"}) is None
    assert kql_pipeline({"product": "okta", "service": "okta"}) is None


def test_pysigma_targets_map_windows_fields() -> None:
    conversions = RuleConverter([Target.SPLUNK, Target.LUCENE, Target.ESQL]).convert(rule_yaml())
    splunk, lucene, esql = conversions
    assert all(c.status is ConversionStatus.OK for c in conversions)
    assert splunk.queries == ('Image="*\\\\whoami.exe" CommandLine="*/priv*"',)
    assert lucene.pipeline == "ecs_windows"
    assert "process.command_line:*\\/priv*" in lucene.queries[0]
    assert esql.queries[0].startswith("from * metadata")
    security = RuleConverter([Target.SPLUNK]).convert(
        rule_yaml(
            logsource=SECURITY,
            detection="    selection:\n        EventID: 4688\n    condition: selection\n",
        )
    )
    assert security[0].queries == ('source="WinEventLog:Security" EventCode=4688',)


def test_esql_matches_strings_case_insensitively_unless_cased() -> None:
    detection = "    selection:\n        {}: WhoAmI\n    condition: selection\n"
    converter = RuleConverter([Target.ESQL])
    (plain,) = converter.convert(rule_yaml(detection=detection.format("CommandLine")))
    (cased,) = converter.convert(rule_yaml(detection=detection.format("CommandLine|cased")))
    assert 'to_lower(`process.command_line`)=="whoami"' in plain.queries[0]
    assert '"WhoAmI"' in cased.queries[0]
    assert "to_lower" not in cased.queries[0]


def test_lucene_maps_sysmon_hashes_and_dwords_to_ecs() -> None:
    imphash = "a75d7669db6b2e107a44c4057ff7f7d6"
    converter = RuleConverter([Target.LUCENE])
    (hashes,) = converter.convert(
        rule_yaml(
            detection="    selection:\n"
            f"        Hashes|contains: IMPHASH={imphash.upper()}\n"
            "    condition: selection\n"
        )
    )
    assert hashes.queries == (f"process.pe.imphash:{imphash}",)
    (dword,) = converter.convert(
        rule_yaml(
            logsource="    product: windows\n    category: registry_set\n",
            detection="    selection:\n"
            "        Details: DWORD (0x00000d3d)\n"
            "    condition: selection\n",
        )
    )
    assert dword.queries == ("registry.data.strings:3389",)


def test_non_windows_rules_keep_native_fields_and_kql_is_unsupported(tmp_path: Path) -> None:
    runner = FakeRunner()
    converter = RuleConverter(list(Target), KustoSidecar.locate(sidecar_dir(tmp_path), runner))
    splunk, lucene, esql, kql = converter.convert(CLOUDTRAIL)
    assert splunk.status is ConversionStatus.OK
    assert splunk.pipeline is None
    assert splunk.mapping == NATIVE_FIELDS
    assert "eventName:CreateAccessKey" in lucene.queries[0]
    assert esql.status is ConversionStatus.OK
    assert kql.status is ConversionStatus.UNSUPPORTED
    assert "no pipeline for log source aws/cloudtrail" in (kql.message or "")
    assert runner.calls == []


def test_backend_rejection_is_a_failed_conversion() -> None:
    keywords = rule_yaml(detection="    keywords:\n        - whoami\n    condition: keywords\n")
    (esql,) = RuleConverter([Target.ESQL]).convert(keywords)
    assert esql.status is ConversionStatus.FAILED
    assert esql.message
    fieldref = RuleConverter([Target.SPLUNK]).convert(BACKDOOR_KEY_RULE)
    assert fieldref[0].status is ConversionStatus.FAILED
    assert "Field reference" in (fieldref[0].message or "")


def test_rule_logsource_errors() -> None:
    with pytest.raises(ConversionError, match="not valid YAML"):
        rule_logsource("a: [")
    with pytest.raises(ConversionError, match="no logsource"):
        rule_logsource("- 1\n")
    with pytest.raises(ConversionError, match="no logsource"):
        RuleConverter([Target.SPLUNK]).convert("title: t\n")


def test_kql_needs_the_sidecar(tmp_path: Path) -> None:
    with pytest.raises(ConversionError, match="needs the Kusto sidecar"):
        RuleConverter([Target.KQL])
    with pytest.raises(KustoToolchainError, match="uv sync --project toolchains/kusto"):
        KustoSidecar.locate(tmp_path)


def test_kql_through_the_sidecar_protocol(tmp_path: Path) -> None:
    runner = FakeRunner(
        CommandResult(0, '{"queries": ["DeviceProcessEvents | where x"]}', ""),
        CommandResult(1, '{"error": "Invalid field Details"}', ""),
    )
    directory = sidecar_dir(tmp_path)
    converter = RuleConverter([Target.KQL], KustoSidecar.locate(directory, runner))
    (ok,) = converter.convert(rule_yaml())
    assert ok.status is ConversionStatus.OK
    assert ok.pipeline == "microsoft_xdr"
    assert ok.queries == ("DeviceProcessEvents | where x",)
    args, stdin = runner.calls[0]
    assert args == [
        str((directory / ".venv/bin/python").absolute()),
        str((directory / "kql_convert.py").absolute()),
        "microsoft_xdr",
    ]
    assert stdin == rule_yaml()
    (failed,) = converter.convert(rule_yaml(logsource=SECURITY))
    assert failed.status is ConversionStatus.FAILED
    assert failed.pipeline == "azure_monitor"
    assert failed.message == "Invalid field Details"


@pytest.mark.parametrize(
    ("result", "message"),
    [
        (CommandResult(2, "", "Traceback: boom"), "did not answer JSON: Traceback: boom"),
        (CommandResult(0, "[1]", ""), "not an object"),
        (CommandResult(0, '{"other": 1}', ""), "exited with 0"),
        (CommandResult(2, '{"error": "x"}', "crash"), "exited with 2: crash"),
        (CommandError("did not finish"), "sidecar failed: did not finish"),
    ],
)
def test_sidecar_failures_are_toolchain_errors(
    tmp_path: Path, result: CommandResult | Exception, message: str
) -> None:
    sidecar = KustoSidecar.locate(sidecar_dir(tmp_path), FakeRunner(result))
    with pytest.raises(KustoToolchainError, match=message):
        sidecar.convert(rule_yaml(), "microsoft_xdr")
