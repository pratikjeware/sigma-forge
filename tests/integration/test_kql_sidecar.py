"""Run the real KQL sidecar (toolchains/kusto, pySigma 1.x).

Set it up once with ``uv sync --project toolchains/kusto --locked``; CI does.
"""

from pathlib import Path

import pytest

from forge.convert.kusto import KustoSidecar
from forge.convert.targets import ConversionStatus, RuleConverter, Target
from tests.rule_factories import rule_yaml

TOOLCHAIN = Path(__file__).resolve().parents[2] / "toolchains" / "kusto"

pytestmark = pytest.mark.integration


def test_sidecar_converts_windows_rules_to_kql() -> None:
    converter = RuleConverter([Target.KQL], KustoSidecar.locate(TOOLCHAIN))
    (process,) = converter.convert(rule_yaml())
    assert process.status is ConversionStatus.OK
    assert process.queries == (
        'DeviceProcessEvents\n| where FolderPath endswith "\\\\whoami.exe" and '
        'ProcessCommandLine contains "/priv"',
    )
    security = rule_yaml(
        logsource="    product: windows\n    service: security\n",
        detection="    selection:\n        EventID: 4688\n    condition: selection\n",
    )
    (event,) = converter.convert(security)
    assert event.queries == ("SecurityEvent\n| where EventID == 4688",)


def test_sidecar_reports_a_rejected_rule() -> None:
    bad_field = rule_yaml(
        logsource="    product: windows\n    service: security\n",
        detection="    selection:\n        NoSuchField: x\n    condition: selection\n",
    )
    converter = RuleConverter([Target.KQL], KustoSidecar.locate(TOOLCHAIN))
    (failed,) = converter.convert(bad_field)
    assert failed.status is ConversionStatus.FAILED
    # Without an EventID the azure_monitor pipeline cannot pick a Sentinel table.
    assert "Unable to determine table name" in (failed.message or "")


def test_sidecar_reports_a_wildcard_event_id_as_failed() -> None:
    # Found in the first live AA23-136A run: the Kusto pipeline's event-ID mapping calls
    # int() on the value and raised ValueError, which crashed the sidecar and the run.
    wildcard = rule_yaml(
        logsource="    product: windows\n    service: security\n",
        detection="    selection:\n        EventID: '*4660*'\n    condition: selection\n",
    )
    converter = RuleConverter([Target.KQL], KustoSidecar.locate(TOOLCHAIN))
    (failed,) = converter.convert(wildcard)
    assert failed.status is ConversionStatus.FAILED
    assert "ValueError" in (failed.message or "")
