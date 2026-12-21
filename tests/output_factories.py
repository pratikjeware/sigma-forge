"""Rule and run records for emitter, report and pull request tests (authored here)."""

import datetime

from forge.convert.targets import Conversion, ConversionStatus, Target
from forge.output.record import NotEmitted, RuleRecord, RunRecord
from forge.score import Score
from tests.generation_factories import ttp
from tests.rule_factories import rule_yaml

RULE_ID = "0f1c8a10-2b3c-4d5e-8f70-123456789abc"
STARTED = datetime.datetime(2026, 12, 20, 7, 30, tzinfo=datetime.UTC)


def record(rule_id: str = RULE_ID, title: str = "Whoami Privilege Listing") -> RuleRecord:
    """A tested, converted whoami rule."""
    return RuleRecord(
        rule_id=rule_id,
        title=title,
        rule_yaml=rule_yaml().replace(RULE_ID, rule_id),
        ttp=ttp(),
        logsource="windows/process_creation",
        dataset_id="whoami",
        dev=Score.from_counts(2, 3, 2, 0),
        held_out=Score.from_counts(2, 3, 1, 1),
        attempts=2,
        static_repairs=0,
        dynamic_repairs=1,
        warnings=("ioc.only: example warning",),
        conversions=(
            Conversion(
                target=Target.SPLUNK,
                status=ConversionStatus.OK,
                queries=('Image="*\\\\whoami.exe"',),
                pipeline="splunk_windows",
                mapping="Windows",
            ),
            Conversion(target=Target.KQL, status=ConversionStatus.UNSUPPORTED, message="no"),
        ),
        positive=({"Image": "C:\\whoami.exe"},),
        negative=({"Image": "C:\\notepad.exe"},),
    )


def run_record(*records: RuleRecord) -> RunRecord:
    """A run of a made-up report URL."""
    return RunRecord(
        source="https://reports.example.test/advisories/aa99-001a?x=1",
        extract_model="e",
        model="m",
        started=STARTED,
        ttps=len(records) + 1,
        rules=records or (record(),),
        not_emitted=(
            NotEmitted(technique_id="T1059", tactic="execution", reason="no field dictionary"),
        ),
    )
