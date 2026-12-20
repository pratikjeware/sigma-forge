"""Sigma rules and validators for tests (rules authored here; harmless sample values)."""

from pathlib import Path

from forge.attack.catalog import AttackCatalog
from forge.fields.dictionary import (
    DictionaryLogSource,
    FieldDictionaries,
    FieldDictionary,
)
from forge.validate.chain import RuleValidator
from forge.validate.schema import SigmaChecker
from tests.attack_factories import write_bundle

PROCESS_FIELDS = ("Image", "CommandLine", "ParentImage", "Hashes", "EventID")


def rule_yaml(
    detection: str = (
        "    selection:\n"
        "        Image|endswith: '\\whoami.exe'\n"
        "        CommandLine|contains: '/priv'\n"
        "    condition: selection\n"
    ),
    tags: str = "    - attack.discovery\n    - attack.t1033\n",
    logsource: str = "    product: windows\n    category: process_creation\n",
) -> str:
    """A small, valid process-creation rule; parts can be replaced."""
    return (
        "title: Whoami Privilege Listing\n"
        "id: 0f1c8a10-2b3c-4d5e-8f70-123456789abc\n"
        "status: experimental\n"
        "description: Detects whoami listing the current user's privileges.\n"
        "author: Sigma Forge tests\n"
        "date: 2026-12-20\n"
        f"tags:\n{tags}"
        f"logsource:\n{logsource}"
        f"detection:\n{detection}"
        "falsepositives:\n    - Administrators checking their privileges\n"
        "level: medium\n"
    )


def dictionaries() -> FieldDictionaries:
    """Process creation and CloudTrail dictionaries."""
    return FieldDictionaries(
        (
            FieldDictionary(
                name="windows_process_creation",
                logsource=DictionaryLogSource(product="windows", category="process_creation"),
                description="Process creation",
                fields=PROCESS_FIELDS,
            ),
            FieldDictionary(
                name="aws_cloudtrail",
                logsource=DictionaryLogSource(product="aws", service="cloudtrail"),
                description="CloudTrail",
                fields=("eventName", "eventSource", "requestParameters.*"),
                known_values={"eventSource": ("iam.amazonaws.com",)},
            ),
        )
    )


def checker(tmp_path: Path) -> SigmaChecker:
    """A ``sigma check`` runner over the synthetic ATT&CK bundle."""
    bundle = write_bundle(tmp_path / "attack" / "bundle.json")
    return SigmaChecker(bundle, tmp_path / "pysigma")


def validator(tmp_path: Path, catalog: AttackCatalog) -> RuleValidator:
    """The full chain over the synthetic bundle and the test dictionaries."""
    return RuleValidator(checker(tmp_path), dictionaries(), catalog)
