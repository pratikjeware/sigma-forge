"""Builders for small, synthetic test datasets (authored here; no real attack data).

Every event is made up: commands are harmless (``whoami /priv``) and hosts, users and
account IDs are placeholders, so tests never depend on downloaded files.
"""

import hashlib
import json
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from forge.datasets.manifest import DatasetEntry

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
COMMIT = "a" * 40


def win_event(
    event_id: int, channel: str = "Microsoft-Windows-Sysmon/Operational", **data: str
) -> str:
    """Return one Windows ``<Event>`` XML document with the given EventData fields."""
    items = "".join(
        f"<Data Name={quoteattr(name)}>{escape(value)}</Data>" for name, value in data.items()
    )
    return (
        f"<Event xmlns='{NS}'><System><Provider Name='Microsoft-Windows-Sysmon'/>"
        f"<EventID>{event_id}</EventID><Channel>{channel}</Channel>"
        f"<Computer>host.example.test</Computer></System><EventData>{items}</EventData></Event>"
    )


def sysmon_lines() -> list[str]:
    """Four Sysmon events: two ``whoami /priv`` runs, one other process, one registry write."""
    return [
        win_event(1, Image="C:\\Windows\\System32\\whoami.exe", CommandLine="whoami  /priv"),
        win_event(1, Image="C:\\Windows\\System32\\whoami.exe", CommandLine="whoami /priv"),
        win_event(1, Image="C:\\Windows\\System32\\notepad.exe", CommandLine="notepad.exe"),
        win_event(13, TargetObject="HKLM\\Software\\Example\\Value", Details="DWORD (0x00000000)"),
    ]


def cloudtrail_records() -> list[dict[str, Any]]:
    """Three CloudTrail-shaped records with nested fields."""
    return [
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "userIdentity": {"arn": "arn:aws:iam::111111111111:user/alice"},
            "responseElements": {"accessKey": {"userName": "bob"}},
        },
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "userIdentity": {"arn": "arn:aws:iam::111111111111:user/carol"},
            "responseElements": {"accessKey": {"userName": "carol"}},
        },
        {
            "eventSource": "s3.amazonaws.com",
            "eventName": "ListBuckets",
            "userIdentity": {"arn": "arn:aws:iam::111111111111:user/alice"},
            "responseElements": None,
        },
    ]


def write(path: Path, text: str) -> Path:
    """Write text to ``path`` (creating parents) and return it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def sha256(data: bytes) -> str:
    """Hex SHA-256 of ``data``."""
    return hashlib.sha256(data).hexdigest()


def entry(
    dataset_id: str,
    content: bytes,
    *,
    any_of: list[dict[str, Any]] | None = None,
    **overrides: str | None,
) -> DatasetEntry:
    """Build a manifest entry whose checksum and size match ``content``.

    ``overrides`` may set ``fmt``, ``product``, ``service`` and ``reference_rule``.
    """
    default = [{"all_of": [{"field": "CommandLine", "op": "contains", "values": ["/priv"]}]}]
    return DatasetEntry.model_validate(
        {
            "id": dataset_id,
            "description": "Synthetic test dataset.",
            "source": "splunk/attack_data",
            "path": f"datasets/{dataset_id}.log",
            "sha256": sha256(content),
            "size_bytes": len(content),
            "format": overrides.get("fmt", "xml_wineventlog"),
            "logsource": {
                "product": overrides.get("product", "windows"),
                "service": overrides.get("service", "sysmon"),
            },
            "technique_ids": ["T1033"],
            "behaviour_terms": ["whoami /priv"],
            "license": "Apache-2.0",
            "malicious_filter": {"any_of": any_of or default},
            "reference_rule": overrides.get("reference_rule"),
        }
    )


def manifest_yaml(entries: list[DatasetEntry]) -> str:
    """Serialise entries as a manifest document (JSON is valid YAML)."""
    return json.dumps(
        {
            "version": 1,
            "sources": {
                "splunk/attack_data": {
                    "base_url": "https://media.githubusercontent.com/media/splunk/attack_data",
                    "commit": COMMIT,
                }
            },
            "datasets": [e.model_dump(mode="json") for e in entries],
        }
    )


WHOAMI_RULE = """\
title: Whoami Privilege Discovery (test)
id: 0b9c2d1e-7a3f-4b4c-9c55-1d2e3f4a5b6c
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\\\whoami.exe'
        CommandLine|contains: '/priv'
    condition: selection
level: low
"""

BACKDOOR_KEY_RULE = """\
title: Access Key Created For Another User (test)
id: 6f3e2d1c-0b9a-4c8d-8e7f-a1b2c3d4e5f6
status: test
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventSource: iam.amazonaws.com
        eventName: CreateAccessKey
    filter_same_user:
        userIdentity.arn|fieldref|contains: responseElements.accessKey.userName
    condition: selection and not filter_same_user
level: medium
"""
