"""Synthetic ATT&CK data and documents for tests (authored here; not copied from MITRE).

The mini bundle mirrors the shape of the real v19 STIX bundle: techniques with
``kill_chain_phases``, a revoked technique with a ``revoked-by`` chain, a deprecated one,
a detection strategy linked by ``detects`` with one analytic, and the collection object
that carries the version.
"""

import json
from pathlib import Path
from typing import Any

from forge.attack.catalog import AttackCatalog, Tactic, Technique

MARKING = "marking-definition--00000000-0000-4000-8000-000000000000"


def _ref(external_id: str) -> list[dict[str, str]]:
    return [{"source_name": "mitre-attack", "external_id": external_id}]


def _pattern(stix_id: str, tid: str, name: str, tactics: list[str], **extra: Any) -> dict[str, Any]:
    return {
        "type": "attack-pattern",
        "id": stix_id,
        "name": name,
        "description": f"{name} description.(Citation: Example 2020) More text.",
        "external_references": _ref(tid),
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics
        ],
        "x_mitre_platforms": ["Windows"],
        **extra,
    }


def _rel(kind: str, source: str, target: str, n: int) -> dict[str, str]:
    return {
        "type": "relationship",
        "id": f"relationship--{n:08d}-0000-4000-8000-000000000000",
        "relationship_type": kind,
        "source_ref": source,
        "target_ref": target,
    }


def bundle_objects() -> list[dict[str, Any]]:
    """Objects of the synthetic bundle."""
    tactics = [
        ("TA0002", "execution", "Execution"),
        ("TA0005", "stealth", "Stealth"),
        ("TA0112", "defense-impairment", "Defense Impairment"),
        ("TA0007", "discovery", "Discovery"),
        ("TA0043", "reconnaissance", "Reconnaissance"),
    ]
    objects: list[dict[str, Any]] = [
        {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "99.1"},
        {"type": "identity", "id": "identity--1", "name": "Test"},
    ]
    objects += [
        {
            "type": "x-mitre-tactic",
            "id": f"x-mitre-tactic--{short}",
            "name": name,
            "external_references": _ref(tid),
            "x_mitre_shortname": short,
        }
        for tid, short, name in tactics
    ]
    objects += [
        _pattern("attack-pattern--a", "T1059", "Command and Scripting Interpreter", ["execution"]),
        _pattern("attack-pattern--b", "T1059.001", "PowerShell", ["execution"]),
        _pattern("attack-pattern--c", "T1033", "System Owner/User Discovery", ["discovery"]),
        _pattern("attack-pattern--d", "T1685", "Disable or Modify Tools", ["defense-impairment"]),
        _pattern(
            "attack-pattern--e", "T1562.001", "Disable or Modify Tools", ["stealth"], revoked=True
        ),
        _pattern(
            "attack-pattern--f", "T1089", "Disabling Security Tools", ["stealth"], revoked=True
        ),
        _pattern(
            "attack-pattern--g", "T1000", "Old Technique", ["execution"], x_mitre_deprecated=True
        ),
        _pattern("attack-pattern--h", "T1595", "Active Scanning", ["reconnaissance"]),
        {
            "type": "x-mitre-detection-strategy",
            "id": "x-mitre-detection-strategy--1",
            "name": "Detect PowerShell",
            "x_mitre_analytic_refs": ["x-mitre-analytic--1", "x-mitre-analytic--missing"],
        },
        {
            "type": "x-mitre-analytic",
            "id": "x-mitre-analytic--1",
            "name": "Analytic 1",
            "description": "Detects powershell.exe with encoded commands.",
            "x_mitre_log_source_references": [
                {
                    "x_mitre_data_component_ref": "x",
                    "name": "WinEventLog:Sysmon",
                    "channel": "EventCode=1",
                },
                {
                    "x_mitre_data_component_ref": "y",
                    "name": "WinEventLog:Security",
                    "channel": "EventCode=4688",
                },
            ],
        },
        _rel("revoked-by", "attack-pattern--f", "attack-pattern--e", 1),
        _rel("revoked-by", "attack-pattern--e", "attack-pattern--d", 2),
        _rel("detects", "x-mitre-detection-strategy--1", "attack-pattern--b", 3),
        _rel("subtechnique-of", "attack-pattern--b", "attack-pattern--a", 4),
        _rel("uses", "attack-pattern--missing", "attack-pattern--a", 5),
    ]
    return objects


def write_bundle(path: Path, objects: list[dict[str, Any]] | None = None) -> Path:
    """Write the synthetic bundle (or ``objects``) as a STIX bundle file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"type": "bundle", "id": "bundle--1", "objects": objects or bundle_objects()}
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def catalog(tmp_path: Path) -> AttackCatalog:
    """Parse the synthetic bundle."""
    return AttackCatalog.from_bundle(write_bundle(tmp_path / "bundle.json"), max_bytes=10**7)


def small_catalog() -> AttackCatalog:
    """A two-technique catalogue built directly, for tests that need no bundle."""
    return AttackCatalog(
        version="t",
        tactics=[
            Tactic("TA0002", "execution", "Execution"),
            Tactic("TA0007", "discovery", "Discovery"),
        ],
        techniques=[
            Technique(
                "T1059.001",
                "PowerShell",
                "Adversaries may abuse PowerShell.",
                ("execution",),
                ("Windows",),
            ),
            Technique(
                "T1033", "System Owner/User Discovery", "Who am I.", ("discovery",), ("Windows",)
            ),
        ],
    )


def minimal_pdf(text: str) -> bytes:
    """Build a one-page PDF that shows ``text`` in Helvetica (ASCII, no parentheses)."""
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return bytes(out)
