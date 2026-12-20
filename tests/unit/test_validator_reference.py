"""The validator reference page documents every finding code the chain can emit."""

import re
from pathlib import Path

from forge.validate.schema import EXCLUDED_VALIDATORS, _installed_validators

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs" / "reference" / "validators.md"
SOURCES = [
    *sorted((ROOT / "forge" / "validate").glob("*.py")),
    ROOT / "forge/generate/generator.py",
]
_CODE = re.compile(r"""(?:error|warning)\(\s*["']([a-z]+\.[a-z-]+)["']""")


def _codes_in_source() -> set[str]:
    return {m for path in SOURCES for m in _CODE.findall(path.read_text(encoding="utf-8"))}


def test_source_scan_finds_the_codes() -> None:
    # Guards the regex itself: an empty scan would make the next test pass vacuously.
    codes = _codes_in_source()
    assert {"sigma.parse", "fields.unknown", "tags.revoked", "ioc.only"} <= codes


def test_every_finding_code_is_documented() -> None:
    page = PAGE.read_text(encoding="utf-8")
    missing = sorted(c for c in _codes_in_source() if f"`{c}`" not in page)
    assert missing == []


def test_page_lists_exactly_the_pysigma_validators_that_run() -> None:
    page = PAGE.read_text(encoding="utf-8")
    running = set(_installed_validators()) - EXCLUDED_VALIDATORS
    section = page.split("validators that run are", 1)[1].split("Each one is documented", 1)[0]
    listed = set(re.findall(r"`([a-z_0-9]+)`", section)) - EXCLUDED_VALIDATORS
    assert listed == running
