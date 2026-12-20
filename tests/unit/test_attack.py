import hashlib
import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx

from forge.attack.catalog import AttackCatalog, AttackDataError, Tactic, Technique, parent_of
from forge.attack.download import PinnedRelease, ensure_bundle
from forge.attack.validate import Rejection, check_technique
from tests.attack_factories import bundle_objects, catalog, write_bundle

# --- catalogue ---------------------------------------------------------------------------


def test_bundle_is_parsed(tmp_path: Path) -> None:
    c = catalog(tmp_path)
    assert c.version == "99.1"
    assert set(c.tactics) == {
        "execution",
        "stealth",
        "defense-impairment",
        "discovery",
        "reconnaissance",
    }
    ps = c.techniques["T1059.001"]
    assert ps.name == "PowerShell"
    assert ps.tactics == ("execution",)
    assert ps.platforms == ("Windows",)
    assert "(Citation" not in ps.description
    assert ps.detection == ("Detects powershell.exe with encoded commands.",)
    assert ps.log_sources == (
        "WinEventLog:Sysmon EventCode=1",
        "WinEventLog:Security EventCode=4688",
    )
    assert ps.parent_id == "T1059"


def test_active_excludes_revoked_and_deprecated(tmp_path: Path) -> None:
    ids = [t.id for t in catalog(tmp_path).active()]
    assert ids == ["T1033", "T1059", "T1059.001", "T1595", "T1685"]


def test_resolve_follows_revoked_by_chains(tmp_path: Path) -> None:
    c = catalog(tmp_path)
    assert c.techniques["T1562.001"].revoked_by == "T1685"
    resolved = c.resolve("T1089")
    assert resolved is not None
    assert resolved.id == "T1685"
    assert c.resolve("T9999") is None
    deprecated = c.resolve("T1000")
    assert deprecated is not None
    assert not deprecated.active


def test_resolve_refuses_cycles() -> None:
    a = Technique("T0001", "A", "", (), (), revoked=True, revoked_by="T0002")
    b = Technique("T0002", "B", "", (), (), revoked=True, revoked_by="T0001")
    c = AttackCatalog(version="x", tactics=[], techniques=[a, b])
    with pytest.raises(AttackDataError, match="chain"):
        c.resolve("T0001")


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Execution", {"execution"}),
        ("execution", {"execution"}),
        ("TA0002", {"execution"}),
        ("defense_impairment", {"defense-impairment"}),
        ("Defense Evasion", {"stealth", "defense-impairment"}),
        ("lateral-movement", set()),
    ],
)
def test_tactic_shortnames(tmp_path: Path, name: str, expected: set[str]) -> None:
    assert catalog(tmp_path).tactic_shortnames(name) == expected


def test_parent_of() -> None:
    assert parent_of("T1059.001") == "T1059"


def test_bundle_errors(tmp_path: Path) -> None:
    with pytest.raises(AttackDataError, match="forge attack download"):
        AttackCatalog.from_bundle(tmp_path / "missing.json", max_bytes=100)
    big = write_bundle(tmp_path / "big.json")
    with pytest.raises(AttackDataError, match="the limit is 10"):
        AttackCatalog.from_bundle(big, max_bytes=10)
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"objects": [{"type": "attack-pattern"}]}), encoding="utf-8")
    with pytest.raises(AttackDataError, match="not a STIX bundle"):
        AttackCatalog.from_bundle(bad, max_bytes=10_000)


def test_bundle_without_collection_is_rejected(tmp_path: Path) -> None:
    objects = [o for o in bundle_objects() if o["type"] != "x-mitre-collection"]
    path = write_bundle(tmp_path / "b.json", objects)
    with pytest.raises(AttackDataError, match="version is unknown"):
        AttackCatalog.from_bundle(path, max_bytes=10**7)


# --- validators --------------------------------------------------------------------------


def test_valid_reference_is_accepted(tmp_path: Path) -> None:
    check = check_technique(catalog(tmp_path), " t1059.001 ", "Execution")
    assert check.accepted
    assert check.technique is not None
    assert check.technique.id == "T1059.001"
    assert check.tactic == "execution"
    assert check.replaced is None


def test_revoked_id_is_replaced_and_legacy_tactic_accepted(tmp_path: Path) -> None:
    check = check_technique(catalog(tmp_path), "T1562.001", "defense-evasion")
    assert check.technique is not None
    assert check.technique.id == "T1685"
    assert check.replaced == "T1562.001"
    assert check.tactic == "defense-impairment"


def test_revoked_id_with_the_old_tactic_reports_the_new_tactic(tmp_path: Path) -> None:
    check = check_technique(catalog(tmp_path), "T1562.001", "stealth")
    assert check.accepted
    assert check.tactic == "defense-impairment"


@pytest.mark.parametrize(
    ("tid", "tactic", "reason"),
    [
        ("T59", "execution", Rejection.MALFORMED_ID),
        ("T1059.1", "execution", Rejection.MALFORMED_ID),
        ("T9999", "execution", Rejection.UNKNOWN_ID),
        ("T1000", "execution", Rejection.DEPRECATED),
        ("T1595", "reconnaissance", Rejection.PRE_COMPROMISE),
    ],
)
def test_rejections(tmp_path: Path, tid: str, tactic: str, reason: Rejection) -> None:
    check = check_technique(catalog(tmp_path), tid, tactic)
    assert not check.accepted
    assert check.rejection is reason


@pytest.mark.parametrize("tactic", ["not-a-tactic", "discovery", ""])
def test_wrong_tactic_of_a_single_tactic_technique_is_corrected(
    tmp_path: Path, tactic: str
) -> None:
    check = check_technique(catalog(tmp_path), "T1059.001", tactic)
    assert check.accepted
    assert check.tactic == "execution"
    assert check.tactic_corrected


@pytest.mark.parametrize(
    ("tactic", "reason"),
    [("not-a-tactic", Rejection.UNKNOWN_TACTIC), ("discovery", Rejection.TACTIC_MISMATCH)],
)
def test_wrong_tactic_of_a_multi_tactic_technique_is_rejected(
    tactic: str, reason: Rejection
) -> None:
    valid = Technique("T1078", "Valid Accounts", "", ("execution", "stealth"), ())
    c = AttackCatalog(
        version="x",
        tactics=[
            Tactic("TA0002", "execution", "Execution"),
            Tactic("TA0005", "stealth", "Stealth"),
            Tactic("TA0007", "discovery", "Discovery"),
        ],
        techniques=[valid],
    )
    assert check_technique(c, "T1078", "Stealth").tactic == "stealth"
    check = check_technique(c, "T1078", tactic)
    assert check.rejection is reason
    assert not check.tactic_corrected


def test_revoked_pointing_to_unknown_is_rejected() -> None:
    gone = Technique("T0001", "Gone", "", ("execution",), (), revoked=True, revoked_by="T0002")
    c = AttackCatalog(
        version="x", tactics=[Tactic("TA0002", "execution", "Execution")], techniques=[gone]
    )
    assert check_technique(c, "T0001", "execution").rejection is Rejection.UNKNOWN_ID


# --- download ----------------------------------------------------------------------------

BODY = b'{"type": "bundle", "objects": []}'
RELEASE = PinnedRelease(
    version="1.0",
    url="https://attack.example.test/b.json",
    sha256=hashlib.sha256(BODY).hexdigest(),
    size=len(BODY),
)


@pytest.fixture
def web() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        yield router


def test_download_verifies_and_is_idempotent(web: respx.MockRouter, tmp_path: Path) -> None:
    route = web.get(RELEASE.url).respond(200, content=BODY)
    target = tmp_path / "attack" / RELEASE.filename
    with httpx.Client() as http:
        assert ensure_bundle(RELEASE, target, http) is True
        assert ensure_bundle(RELEASE, target, http) is False
    assert target.read_bytes() == BODY
    assert route.call_count == 1
    assert RELEASE.filename == "enterprise-attack-1.0.json"


@pytest.mark.parametrize(
    ("content", "status", "message"),
    [
        (b'{"type": "bundle", "objects": [9]}'[:33], 200, "Checksum mismatch"),
        (BODY + b" " * 10, 200, "larger than the expected"),
        (b"", 500, "HTTP 500"),
    ],
)
def test_download_failures_leave_nothing(
    web: respx.MockRouter, tmp_path: Path, content: bytes, status: int, message: str
) -> None:
    web.get(RELEASE.url).respond(status, content=content)
    target = tmp_path / RELEASE.filename
    with httpx.Client() as http, pytest.raises(AttackDataError, match=message):
        ensure_bundle(RELEASE, target, http)
    assert list(tmp_path.iterdir()) == []


def test_download_network_error(web: respx.MockRouter, tmp_path: Path) -> None:
    web.get(RELEASE.url).mock(side_effect=httpx.ConnectError("down"))
    with httpx.Client() as http, pytest.raises(AttackDataError, match="Could not download"):
        ensure_bundle(RELEASE, tmp_path / "b.json", http)
