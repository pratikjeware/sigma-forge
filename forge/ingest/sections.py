"""Find report sections by their headings and drop the ones that describe no attacker behaviour.

Threat advisories share a common outline: summary, technical details, indicators of
compromise, an ATT&CK table, then defender guidance (detection, mitigations, validation)
and boilerplate (resources, disclaimer, version history). Only the first parts describe
what the attacker did; extracting TTPs from mitigation advice ("enforce MFA", "restrict
PowerShell") produces false positives, and IOC tables only cost model time.

A *heading* is a whole line of at most 120 characters that names a known section,
optionally wrapped in Markdown markers (``## **Mitigations**``) or written as a bare line
(``MITIGATIONS`` in PDF text), optionally prefixed with ``Appendix:``. A section runs from
its heading to the next known heading. Unknown headings do not end a section, so the
lists below include the common content sections too.
"""

import re
from collections.abc import Iterable
from typing import Final

_PREFIX: Final = r"(?im)^(?=[^\n]{1,120}$)[#*_\s]*(?:appendix\s*[a-z]?\s*[:\-\u2013]\s*)?"
_SUFFIX: Final = r"[*_\s:]*$"

ATTACK_TABLES: Final = (r"mitre att&ck[^\n]*",)
INDICATORS: Final = (r"indicators of compromise[^\n]*", r"iocs?")
DEFENDER_GUIDANCE: Final = (
    r"detection(?: methods)?",
    r"containment and remediation",
    r"incident response",
    r"mitigations",
    r"validate security controls",
)
BOILERPLATE: Final = (
    r"resources",
    r"reporting",
    r"disclaimer",
    r"acknowledg(?:e)?ments",
    r"version history",
    r"revisions",
    r"references",
    r"notes",
)
CONTENT: Final = (
    r"summary",
    r"overview",
    r"technical details",
    r"threat overview",
    r"victim types",
    r"appendix[^\n]*",
)
NON_BEHAVIOUR: Final = INDICATORS + DEFENDER_GUIDANCE + BOILERPLATE
_ALL: Final = ATTACK_TABLES + NON_BEHAVIOUR + CONTENT


def _heading_pattern(names: Iterable[str]) -> re.Pattern[str]:
    return re.compile(_PREFIX + rf"(?:{'|'.join(names)})" + _SUFFIX)


_BOUNDARY: Final = _heading_pattern(_ALL)


def remove_sections(text: str, names: Iterable[str]) -> str:
    r"""Drop every section whose heading matches one of ``names`` (regular expressions).

    Example:
        >>> remove_sections("# R\n\nDid X.\n\n## Mitigations\n\nPatch.", DEFENDER_GUIDANCE)
        '# R\n\nDid X.'
    """
    removed = _heading_pattern(tuple(names))
    kept: list[str] = []
    position = 0
    removing = False
    for heading in _BOUNDARY.finditer(text):
        if not removing:
            kept.append(text[position : heading.start()])
        position = heading.start()
        removing = bool(removed.fullmatch(heading.group()))
    if not removing:
        kept.append(text[position:])
    return "".join(kept).strip()


def behaviour_text(text: str) -> str:
    """Keep the parts of a report that describe attacker behaviour.

    Removes indicator listings, defender guidance and boilerplate sections; keeps
    everything else, including any ATT&CK tables the authors published.
    """
    return remove_sections(text, NON_BEHAVIOUR)
