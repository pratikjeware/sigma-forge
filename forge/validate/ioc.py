"""The IOC-only lint: warn when a rule matches nothing but hashes and IP addresses.

Indicators of compromise change with every campaign, so a rule made only of them stops
firing as soon as the attacker rebuilds a binary or moves infrastructure; the README
asks for behaviour-based rules unless a TTP is IOC-only. The lint is a warning, not an
error: it is reported with the rule but does not send it back for repair.
"""

import ipaddress
import re
from typing import Final

from sigma.rule import SigmaRule

from forge.validate.findings import Finding, warning
from forge.validate.rule_items import detection_items

_HASH: Final = re.compile(
    r"^(?:(?:md5|sha1|sha256|imphash)=)?(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.I
)


def is_ioc(value: str) -> bool:
    r"""Whether a value is a file hash, an IP address or an IP network.

    Example:
        >>> is_ioc("10.0.0.0/8"), is_ioc("SHA256=" + "a" * 64), is_ioc("\\whoami.exe")
        (True, True, False)
    """
    text = value.strip("*")
    if _HASH.match(text):
        return True
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def check_ioc_only(rule: SigmaRule) -> list[Finding]:
    """Warn if every value in the rule's selections is an indicator.

    Returns:
        One ``ioc.only`` warning, or nothing.
    """
    values = [str(v) for item in detection_items(rule) for v in item.value]
    if values and all(is_ioc(v) for v in values):
        msg = (
            "The rule matches only hashes or IP addresses (indicators that change with every "
            "campaign); detect the behaviour instead unless the TTP is indicator-only."
        )
        return [warning("ioc.only", msg)]
    return []
