"""Walk the detection items of a parsed Sigma rule (shared by the field and IOC checks)."""

from collections.abc import Iterator

from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule


def detection_items(rule: SigmaRule) -> Iterator[SigmaDetectionItem]:
    r"""Yield every field or keyword item of every selection, depth first.

    Example:
        >>> rule = SigmaRule.from_yaml(
        ...     "title: t\nlogsource: {product: windows}\n"
        ...     "detection: {sel: {Image|endswith: a.exe}, condition: sel}"
        ... )
        >>> [i.field for i in detection_items(rule)]
        ['Image']
    """
    for detection in rule.detection.detections.values():
        yield from _walk(detection)


def _walk(detection: SigmaDetection) -> Iterator[SigmaDetectionItem]:
    for item in detection.detection_items:
        if isinstance(item, SigmaDetection):
            yield from _walk(item)
        else:
            yield item
