from forge.ingest.sections import DEFENDER_GUIDANCE, behaviour_text, remove_sections

REPORT = "\n\n".join(
    [
        "# Advisory",
        "## **Summary**",
        "Actors ran whoami.",
        "## Indicators of Compromise (IOCs)",
        "| hash | 0123 |",
        "## MITRE ATT&CK Tactics and Techniques",
        "| Discovery | T1033 |",
        "MITIGATIONS",
        "Restrict PowerShell.",
        "VALIDATE SECURITY CONTROLS",
        "Test your controls.",
        "### Appendix: Commands",
        "whoami /all",
        "### APPENDIX B \u2013 IOCS",
        "1.2.3.4",
    ]
)


def test_behaviour_text_keeps_behaviour_and_attack_tables() -> None:
    kept = behaviour_text(REPORT)
    assert "Actors ran whoami." in kept
    assert "| Discovery | T1033 |" in kept
    assert "whoami /all" in kept
    for gone in ("0123", "Restrict PowerShell", "Test your controls", "1.2.3.4"):
        assert gone not in kept


def test_remove_sections_with_no_headings_returns_text() -> None:
    assert remove_sections("  just text  ", DEFENDER_GUIDANCE) == "just text"


def test_long_or_inline_mentions_are_not_headings() -> None:
    sentence = "Mitigations are discussed later in a long sentence that is not a heading."
    text = f"Intro.\n\n{sentence}\n\nKept."
    assert behaviour_text(text) == text
