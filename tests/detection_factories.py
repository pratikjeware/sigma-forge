"""A small timed Sysmon event store for split, scorer and dynamic repair tests.

All events are made up and harmless. Dataset ``whoami`` holds four malicious
``whoami /priv`` runs and two benign processes; dataset ``other`` holds two benign
processes. The two *later* malicious events (the held-out half) carry
:data:`CANARY` in their command line, so a test can prove the repair loop never sees
them.
"""

import sqlite3
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from forge.execute.loader import EventStore
from tests.factories import NS, entry

CANARY = "HELDOUTCANARY"
WHOAMI = "C:\\Windows\\System32\\whoami.exe"
NOTEPAD = "C:\\Windows\\System32\\notepad.exe"


def timed_event(minute: int, image: str, command_line: str, event_id: int = 1) -> str:
    """A Sysmon event at 2026-01-01 10:<minute> UTC."""
    data = {"Image": image, "CommandLine": command_line, "User": "EXAMPLE\\user"}
    items = "".join(f"<Data Name={quoteattr(k)}>{escape(v)}</Data>" for k, v in data.items())
    return (
        f"<Event xmlns='{NS}'><System><Provider Name='Microsoft-Windows-Sysmon'/>"
        f"<EventID>{event_id}</EventID>"
        f"<TimeCreated SystemTime='2026-01-01T10:{minute:02d}:00.1234567Z'/>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        f"<Computer>host.example.test</Computer></System><EventData>{items}</EventData></Event>"
    )


def whoami_lines() -> list[str]:
    """The ``whoami`` dataset, newest first like many exported logs."""
    return [
        timed_event(40, WHOAMI, f"whoami /priv {CANARY}"),
        timed_event(30, WHOAMI, f"whoami.exe /priv /fo csv {CANARY}"),
        timed_event(35, NOTEPAD, "notepad.exe late.txt"),
        timed_event(20, WHOAMI, "whoami /priv"),
        timed_event(10, WHOAMI, "whoami.exe /priv /fo list"),
        timed_event(5, NOTEPAD, "notepad.exe early.txt"),
    ]


def other_lines() -> list[str]:
    """The ``other`` dataset: benign only (no ``/priv``)."""
    return [
        timed_event(1, NOTEPAD, "notepad.exe a.txt"),
        timed_event(50, WHOAMI, "whoami /user"),
    ]


def timed_store(tmp_path: Path) -> EventStore:
    """An in-memory store with both datasets loaded."""
    store = EventStore(sqlite3.connect(":memory:"))
    for dataset_id, lines in (("whoami", whoami_lines()), ("other", other_lines())):
        content = ("\n".join(lines) + "\n").encode()
        path = tmp_path / f"{dataset_id}.log"
        path.write_bytes(content)
        store.load(entry(dataset_id, content), path)
    return store
