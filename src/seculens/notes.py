"""Reviewer notes: recorded commentary attached to matching findings."""

from __future__ import annotations

from typing import Any

KEYS = ("ruleId", "subject", "author", "text")
NOTES_LIMITATION = "Reviewer notes are supplied commentary that SecuLens does not verify."


def _text(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def validate_notes(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Notes file must be an object")
    for key in data:
        if key not in ("schemaVersion", "notes"):
            raise ValueError(f"Notes file has unknown key {key}")
    if data.get("schemaVersion") != "1.0":
        raise ValueError("Notes file schemaVersion must be 1.0")
    if not isinstance(data.get("notes"), list):
        raise ValueError("Notes file notes must be an array")
    for index, entry in enumerate(data["notes"]):
        path = f"notes[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"Notes {path} must be an object")
        for key in entry:
            if key not in KEYS:
                raise ValueError(f"Notes {path} has unknown key {key}")
        for key in ("ruleId", "author", "text"):
            if not _text(entry.get(key)):
                raise ValueError(f"Notes {path}.{key} is required")
        if "subject" in entry and not _text(entry["subject"]):
            raise ValueError(f"Notes {path}.subject must be a non-empty string")
    return data


def _matches(note: dict[str, Any], finding: dict[str, Any]) -> bool:
    return (
        note["ruleId"] == finding["ruleId"] or note["ruleId"] in finding.get("aliases", [])
    ) and ("subject" not in note or note["subject"] == finding["subject"])


def apply_notes(
    findings: list[dict[str, Any]], notes: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Attach every matching note to each finding, in file order, and append a review
    finding for each note that matched nothing."""
    used: set[int] = set()
    result: list[dict[str, Any]] = []
    for finding in findings:
        attached = [i for i, note in enumerate(notes) if _matches(note, finding)]
        if not attached:
            result.append(finding)
            continue
        used.update(attached)
        result.append(
            {
                **finding,
                "notes": [
                    *finding.get("notes", []),
                    *(
                        {
                            "source": f"notes[{i}]",
                            "author": notes[i]["author"],
                            "text": notes[i]["text"],
                        }
                        for i in attached
                    ),
                ],
            }
        )
    for index, note in enumerate(notes):
        if index in used:
            continue
        subject = f" on {note['subject']}" if "subject" in note else ""
        result.append(
            {
                "category": "quality",
                "ruleId": "NOTE-UNMATCHED",
                "subject": f"notes[{index}]",
                "status": "review",
                "summary": "Reviewer note matched no finding",
                "evidence": f"{note['ruleId']}{subject}; by {note['author']}",
                "recommendation": "Remove the note, or correct its ruleId or subject.",
            }
        )
    return result
