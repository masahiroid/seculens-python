"""Baseline diffs: compare the findings of two SecuLens reports."""

from __future__ import annotations

from typing import Any

from .waivers import is_calendar_date

FAILING_STATUSES = ("affected", "denied")


def _key(finding: dict[str, Any]) -> tuple[Any, ...]:
    return (finding["category"], finding["ruleId"], finding["subject"], finding.get("file"))


def _key_fields(finding: dict[str, Any]) -> dict[str, Any]:
    fields = {
        "category": finding["category"],
        "ruleId": finding["ruleId"],
        "subject": finding["subject"],
    }
    if "file" in finding:
        fields["file"] = finding["file"]
    return fields


def _level(finding: dict[str, Any], field: str) -> Any:
    return (finding.get(field) or {}).get("level")


def _waiver_text(waiver: dict[str, Any] | None) -> tuple[Any, ...] | None:
    if waiver is None:
        return None
    return (waiver["source"], waiver["justification"], waiver["approvedBy"], waiver["expires"])


def diff_findings(
    baseline: list[dict[str, Any]], current: list[dict[str, Any]], date: str
) -> dict[str, Any]:
    """Pair findings by category, ruleId, subject and file (line numbers are ignored), in
    order. A current finding without a waiver carries its baseline waiver while that waiver
    is still active on ``date``. Entries follow the current report, then resolved findings."""
    if not is_calendar_date(date):
        raise ValueError("Diff date must be YYYY-MM-DD")
    used: set[int] = set()
    summary = {"new": 0, "resolved": 0, "changed": 0, "unchanged": 0}
    entries: list[dict[str, Any]] = []
    for finding in current:
        index = next(
            (
                i
                for i, before in enumerate(baseline)
                if i not in used and _key(before) == _key(finding)
            ),
            None,
        )
        if index is None:
            summary["new"] += 1
            entries.append(
                {"change": "new", "key": _key_fields(finding), "changes": [], "current": finding}
            )
            continue
        used.add(index)
        before = baseline[index]
        carried = None
        if "waiver" not in finding and "waiver" in before and before["waiver"]["expires"] >= date:
            carried = before["waiver"]
        changes = []
        if before["status"] != finding["status"]:
            changes.append("status")
        for field in ("severity", "priority"):
            if _level(before, field) != _level(finding, field):
                changes.append(field)
        if _waiver_text(before.get("waiver")) != _waiver_text(finding.get("waiver") or carried):
            changes.append("waiver")
        change = "changed" if changes else "unchanged"
        summary[change] += 1
        entry = {
            "change": change,
            "key": _key_fields(finding),
            "changes": changes,
            "baseline": before,
            "current": finding,
        }
        if carried is not None:
            entry["carriedWaiver"] = carried
        entries.append(entry)
    for i, finding in enumerate(baseline):
        if i in used:
            continue
        summary["resolved"] += 1
        entries.append(
            {"change": "resolved", "key": _key_fields(finding), "changes": [], "baseline": finding}
        )
    return {"summary": summary, "entries": entries}


def _side(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "createdAt": report["createdAt"],
        "target": report["target"],
        "sbomSha256": report["sbomSha256"],
        "toolVersion": report["tool"]["version"],
        "schemaVersion": report["schemaVersion"],
    }


def diff_reports(baseline: dict[str, Any], current: dict[str, Any], version: str) -> dict[str, Any]:
    """Diff two validated reports, evaluating carried waivers on the current report's date."""
    return {
        "schemaVersion": "1.0",
        "tool": {"name": "SecuLens", "version": version},
        "baseline": _side(baseline),
        "current": _side(current),
        **diff_findings(baseline["findings"], current["findings"], current["createdAt"][:10]),
    }


def failing_new(diff: dict[str, Any]) -> list[dict[str, Any]]:
    """New findings that would fail ``scan --fail-on-findings``."""
    return [
        entry
        for entry in diff["entries"]
        if entry["change"] == "new"
        and "waiver" not in entry["current"]
        and (
            entry["current"]["status"] in FAILING_STATUSES
            or entry["current"]["category"] == "security"
        )
    ]
