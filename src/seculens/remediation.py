"""Remediation: the lowest upgrade that leaves no merged advisory affecting the component."""

from __future__ import annotations

from functools import cmp_to_key
from typing import Any

from .matcher import compare, match_record, same_package


def upgrade_target(component: dict[str, Any], records: list[dict[str, Any]]) -> str | None:
    """Return the lowest ``fixed`` version above the component version that every record
    reports as not affected, or None when the supplied records name no such version."""
    version, ecosystem = component.get("version"), component.get("ecosystem")
    if not version or not ecosystem:
        return None
    candidates: list[str] = []
    for record in records:
        for affected in record["affected"]:
            if not same_package(component, affected["package"]):
                continue
            for version_range in affected.get("ranges", []):
                if version_range["type"] not in ("SEMVER", "ECOSYSTEM"):
                    continue
                for event in version_range["events"]:
                    fixed = event.get("fixed")
                    if isinstance(fixed, str) and (compare(fixed, version, ecosystem) or 0) > 0:
                        candidates.append(fixed)

    def order(left: str, right: str) -> int:
        return (compare(left, right, ecosystem) or 0) or (left > right) - (left < right)

    candidates.sort(key=cmp_to_key(order))
    for candidate in candidates:
        upgraded = {**component, "version": candidate}
        if all(match_record(upgraded, record) == "not-affected" for record in records):
            return candidate
    return None
