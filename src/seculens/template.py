"""Report templates: customer wording and layout choices for the Word report."""

from __future__ import annotations

from typing import Any

TEXT = ("title", "introduction", "closing", "issuer")


def validate_template(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Template must be an object")
    for key in data:
        if key not in ("schemaVersion", *TEXT, "style", "language", "includeComponents"):
            raise ValueError(f"Template has unknown key {key}")
    if data.get("schemaVersion") != "1.0":
        raise ValueError("Template schemaVersion must be 1.0")
    for key in TEXT:
        if key in data and (not isinstance(data[key], str) or data[key].strip() == ""):
            raise ValueError(f"Template {key} must be a non-empty string")
    if "style" in data and data["style"] not in ("standard", "customer"):
        raise ValueError("Template style must be standard or customer")
    if "language" in data and data["language"] not in ("en", "ja"):
        raise ValueError("Template language must be en or ja")
    if "includeComponents" in data and not isinstance(data["includeComponents"], bool):
        raise ValueError("Template includeComponents must be a boolean")
    return data
