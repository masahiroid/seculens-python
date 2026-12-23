"""SecuLens Python implementation; no JavaScript runtime dependency."""

from .analysis import analyze, check_lifecycle_scripts
from .core import scan_sbom, sha256
from .cvss4 import cvss4_score
from .database import fetch_database, validate_database
from .diff import diff_findings, diff_reports, failing_new
from .integrity import (
    COOL_OFF_LIMITATION,
    assess_package_cool_off,
    check_lockfile_integrity,
    check_package_cool_off,
    cool_off_findings,
    cool_off_unverified,
    expand_packagist_versions,
    fetch_release_dates,
    parse_cool_off_days,
)
from .licenses import evaluate_license
from .matcher import match_record
from .mcp import MCP_TOOLS, handle_mcp_request, run_mcp_server
from .notes import apply_notes, validate_notes
from .priority import component_priority, validate_context
from .remediation import upgrade_target
from .sbom import compute_dependency_depths, parse_sbom
from .template import validate_template
from .validation import validate_document
from .waivers import apply_waivers, is_calendar_date, unwaived, validate_waivers
from .word import write_word_report

__version__ = "1.10.0"
__all__ = [
    "scan_sbom",
    "validate_document",
    "sha256",
    "parse_sbom",
    "compute_dependency_depths",
    "match_record",
    "evaluate_license",
    "cvss4_score",
    "component_priority",
    "validate_context",
    "apply_waivers",
    "diff_findings",
    "diff_reports",
    "failing_new",
    "validate_waivers",
    "apply_notes",
    "validate_notes",
    "validate_template",
    "upgrade_target",
    "unwaived",
    "is_calendar_date",
    "fetch_database",
    "validate_database",
    "analyze",
    "check_lifecycle_scripts",
    "check_lockfile_integrity",
    "COOL_OFF_LIMITATION",
    "assess_package_cool_off",
    "check_package_cool_off",
    "cool_off_unverified",
    "cool_off_findings",
    "expand_packagist_versions",
    "fetch_release_dates",
    "parse_cool_off_days",
    "MCP_TOOLS",
    "handle_mcp_request",
    "run_mcp_server",
    "__version__",
    "write_word_report",
]
