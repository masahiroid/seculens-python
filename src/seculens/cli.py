"""Native Python CLI. Syft is an optional external SBOM generator."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from .analysis import analyze
from .core import VERSION, scan_sbom, sha256
from .database import fetch_database, validate_database
from .diff import diff_reports, failing_new
from .integrity import (
    COOL_OFF_LIMITATION,
    assess_package_cool_off,
    check_lockfile_integrity,
    parse_cool_off_days,
)
from .mcp import run_mcp_server
from .notes import NOTES_LIMITATION, apply_notes, validate_notes
from .sbom import parse_sbom
from .template import validate_template
from .validation import validate_document
from .waivers import WAIVER_LIMITATION, apply_waivers, unwaived, validate_waivers
from .wizard import wizard
from .word import write_word_report


def _cool_off_days(value: str) -> int:
    try:
        return parse_cool_off_days(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def _json(text: str):
    return json.loads(text)


def _read_report(file: Path) -> dict:
    data = _json(file.read_text(encoding="utf-8"))
    result = validate_document(data, "report")
    if not result["valid"]:
        errors = "; ".join(f"{e['path'] or '/'} {e['message']}" for e in result["errors"])
        raise ValueError(f"{file} is not a valid SecuLens report: {errors}")
    return data


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except KeyboardInterrupt:
        print("\nCancelled / 中止しました。", file=sys.stderr)
        return 130


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="seculens", description="SBOM assessment and evidence-based customer reports"
    )
    parser.add_argument("--version", action="version", version="1.10.0")
    commands = parser.add_subparsers(dest="command", required=True)
    interactive = commands.add_parser("wizard", help="Interactive setup in English or Japanese")
    interactive.add_argument("--lang", choices=("en", "ja"))
    commands.add_parser("mcp", help="Start the SecuLens Model Context Protocol (MCP) stdio server")
    validation = commands.add_parser("validate", help="Validate SBOM or report JSON offline")
    validation.add_argument("file", type=Path)
    validation.add_argument(
        "--kind", choices=("sbom", "report", "waivers", "diff", "notes", "template"), default="sbom"
    )
    compare = commands.add_parser(
        "diff", help="Compare the findings of a baseline report.json with a current report.json"
    )
    compare.add_argument("baseline", type=Path)
    compare.add_argument("current", type=Path)
    compare.add_argument("-o", "--output", type=Path, help="Write the diff JSON to a file")
    compare.add_argument(
        "--fail-on-new",
        action="store_true",
        help="Exit 1 for new affected vulnerabilities, denied licenses or security candidates",
    )
    sbom = commands.add_parser("sbom", help="Generate CycloneDX or SPDX JSON using Syft")
    sbom.add_argument("project", type=Path)
    sbom.add_argument("--format", choices=("cyclonedx", "spdx"), default="cyclonedx")
    sbom.add_argument("--syft", default="syft", help="Syft executable path")
    sbom.add_argument("-o", "--output", required=True, type=Path)
    scan = commands.add_parser("scan", help="Assess a JSON SBOM using OSV candidate records")
    scan.add_argument("sbom", type=Path)
    database = scan.add_mutually_exclusive_group(required=True)
    database.add_argument("--db", type=Path)
    database.add_argument(
        "--fetch-osv", action="store_true", help="Send package names/ecosystems to OSV"
    )
    scan.add_argument("--policy", type=Path)
    scan.add_argument(
        "--waivers",
        type=Path,
        help="Waiver JSON: waived findings stay in the report but do not set the exit code",
    )
    scan.add_argument(
        "--notes",
        type=Path,
        help="Reviewer notes JSON: notes are attached to matching findings",
    )
    scan.add_argument(
        "--template",
        type=Path,
        help="Report template JSON: title, introduction, closing and layout defaults for the Word report",
    )
    scan.add_argument("--source", type=Path, help="Run Python AST review rules")
    scan.add_argument(
        "--cool-off",
        type=_cool_off_days,
        metavar="DAYS",
        help=(
            "Flag npm, PyPI and Packagist releases younger than N days (1-3650); "
            "sends package names/versions to those registries"
        ),
    )
    scan.add_argument("--customer", default="Customer")
    scan.add_argument("--target", help="Human-readable system or project name")
    scan.add_argument("--report-style", choices=("standard", "customer"))
    scan.add_argument("--issuer", help="Report preparer name for the customer cover")
    scan.add_argument("--lang", choices=("en", "ja"))
    scan.add_argument("-o", "--output", type=Path, default=Path("reports"))
    scan.add_argument("--fail-on-findings", action="store_true")
    args = list(sys.argv[1:] if argv is None else argv)
    ui_language = "en"
    if not args:
        args, ui_language = wizard()
        if args is None:
            return 0
    opts = parser.parse_args(args)
    if opts.command == "wizard":
        args, ui_language = wizard(opts.lang)
        if args is None:
            return 0
        opts = parser.parse_args(args)
    if opts.command == "mcp":
        run_mcp_server()
        return 0
    try:
        if opts.command == "validate":
            result = validate_document(json.loads(opts.file.read_text(encoding="utf-8")), opts.kind)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["valid"] else 2
        if opts.command == "diff":
            diff = diff_reports(_read_report(opts.baseline), _read_report(opts.current), VERSION)
            text = json.dumps(diff, ensure_ascii=False, indent=2) + "\n"
            if opts.output:
                opts.output.write_text(text, encoding="utf-8")
                opts.output.chmod(0o600)
                counts = diff["summary"]
                print(
                    f"新規 {counts['new']}件、解消 {counts['resolved']}件、変更 {counts['changed']}件、"
                    f"変更なし {counts['unchanged']}件。差分: {opts.output}"
                    if ui_language == "ja"
                    else f"{counts['new']} new; {counts['resolved']} resolved; "
                    f"{counts['changed']} changed; {counts['unchanged']} unchanged. "
                    f"Diff: {opts.output}"
                )
            else:
                sys.stdout.write(text)
            return 1 if opts.fail_on_new and failing_new(diff) else 0
        if opts.command == "sbom":
            if not opts.project.is_dir():
                raise ValueError("Project must be a directory")
            output_format = "cyclonedx-json" if opts.format == "cyclonedx" else "spdx-json"
            result = subprocess.run(
                [opts.syft, "scan", f"dir:{opts.project.resolve()}", "-o", output_format],
                capture_output=True,
                text=True,
                check=True,
                timeout=300,
                env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
            )
            parse_sbom(_json(result.stdout))
            opts.output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".seculens-", dir=opts.output.parent) as folder:
                temporary = Path(folder) / "sbom.json"
                temporary.write_text(result.stdout, encoding="utf-8")
                temporary.chmod(0o600)
                temporary.replace(opts.output)
            print(
                f"SBOMを保存しました: {opts.output}"
                if ui_language == "ja"
                else f"SBOM written to {opts.output}"
            )
            return 0
        # Read every input before writing output evidence, even when paths overlap.
        template = (
            validate_template(_json(opts.template.read_text(encoding="utf-8")))
            if opts.template
            else {}
        )
        # Explicit command-line options win over the template; the template wins over defaults.
        for option, key, default in (
            ("report_style", "style", "standard"),
            ("lang", "language", "en"),
            ("issuer", "issuer", ""),
        ):
            if getattr(opts, option) is None:
                setattr(opts, option, template.get(key, default))
        input_text = opts.sbom.read_text(encoding="utf-8")
        parsed = parse_sbom(_json(input_text))
        if opts.db:
            database_text = opts.db.read_text(encoding="utf-8")
            records = validate_database(_json(database_text))
        else:
            print(
                "OSVから取得中: パッケージ名とエコシステムをapi.osv.devへ送信します。"
                if ui_language == "ja"
                else "Fetching OSV candidates: package names and ecosystems are sent to api.osv.dev.",
                file=sys.stderr,
            )
            records = fetch_database(parsed["components"])
            database_text = json.dumps({"records": records}, ensure_ascii=False, indent=2) + "\n"
        policy = _json(opts.policy.read_text(encoding="utf-8")) if opts.policy else {}
        waivers = (
            validate_waivers(_json(opts.waivers.read_text(encoding="utf-8")))
            if opts.waivers
            else None
        )
        notes = (
            validate_notes(_json(opts.notes.read_text(encoding="utf-8"))) if opts.notes else None
        )
        report = scan_sbom(
            input_text,
            records,
            customer=opts.customer,
            target=opts.target or opts.sbom.name,
            policy=policy,
            database_source=opts.db.name if opts.db else "OSV API candidate snapshot",
            database_hash=sha256(database_text),
        )
        if opts.source:
            report["findings"].extend(analyze(opts.source))
            report["findings"].extend(check_lockfile_integrity(opts.source, parsed))
            report["sourceAnalysis"] = {"language": "Python", "target": opts.source.resolve().name}
        else:
            report["findings"].extend(check_lockfile_integrity(opts.sbom.parent, parsed))
        if opts.cool_off is not None:
            cool_off = assess_package_cool_off(parsed["components"], min_days=opts.cool_off)
            report["findings"].extend(cool_off["findings"])
            if cool_off["unverified"]:
                report["limitations"].append(COOL_OFF_LIMITATION)
        if waivers is not None:
            report["findings"] = apply_waivers(
                report["findings"], waivers["waivers"], report["createdAt"][:10]
            )
            report["limitations"].append(WAIVER_LIMITATION)
        if notes is not None:
            report["findings"] = apply_notes(report["findings"], notes["notes"])
            report["limitations"].append(NOTES_LIMITATION)
        opts.output.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(prefix=".seculens-", dir=opts.output) as folder:
            temporary = Path(folder)
            (temporary / "sbom.json").write_text(input_text, encoding="utf-8")
            (temporary / "database.json").write_text(database_text, encoding="utf-8")
            (temporary / "report.json").write_text(
                json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
            write_word_report(
                report,
                temporary / "report.docx",
                opts.lang,
                style=opts.report_style,
                issuer=opts.issuer,
                title=template.get("title"),
                introduction=template.get("introduction"),
                closing=template.get("closing"),
                include_components=template.get("includeComponents", True),
            )
            for name in ("sbom.json", "database.json", "report.json", "report.docx"):
                artifact = temporary / name
                artifact.chmod(0o600)
                artifact.replace(opts.output / name)
        print(
            f"構成部品 {len(parsed['components'])}件、指摘 {len(report['findings'])}件。レポート: {opts.output}"
            if ui_language == "ja"
            else f"{len(parsed['components'])} components; {len(report['findings'])} findings. Reports: {opts.output}"
        )
        counted = unwaived(report["findings"])
        if opts.fail_on_findings and any(
            f["status"] in ("affected", "denied") or f["category"] == "security" for f in counted
        ):
            return 1
        return 2 if any(f["status"] == "unassessed" for f in counted) else 0
    except Exception as error:
        print(f"SecuLens: {error}", file=sys.stderr)
        return 2
