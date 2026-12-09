import json
from pathlib import Path

import pytest

from seculens import (
    apply_notes,
    upgrade_target,
    validate_document,
    validate_notes,
    validate_template,
)
from seculens.cli import main
from seculens.mcp import handle_mcp_request

ROOT = Path(__file__).parents[1]


def _load(name):
    return json.loads((ROOT / "tests/fixtures" / name).read_text(encoding="utf-8"))


REMEDIATION = _load("remediation.json")
NOTES = _load("notes.json")
TEMPLATES = _load("template.json")


@pytest.mark.parametrize("case", REMEDIATION["cases"], ids=lambda c: c["name"])
def test_remediation_cases(case):
    assert upgrade_target(case["component"], case["records"]) == case["expected"]


def test_remediation_without_version_has_no_target():
    case = REMEDIATION["cases"][0]
    component = {k: v for k, v in case["component"].items() if k != "version"}
    assert upgrade_target(component, case["records"]) is None


@pytest.mark.parametrize("case", NOTES["cases"], ids=lambda c: c["name"])
def test_notes_cases(case):
    assert apply_notes(case["findings"], case["notes"]) == case["expected"]


@pytest.mark.parametrize(
    ("kind", "fixture", "check"),
    [("notes", NOTES, validate_notes), ("template", TEMPLATES, validate_template)],
)
def test_valid_and_invalid_files(kind, fixture, check):
    for data in fixture["valid"]:
        assert check(data) == data
        assert validate_document(data, kind)["valid"] is True
    for data in fixture["invalid"]:
        with pytest.raises(ValueError, match="Notes|Template"):
            check(data)
        assert validate_document(data, kind)["valid"] is False, data


def test_cli_notes_and_template(tmp_path):
    notes = tmp_path / "notes.json"
    notes.write_text(
        json.dumps(
            {
                "schemaVersion": "1.0",
                "notes": [
                    {"ruleId": "SECULENS-DEMO-001", "author": "Alice", "text": "Fix planned"},
                    {"ruleId": "NO-SUCH-RULE", "author": "Bob", "text": "Stale"},
                ],
            }
        )
    )
    template = tmp_path / "template.json"
    template.write_text(
        json.dumps(
            {
                "schemaVersion": "1.0",
                "title": "Quarterly Supplier Review",
                "closing": "Contact the security desk with questions.",
                "style": "customer",
                "language": "ja",
                "includeComponents": False,
            }
        )
    )
    out = tmp_path / "out"
    args = [
        "scan",
        str(ROOT / "examples/spdx.json"),
        "--db",
        str(ROOT / "examples/database.json"),
        "--notes",
        str(notes),
        "--template",
        str(template),
        "--lang",
        "en",
        "-o",
        str(out),
    ]
    main(args)
    report = json.loads((out / "report.json").read_text())
    assert report["schemaVersion"] == "1.4"
    assert validate_document(report, "report")["valid"] is True
    finding = next(f for f in report["findings"] if f["ruleId"] == "SECULENS-DEMO-001")
    assert finding["notes"] == [{"source": "notes[0]", "author": "Alice", "text": "Fix planned"}]
    assert any(f["ruleId"] == "NOTE-UNMATCHED" for f in report["findings"])
    assert finding["remediation"] == {"upgradeTo": "4.17.21"}
    assert finding["recommendation"].startswith("Upgrade to 4.17.21 or later")
    assert (
        "Reviewer notes are supplied commentary that SecuLens does not verify."
        in report["limitations"]
    )
    from docx import Document

    text = [p.text for p in Document(out / "report.docx").paragraphs]
    assert "Quarterly Supplier Review" in text
    assert text[-1] == "Contact the security desk with questions."
    assert "Reviewer note Alice: Fix planned" in text
    assert "4 Evidence and Limitations" in text
    assert "4 Component Assessment Coverage" not in text
    older = {**report, "schemaVersion": "1.3"}
    assert validate_document(older, "report")["valid"] is False


def test_cli_rejects_invalid_template(tmp_path, capsys):
    template = tmp_path / "template.json"
    template.write_text(json.dumps({"schemaVersion": "1.0", "style": "x"}))
    args = [
        "scan",
        str(ROOT / "examples/spdx.json"),
        "--db",
        str(ROOT / "examples/database.json"),
        "--template",
        str(template),
        "-o",
        str(tmp_path / "out"),
    ]
    assert main(args) == 2
    assert "Template style" in capsys.readouterr().err


def test_mcp_scan_attaches_notes_and_rejects_invalid_notes():
    def call(extra):
        return handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "seculens_scan",
                    "arguments": {
                        "sbomPath": str(ROOT / "examples/spdx.json"),
                        "dbPath": str(ROOT / "examples/database.json"),
                        **extra,
                    },
                },
            }
        )

    response = call(
        {
            "notes": {
                "schemaVersion": "1.0",
                "notes": [{"ruleId": "SECULENS-DEMO-001", "author": "A", "text": "T"}],
            }
        }
    )
    body = json.loads(response["result"]["content"][0]["text"])
    finding = next(f for f in body["findings"] if f["ruleId"] == "SECULENS-DEMO-001")
    assert finding["notes"][0]["source"] == "notes[0]"
    assert call({"notes": {"notes": []}})["result"]["isError"] is True
