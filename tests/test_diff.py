import copy
import json
from pathlib import Path

import pytest

from seculens import diff_findings, diff_reports, validate_document
from seculens.cli import main
from seculens.mcp import MCP_TOOLS, handle_mcp_request

ROOT = Path(__file__).parents[1]
FIXTURE = json.loads((ROOT / "tests/fixtures/diff.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["name"])
def test_shared_diff_cases(case):
    assert diff_findings(case["baseline"], case["current"], case["date"]) == case["expected"]


def test_rejects_invalid_date():
    with pytest.raises(ValueError, match="Diff date"):
        diff_findings([], [], "2026-02-30")


def _reports(tmp_path):
    output = tmp_path / "out"
    args = [
        "scan",
        str(ROOT / "examples/cyclonedx.json"),
        "--db",
        str(ROOT / "examples/database.json"),
    ]
    main([*args, "--output", str(output)])
    current = output / "report.json"
    report = json.loads(current.read_text(encoding="utf-8"))
    assert report["findings"]
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({**report, "findings": []}), encoding="utf-8")
    return baseline, current, report


def test_report_diff_validates_against_schema(tmp_path):
    _, _, report = _reports(tmp_path)
    diff = diff_reports({**report, "findings": []}, report, "9.9.9")
    assert diff["tool"]["version"] == "9.9.9"
    assert diff["summary"]["new"] == len(report["findings"])
    assert validate_document(diff, "diff")["valid"] is True
    assert validate_document({**diff, "summary": {"new": 1}}, "diff")["valid"] is False
    broken = copy.deepcopy(diff)
    del broken["entries"][0]["current"]
    assert validate_document(broken, "diff")["valid"] is False


def test_cli_diff_writes_file_and_fails_on_new(tmp_path, capsys):
    baseline, current, _ = _reports(tmp_path)
    capsys.readouterr()
    output = tmp_path / "diff.json"
    assert main(["diff", str(baseline), str(current), "-o", str(output)]) == 0
    assert "new; 0 resolved" in capsys.readouterr().out
    assert validate_document(json.loads(output.read_text(encoding="utf-8")), "diff")["valid"]
    assert main(["diff", str(baseline), str(current), "--fail-on-new"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["new"] > 0
    assert main(["diff", str(current), str(current), "--fail-on-new"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["new"] == 0


def test_cli_diff_rejects_invalid_report(tmp_path, capsys):
    _, current, _ = _reports(tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schemaVersion": "1.3"}), encoding="utf-8")
    assert main(["diff", str(bad), str(current)]) == 2
    assert "not a valid SecuLens report" in capsys.readouterr().err


def test_mcp_diff(tmp_path):
    baseline, current, report = _reports(tmp_path)
    assert "seculens_diff" in [tool["name"] for tool in MCP_TOOLS]

    def call(arguments):
        return handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "seculens_diff", "arguments": arguments},
            }
        )

    response = call({"baselinePath": str(baseline), "currentPath": str(current)})
    body = json.loads(response["result"]["content"][0]["text"])
    assert body["summary"]["new"] == len(report["findings"])
    bad = call({"baselinePath": str(ROOT / "pyproject.toml"), "currentPath": str(current)})
    assert bad["result"]["isError"] is True
