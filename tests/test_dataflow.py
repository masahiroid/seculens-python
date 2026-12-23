import json
from pathlib import Path

import pytest

from seculens.analysis import analyze

ROOT = Path(__file__).parents[1]
FIXTURE = json.loads((ROOT / "tests/fixtures/dataflow.json").read_text(encoding="utf-8"))
CASES = [c for c in FIXTURE["cases"] if c["language"] == "python"]


def _taint(findings):
    flows = [f for f in findings if f["ruleId"].startswith("PY-TAINT-")]
    return [
        {"rule": f["ruleId"][3:], "line": f["line"], "evidence": f["evidence"]}
        for f in sorted(flows, key=lambda f: f["line"])
    ]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_shared_dataflow_cases(tmp_path, case):
    (tmp_path / case["file"]).write_text(case["code"], encoding="utf-8")
    findings = analyze(tmp_path)
    assert _taint(findings) == case["expected"]
    for finding in findings:
        if finding["ruleId"].startswith("PY-TAINT-"):
            assert finding["category"] == "security"
            assert finding["status"] == "review"


def test_no_flow_without_source_through_sanitizer_or_across_functions(tmp_path):
    (tmp_path / "safe.py").write_text(
        "import os\nimport html\nfrom flask import request, render_template_string\n"
        "def a(value):\n    os.system(value)\n"
        "def b():\n    v = request.args['v']\n    return lambda: os.system(v)\n"
        "def c():\n    render_template_string(html.escape(request.form['t']))\n",
        encoding="utf-8",
    )
    assert _taint(analyze(tmp_path)) == []


def test_augmented_assignment_and_tuple_targets(tmp_path):
    (tmp_path / "concat.py").write_text(
        "import subprocess\nimport sys\ndef f():\n    a, b = sys.argv[1], 'x'\n"
        "    c = 'ls '\n    c += a\n    subprocess.check_output(c)\n",
        encoding="utf-8",
    )
    assert _taint(analyze(tmp_path)) == [
        {
            "rule": "TAINT-COMMAND",
            "line": 7,
            "evidence": "source sys.argv (line 4) -> sink subprocess.check_output (line 7)",
        }
    ]
