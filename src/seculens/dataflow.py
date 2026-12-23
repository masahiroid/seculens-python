"""Intraprocedural taint tracking for Python syntax trees.

User input assigned to local variables is followed, in source order, to dangerous
calls within the same function (or the module's top level). Nested functions and
lambdas are separate scopes. There is no interprocedural or type-based resolution.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterable
from typing import Any

TAINT_SUMMARIES = {
    "CODE": "Untrusted input reaches dynamic code execution",
    "COMMAND": "Untrusted input reaches command execution",
    "SQL": "Untrusted input reaches a query string",
    "HTML": "Untrusted input reaches HTML output",
    "PATH": "Untrusted input reaches a file path",
    "DESERIALIZATION": "Untrusted input reaches deserialization",
}
TAINT_RECOMMENDATION = (
    "Validate, escape or parameterize the input before this call, "
    "or confirm the value cannot be controlled by a user."
)

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_REQUEST_FIELDS = {
    "args",
    "form",
    "values",
    "json",
    "data",
    "cookies",
    "headers",
    "files",
    "GET",
    "POST",
    "body",
    "query_params",
}
_SANITIZERS = {
    "int",
    "float",
    "bool",
    "shlex.quote",
    "html.escape",
    "markupsafe.escape",
    "os.path.basename",
    "urllib.parse.quote",
    "urllib.parse.quote_plus",
    "werkzeug.utils.secure_filename",
}
_CODE = {"eval", "exec", "builtins.eval", "builtins.exec"}
_COMMAND = {"os.system", "os.popen"} | {
    f"subprocess.{m}" for m in ("run", "Popen", "call", "check_call", "check_output")
}
_DESERIALIZATION = {"pickle.loads", "pickle.load", "marshal.loads", "yaml.unsafe_load"}
_PATH = {
    "open",
    "builtins.open",
    "io.open",
    "os.remove",
    "os.unlink",
    "os.listdir",
    "shutil.rmtree",
    "flask.send_file",
}
_HTML = {
    "flask.render_template_string",
    "markupsafe.Markup",
    "django.utils.safestring.mark_safe",
}
_SQL_METHODS = {"execute", "executemany", "executescript", "raw"}

Origin = tuple[str, int]


def dataflow_findings(
    tree: ast.Module,
    source: str,
    relative: str,
    qualified: Callable[[ast.AST], str],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def source_label(node: ast.AST) -> str | None:
        if isinstance(node, ast.Attribute):
            name = qualified(node)
            for prefix in ("request.", "flask.request."):
                field = name[len(prefix) :] if name.startswith(prefix) else ""
                if field in _REQUEST_FIELDS:
                    return f"request.{field}"
            if name == "sys.argv":
                return "sys.argv"
        if isinstance(node, ast.Call) and qualified(node.func) in ("input", "builtins.input"):
            return "input"
        return None

    def sink_of(node: ast.AST) -> tuple[str, str, list[ast.AST]] | None:
        if not isinstance(node, ast.Call):
            return None
        name = qualified(node.func)
        label = ast.get_source_segment(source, node.func) or name
        every: list[ast.AST] = [*node.args, *(k.value for k in node.keywords)]
        first: list[ast.AST] = list(node.args[:1])
        if name in _CODE:
            return "CODE", label, every
        if name in _COMMAND:
            return "COMMAND", label, every
        if name in _DESERIALIZATION:
            return "DESERIALIZATION", label, first
        if name in _PATH:
            return "PATH", label, first
        if name in _HTML:
            return "HTML", label, every
        if isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_METHODS:
            return "SQL", label, first
        return None

    def scan(nodes: Iterable[ast.AST]) -> None:
        tainted: dict[str, Origin] = {}

        def taint_of(expr: ast.AST) -> Origin | None:
            best: tuple[tuple[int, int], Origin] | None = None

            def consider(node: ast.AST, origin: Origin) -> None:
                nonlocal best
                pos = (node.lineno, node.col_offset)  # type: ignore[attr-defined]
                if best is None or pos < best[0]:
                    best = (pos, origin)

            def visit(node: ast.AST) -> None:
                if isinstance(node, _FUNCTIONS):
                    return
                if isinstance(node, ast.Call) and qualified(node.func) in _SANITIZERS:
                    return
                label = source_label(node)
                if label:
                    consider(node, (label, node.lineno))  # type: ignore[attr-defined]
                    return
                if isinstance(node, ast.Name):
                    if node.id in tainted:
                        consider(node, tainted[node.id])
                    return
                for child in ast.iter_child_nodes(node):
                    visit(child)

            visit(expr)
            return best[1] if best else None

        def bind(target: ast.AST, origin: Origin | None) -> None:
            if isinstance(target, ast.Name):
                if origin:
                    tainted[target.id] = origin
                else:
                    tainted.pop(target.id, None)
            elif isinstance(target, (ast.Tuple, ast.List)):
                for element in target.elts:
                    bind(element, origin)
            elif isinstance(target, ast.Starred):
                bind(target.value, origin)

        def walk(node: ast.AST) -> None:
            if isinstance(node, _FUNCTIONS):
                return
            sink = sink_of(node)
            if sink:
                kind, label, args = sink
                origin = next((o for o in map(taint_of, args) if o), None)
                if origin:
                    line = node.lineno  # type: ignore[attr-defined]
                    findings.append(
                        {
                            "category": "security",
                            "ruleId": f"PY-TAINT-{kind}",
                            "subject": relative,
                            "status": "review",
                            "summary": TAINT_SUMMARIES[kind],
                            "evidence": f"source {origin[0]} (line {origin[1]}) "
                            f"-> sink {label} (line {line})",
                            "recommendation": TAINT_RECOMMENDATION,
                            "file": relative,
                            "line": line,
                        }
                    )
            if isinstance(node, (ast.For, ast.AsyncFor)):
                bind(node.target, taint_of(node.iter))
            for child in ast.iter_child_nodes(node):
                walk(child)
            if isinstance(node, ast.Assign):
                origin = taint_of(node.value)
                for target in node.targets:
                    bind(target, origin)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                bind(node.target, taint_of(node.value))
            elif isinstance(node, ast.AugAssign):
                origin = taint_of(node.value)
                if origin:
                    bind(node.target, origin)

        for node in nodes:
            walk(node)

    scan(tree.body)
    for node in ast.walk(tree):
        if isinstance(node, ast.Lambda):
            scan([node.body])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scan(node.body)
    return findings
