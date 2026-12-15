"""Static AST detection for broad exception swallowing inside test bodies (TS008)."""

from __future__ import annotations

import ast

from mutlens.analyzer.assertions import MOCK_ASSERT_METHODS
from mutlens.analyzer.ast_utils import (
    ParsedModule,
    ParsedTestFunction,
    expr_to_dotted_name,
    iter_own_nodes,
    safe_unparse,
)
from mutlens.models import Severity, StaticFinding


BROAD_EXCEPTION_NAMES: frozenset[str] = frozenset({"Exception", "BaseException"})


def analyze_exceptions(
    module: ParsedModule,
    test_fn: ParsedTestFunction,
) -> list[StaticFinding]:
    """Detect `try ... except Exception: pass` / silent swallowing in tests (TS008)."""
    findings: list[StaticFinding] = []
    for node in iter_own_nodes(test_fn.node):
        if not isinstance(node, ast.Try):
            continue
        for handler in node.handlers:
            if not _is_broad_handler(handler):
                continue
            if _handler_swallows_silently(handler):
                exc_label = "bare `except:`" if handler.type is None else f"`except {safe_unparse(handler.type)}:`"
                findings.append(
                    StaticFinding(
                        rule_id="TS008",
                        rule_name="swallowed-exception",
                        severity=Severity.HIGH,
                        file=module.rel_path,
                        line=handler.lineno,
                        end_line=getattr(handler, "end_lineno", handler.lineno),
                        test_name=test_fn.qualname,
                        message=(
                            f"Broad {exc_label} block swallows exceptions without failing, "
                            "re-raising, or asserting."
                        ),
                        evidence=f"{exc_label} -> {safe_unparse(handler.body[0]) if handler.body else 'empty'}",
                        remediation="Use `pytest.raises(...)` for expected exceptions or let unexpected errors fail the test.",
                    )
                )
    return findings


def _is_broad_handler(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name) and handler.type.id in BROAD_EXCEPTION_NAMES:
        return True
    if isinstance(handler.type, ast.Tuple):
        for elt in handler.type.elts:
            if isinstance(elt, ast.Name) and elt.id in BROAD_EXCEPTION_NAMES:
                return True
    return False


def _handler_swallows_silently(handler: ast.ExceptHandler) -> bool:
    """Return True if handler body does not raise, assert, or fail the test."""
    for stmt in ast.walk(ast.Module(body=handler.body, type_ignores=[])):
        if isinstance(stmt, (ast.Raise, ast.Assert)):
            return False
        if isinstance(stmt, ast.Call):
            dotted = expr_to_dotted_name(stmt.func) or ""
            tail = dotted.split(".")[-1]
            if dotted == "pytest.fail" or tail.startswith("assert") or tail in MOCK_ASSERT_METHODS:
                return False
    return True
