"""Static AST detection rules for weak, empty, uncalled, and tautological assertions."""

from __future__ import annotations

import ast
from dataclasses import dataclass

from mutlens.analyzer.ast_utils import (
    ParsedModule,
    ParsedTestFunction,
    ast_equal,
    expr_to_dotted_name,
    iter_own_nodes,
    safe_unparse,
)
from mutlens.models import Severity, StaticFinding

MOCK_ASSERT_METHODS: frozenset[str] = frozenset(
    {
        "assert_called",
        "assert_called_once",
        "assert_called_with",
        "assert_called_once_with",
        "assert_any_call",
        "assert_has_calls",
        "assert_not_called",
    }
)

UNITTEST_ASSERT_METHODS: frozenset[str] = frozenset(
    {
        "assertEqual",
        "assertNotEqual",
        "assertTrue",
        "assertFalse",
        "assertIs",
        "assertIsNot",
        "assertIsNone",
        "assertIsNotNone",
        "assertIn",
        "assertNotIn",
        "assertIsInstance",
        "assertNotIsInstance",
        "assertRaises",
        "assertRaisesRegex",
        "assertAlmostEqual",
        "assertGreater",
        "assertGreaterEqual",
        "assertLess",
        "assertLessEqual",
    }
)


@dataclass
class AssertionProfile:
    """Summary of assertion behavior inside a single test function."""

    total_real_assertions: int = 0
    strong_assertions: int = 0
    weak_existence_assertions: int = 0
    status_only_assertions: int = 0
    mock_assertions: int = 0
    exception_assertions: int = 0


_HEALTH_TEST_MARKERS: tuple[str, ...] = ("health", "ping", "ready", "readiness", "liveness", "alive", "heartbeat")
_STATUS_ATTR_NAMES: frozenset[str] = frozenset({"status_code", "status", "ok"})


def analyze_assertions(
    module: ParsedModule,
    test_fn: ParsedTestFunction,
) -> tuple[list[StaticFinding], AssertionProfile]:
    """Run rules TS001-TS005 on a single test function and return findings + profile."""
    findings: list[StaticFinding] = []
    profile = AssertionProfile()
    bindings: dict[str, ast.AST] = {}
    tainted_vars: set[str] = set()
    mock_var_names: set[str] = set()
    weak_candidates: list[tuple[ast.AST, str]] = []
    status_candidates: list[tuple[ast.AST, str]] = []
    skipped = False

    # Include test parameters named `*mock*` or `*patch*` (e.g. `@patch(...) def test_x(mock_fn):`)
    for arg in list(test_fn.node.args.posonlyargs) + list(test_fn.node.args.args) + list(test_fn.node.args.kwonlyargs):
        low = arg.arg.lower()
        if any(tok in low for tok in ("mock", "patch", "spy", "stub")):
            mock_var_names.add(arg.arg)

    for node in iter_own_nodes(test_fn.node):
        # Track mock variable bindings (`m = MagicMock()` / `m = mocker.patch(...)`)
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            var_name = node.targets[0].id
            if var_name in bindings:
                tainted_vars.add(var_name)
            bindings[var_name] = node.value
            if _looks_like_mock_expr(node.value):
                mock_var_names.add(var_name)
            continue

        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            var_name = node.target.id
            if var_name in bindings:
                tainted_vars.add(var_name)
            bindings[var_name] = node.value
            if _looks_like_mock_expr(node.value):
                mock_var_names.add(var_name)
            continue

        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            tainted_vars.add(node.target.id)
            continue

        if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
            tainted_vars.add(node.target.id)

        if isinstance(node, ast.With):
            for item in node.items:
                if isinstance(item.optional_vars, ast.Name):
                    tainted_vars.add(item.optional_vars.id)
                    if _looks_like_mock_expr(item.context_expr):
                        mock_var_names.add(item.optional_vars.id)

        if isinstance(node, ast.Raise) and node.exc is not None:
            exc_name = expr_to_dotted_name(node.exc) or ""
            if exc_name == "AssertionError" or exc_name.endswith(".AssertionError"):
                profile.total_real_assertions += 1
                profile.strong_assertions += 1

        # Detect `pytest.skip(...)` to avoid TS001 false positives on skipped tests
        if isinstance(node, ast.Call):
            dotted = expr_to_dotted_name(node.func) or ""
            if dotted in {"pytest.skip", "skip"}:
                skipped = True
            if dotted in {"pytest.raises", "pytest.warns", "pytest.deprecated_call"}:
                profile.exception_assertions += 1
                profile.total_real_assertions += 1
                profile.strong_assertions += 1
            elif dotted == "pytest.fail":
                profile.total_real_assertions += 1
                profile.strong_assertions += 1
            elif isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr in MOCK_ASSERT_METHODS:
                    profile.mock_assertions += 1
                elif attr in UNITTEST_ASSERT_METHODS and _is_self_attr(node.func):
                    profile.total_real_assertions += 1
                    if attr == "assertIsNotNone":
                        profile.weak_existence_assertions += 1
                        weak_candidates.append((node, "non-None existence (`assertIsNotNone`)"))
                    elif attr == "assertIsInstance":
                        profile.weak_existence_assertions += 1
                        weak_candidates.append((node, "type membership (`assertIsInstance`)"))
                    elif attr in {"assertRaises", "assertRaisesRegex"}:
                        profile.exception_assertions += 1
                        profile.strong_assertions += 1
                    elif attr == "assertEqual" and len(node.args) >= 2:
                        status_desc = _classify_status_pair(node.args[0], node.args[1])
                        if status_desc is not None:
                            profile.status_only_assertions += 1
                            status_candidates.append((node, status_desc))
                        else:
                            profile.strong_assertions += 1
                    else:
                        profile.strong_assertions += 1
                elif attr.startswith("assert_"):
                    # Could be custom helper or mock assertion; classify mock vs helper carefully
                    base_name = (expr_to_dotted_name(node.func.value) or "").lower()
                    if "mock" in base_name or base_name.split(".")[0] in mock_var_names:
                        profile.mock_assertions += 1
                    else:
                        profile.total_real_assertions += 1
                        profile.strong_assertions += 1
            elif isinstance(node.func, ast.Name) and node.func.id.startswith(("assert_", "verify_")):
                profile.total_real_assertions += 1
                profile.strong_assertions += 1

        # TS004: standalone attribute access `mock.assert_called_once` without ()
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Attribute):
            if node.value.attr in MOCK_ASSERT_METHODS or node.value.attr.startswith("assert_called"):
                findings.append(
                    StaticFinding(
                        rule_id="TS004",
                        rule_name="uncalled-mock-assertion",
                        severity=Severity.HIGH,
                        file=module.rel_path,
                        line=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno),
                        test_name=test_fn.qualname,
                        message=(
                            f"Mock assertion `{safe_unparse(node.value)}` is missing `()` "
                            "and evaluates to a bound method without checking anything."
                        ),
                        evidence=safe_unparse(node),
                        remediation=f"Call the assertion method: `{safe_unparse(node.value)}()`.",
                    )
                )

        if isinstance(node, ast.Assert):
            if _is_mock_meta_assert(node.test, mock_var_names):
                profile.mock_assertions += 1
                continue

            profile.total_real_assertions += 1

            # TS002: always-true literal or tuple assertion
            always_true_reason = _check_always_true_assert(node.test)
            if always_true_reason is not None:
                findings.append(
                    StaticFinding(
                        rule_id="TS002",
                        rule_name="always-true-assertion",
                        severity=Severity.HIGH,
                        file=module.rel_path,
                        line=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno),
                        test_name=test_fn.qualname,
                        message=f"Assertion is unconditionally truthy ({always_true_reason}).",
                        evidence=safe_unparse(node),
                        remediation="Assert a concrete condition on the computed output instead of a constant/tuple.",
                    )
                )
                continue

            # TS005: tautological / echo assertion
            tautology_reason = _check_tautology(node.test, bindings, tainted_vars)
            if tautology_reason is not None:
                findings.append(
                    StaticFinding(
                        rule_id="TS005",
                        rule_name="tautological-assertion",
                        severity=Severity.HIGH,
                        file=module.rel_path,
                        line=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno),
                        test_name=test_fn.qualname,
                        message=f"Tautological assertion ({tautology_reason}); this passes regardless of implementation correctness.",
                        evidence=safe_unparse(node),
                        remediation="Compare the function result against an independently computed expected literal or oracle.",
                    )
                )
                continue

            # Classify existence/type-only and HTTP status-only vs strong value assertions
            weak_kind = _classify_existence_only(node.test)
            if weak_kind is not None:
                profile.weak_existence_assertions += 1
                weak_candidates.append((node, weak_kind))
            else:
                status_kind = _classify_status_only_assert(node.test)
                if status_kind is not None:
                    profile.status_only_assertions += 1
                    status_candidates.append((node, status_kind))
                else:
                    profile.strong_assertions += 1

    # TS003: test relies solely on existence/type-only assertions (no strong value checks)
    if (
        weak_candidates
        and profile.strong_assertions == 0
        and profile.exception_assertions == 0
    ):
        first_node, weak_kind = weak_candidates[0]
        findings.append(
            StaticFinding(
                rule_id="TS003",
                rule_name="weak-existence-assertion",
                severity=Severity.MEDIUM,
                file=module.rel_path,
                line=first_node.lineno,
                end_line=getattr(first_node, "end_lineno", first_node.lineno),
                test_name=test_fn.qualname,
                message=(
                    f"Test `{test_fn.qualname}` only checks {weak_kind} "
                    "without verifying concrete output values or state."
                ),
                evidence=safe_unparse(first_node),
                remediation="Add assertions verifying exact expected values, fields, or invariants.",
            )
        )

    # TS009: test checks only HTTP/success status codes without asserting response body or domain state.
    # Skipped for dedicated health/probe tests and error-status (4xx/5xx) contract checks.
    if (
        status_candidates
        and profile.strong_assertions == 0
        and profile.exception_assertions == 0
        and not _is_health_probe_test(test_fn.name)
    ):
        first_node, status_kind = status_candidates[0]
        findings.append(
            StaticFinding(
                rule_id="TS009",
                rule_name="status-only-assertion",
                severity=Severity.LOW,
                file=module.rel_path,
                line=first_node.lineno,
                end_line=getattr(first_node, "end_lineno", first_node.lineno),
                test_name=test_fn.qualname,
                message=(
                    f"Test `{test_fn.qualname}` asserts only {status_kind} without verifying "
                    "response payload fields or downstream state changes."
                ),
                evidence=safe_unparse(first_node),
                remediation=(
                    "If this endpoint computes or returns domain data, assert key payload fields or state changes; "
                    "suppress with `# mutlens: ignore=TS009` if status verification is the sole goal."
                ),
                evidence_kind="structural_pattern",
            )
        )

    # TS001: zero real assertions and zero mock assertions (unless explicitly skipped)
    if (
        not skipped
        and profile.total_real_assertions == 0
        and profile.mock_assertions == 0
    ):
        findings.append(
            StaticFinding(
                rule_id="TS001",
                rule_name="assertion-free-test",
                severity=Severity.HIGH,
                file=module.rel_path,
                line=test_fn.start_line,
                end_line=test_fn.end_line,
                test_name=test_fn.qualname,
                message=f"Test `{test_fn.qualname}` contains no assertions, `pytest.raises`, or mock verifications.",
                evidence=f"def {test_fn.name}(...)",
                remediation="Assert the expected return value, state change, or raised exception.",
            )
        )

    return findings, profile


def _is_self_attr(attr_node: ast.Attribute) -> bool:
    return isinstance(attr_node.value, ast.Name) and attr_node.value.id == "self"


def _looks_like_mock_expr(expr: ast.AST) -> bool:
    dotted = (expr_to_dotted_name(expr) or "").lower()
    if any(tok in dotted for tok in ("magicmock", "asyncmock", "noncallablemock", "mock(", ".mock", "patch")):
        return True
    tail = dotted.split(".")[-1]
    return tail in {"mock", "magicmock", "asyncmock", "patch", "sentinel"}


def _is_mock_meta_assert(expr: ast.AST, mock_var_names: set[str]) -> bool:
    """Return True if `assert ...` checks `.called`/`.call_count` on an identifiable mock object."""
    for node in ast.walk(expr):
        if isinstance(node, ast.Attribute) and node.attr in {"called", "call_count", "call_args", "call_args_list"}:
            base = expr_to_dotted_name(node.value) or ""
            root_var = base.split(".")[0]
            if root_var in mock_var_names or any(
                tok in base.lower() for tok in ("mock", "patch", "spy", "stub")
            ):
                return True
    return False


def _check_always_true_assert(expr: ast.AST) -> str | None:
    """Detect constant truthy literals, `not False`, or non-empty tuple assertions."""
    if isinstance(expr, ast.Tuple) and len(expr.elts) > 0:
        return "tuple literal `(expr, msg)` is always truthy in Python"
    if isinstance(expr, (ast.List, ast.Set, ast.Dict)):
        has_elts = bool(getattr(expr, "elts", None) or getattr(expr, "keys", None))
        if has_elts:
            return "non-empty container literal is always truthy"
    if isinstance(expr, ast.Constant) and bool(expr.value):
        return f"constant literal `{expr.value!r}` is always truthy"
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        if isinstance(expr.operand, ast.Constant) and not bool(expr.operand.value):
            return "`not False/0` is always truthy"
    return None


def _check_tautology(
    expr: ast.AST,
    bindings: dict[str, ast.AST],
    tainted_vars: set[str],
) -> str | None:
    """Detect `x == x`, `fn(a) == fn(a)`, or `expected = fn(a); assert fn(a) == expected`."""
    if not isinstance(expr, ast.Compare) or len(expr.ops) != 1 or len(expr.comparators) != 1:
        return None

    op = expr.ops[0]
    if not isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
        return None

    left = expr.left
    right = expr.comparators[0]

    # Direct identical AST on both sides (e.g. `assert x == x`, `assert fn(a) == fn(a)`)
    if ast_equal(left, right):
        return f"identical expressions `{safe_unparse(left)}` on both sides"

    # Resolve simple single-variable echo bindings only when the shared expression
    # involves a call (e.g. `expected = calc(3); assert calc(3) == expected`), so
    # state-retention checks like `rv = []; mutate(); assert rv == []` are not flagged.
    left_resolved = _resolve_binding(left, bindings, tainted_vars)
    right_resolved = _resolve_binding(right, bindings, tainted_vars)

    if _contains_call(left_resolved) and ast_equal(left_resolved, right_resolved):
        return f"both sides resolve to the same expression `{safe_unparse(left_resolved)}`"

    return None


def _contains_call(node: ast.AST) -> bool:
    return any(isinstance(sub, ast.Call) for sub in ast.walk(node))


def _resolve_binding(
    node: ast.AST,
    bindings: dict[str, ast.AST],
    tainted_vars: set[str],
    depth: int = 0,
) -> ast.AST:
    if depth >= 3:
        return node
    if isinstance(node, ast.Name) and node.id in bindings and node.id not in tainted_vars:
        return _resolve_binding(bindings[node.id], bindings, tainted_vars, depth + 1)
    return node


def _classify_existence_only(expr: ast.AST) -> str | None:
    """Return description if `expr` only checks existence (`is not None`) or type (`isinstance`)."""
    # `x is not None` or `None is not x` or `x != None`
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        left, right = expr.left, expr.comparators[0]
        if isinstance(op, (ast.IsNot, ast.NotEq)):
            if _is_none(left) or _is_none(right):
                return "non-None existence (`is not None`)"
        if isinstance(op, ast.GtE) and _is_len_call(left) and _is_zero(right):
            return "non-negative length (`len(...) >= 0`)"
        if isinstance(op, ast.Is) and isinstance(left, ast.Call):
            if expr_to_dotted_name(left.func) == "type":
                return "exact type identity (`type(...) is ...`)"

    # `isinstance(x, T)`
    if isinstance(expr, ast.Call) and expr_to_dotted_name(expr.func) == "isinstance":
        return "type membership (`isinstance(...)`)"

    return None


def _is_none(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _is_zero(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value == 0


def _is_len_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and expr_to_dotted_name(node.func) == "len"


def _is_health_probe_test(test_name: str) -> bool:
    low = test_name.lower()
    return any(tok in low for tok in _HEALTH_TEST_MARKERS)


def _extract_status_attr(node: ast.AST) -> str | None:
    if isinstance(node, ast.Attribute) and node.attr in _STATUS_ATTR_NAMES:
        return node.attr
    return None


def _is_success_status_target(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        if 200 <= node.value < 300:
            return node.value
        return None
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        vals = [
            elt.value
            for elt in node.elts
            if isinstance(elt, ast.Constant) and isinstance(elt.value, int)
        ]
        if vals and len(vals) == len(node.elts) and all(200 <= v < 300 for v in vals):
            return vals[0]
    if isinstance(node, ast.Attribute):
        if node.attr in {"OK", "CREATED", "ACCEPTED", "NO_CONTENT"} or node.attr.startswith("HTTP_2"):
            return 200
    return None


def _classify_status_pair(left: ast.AST, right: ast.AST) -> str | None:
    attr = _extract_status_attr(left)
    other = right
    if attr is None:
        attr = _extract_status_attr(right)
        other = left
    if attr is None:
        return None
    if attr == "ok" and isinstance(other, ast.Constant) and other.value is True:
        return "HTTP success flag (`.ok is True`)"
    code = _is_success_status_target(other)
    if code is not None:
        return f"HTTP status check (`.{attr} == {code}`)"
    return None


def _classify_status_only_assert(expr: ast.AST) -> str | None:
    """Detect `assert resp.status_code == 200`, `resp.status_code < 400`, or `assert resp.ok`."""
    if isinstance(expr, ast.Attribute) and expr.attr == "ok":
        return "HTTP success flag (`.ok`)"

    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        left, right = expr.left, expr.comparators[0]
        if isinstance(op, (ast.Eq, ast.Is, ast.In)):
            return _classify_status_pair(left, right)
        if isinstance(op, ast.Lt):
            attr = _extract_status_attr(left)
            if attr and isinstance(right, ast.Constant) and isinstance(right.value, int) and right.value in {300, 400}:
                return f"broad status range (`.{attr} < {right.value}`)"
    return None
