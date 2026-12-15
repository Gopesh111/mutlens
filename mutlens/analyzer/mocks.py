"""Static AST detection for mock-only verification (TS006) and self-target mocking (TS007)."""

from __future__ import annotations

import ast
from dataclasses import dataclass
import sys

from mutlens.analyzer.assertions import AssertionProfile
from mutlens.analyzer.ast_utils import (
    ParsedModule,
    ParsedTestFunction,
    expr_to_dotted_name,
    extract_imports,
    iter_own_nodes,
    safe_unparse,
)
from mutlens.analyzer.source_mapping import SourceIndex, TestModuleContext, resolve_expression
from mutlens.models import Severity, StaticFinding


@dataclass(frozen=True)
class PatchSite:
    """Extracted patch/monkeypatch location inside a test function or its decorators."""

    target: str
    line: int
    end_line: int
    raw_expr: str


def analyze_mocks(
    module: ParsedModule,
    test_fn: ParsedTestFunction,
    profile: AssertionProfile,
    index: SourceIndex,
    exercised_symbols: set[str],
    imported_modules: set[str],
    boundary_prefixes: tuple[str, ...],
    ctx: TestModuleContext | None = None,
) -> list[StaticFinding]:
    """Run rules TS006 (mock-only verification) and TS007 (self-target mocking)."""
    findings: list[StaticFinding] = []
    if ctx is not None:
        alias_to_module, alias_to_symbol = ctx.alias_to_module, ctx.alias_to_symbol
    else:
        alias_to_module, alias_to_symbol = extract_imports(module.tree)
    patches = _collect_patch_sites(module, test_fn, alias_to_module, alias_to_symbol)

    # TS006: Test checks only mock call expectations and has 0 state/value/exception assertions
    if profile.mock_assertions > 0 and profile.total_real_assertions == 0:
        targets = tuple(dict.fromkeys(p.target for p in patches))
        findings.append(
            StaticFinding(
                rule_id="TS006",
                rule_name="mock-only-verification",
                severity=Severity.MEDIUM,
                file=module.rel_path,
                line=test_fn.start_line,
                end_line=test_fn.end_line,
                test_name=test_fn.qualname,
                message=(
                    f"Test `{test_fn.qualname}` only verifies mock call expectations "
                    "without asserting any return value, state change, or exception."
                ),
                evidence=f"mock assertions: {profile.mock_assertions}, value/state assertions: 0",
                remediation="Assert the function's return value or observable state change in addition to mock interactions.",
                mock_targets=targets,
            )
        )

    # TS007: Check whether any patch target shadows a project unit under test
    exercised_modules = {sym.rsplit(".", 1)[0] for sym in exercised_symbols if "." in sym}
    exercised_modules.update(imported_modules)

    for patch in patches:
        if _is_external_boundary(patch.target, boundary_prefixes):
            continue

        mod_match, sym_match = index.resolve_dotted_target(patch.target)
        if mod_match is None and sym_match is None:
            continue

        # When patching an external dependency at the import site (e.g. `pkg.mod.urllib.request.urlopen`
        # or `pkg.mod.datetime`), `sym_match` is None and the trailing attribute begins with an external boundary.
        if mod_match is not None and sym_match is None and patch.target.startswith(mod_match + "."):
            trailing = patch.target[len(mod_match) + 1 :]
            if _is_external_boundary(trailing, boundary_prefixes) or trailing.split(".")[0] in sys.stdlib_module_names:
                continue

        full_target = f"{sym_match.module}.{sym_match.qualname}" if sym_match else patch.target
        is_direct_self_mock = full_target in exercised_symbols or (
            sym_match is not None and _test_name_targets_symbol(test_fn.name, sym_match.name)
        )
        is_same_module_internal = mod_match in exercised_modules

        if is_direct_self_mock:
            findings.append(
                StaticFinding(
                    rule_id="TS007",
                    rule_name="self-target-mocking",
                    severity=Severity.HIGH,
                    file=module.rel_path,
                    line=patch.line,
                    end_line=patch.end_line,
                    test_name=test_fn.qualname,
                    message=(
                        f"Test `{test_fn.qualname}` patches `{patch.target}`, which directly shadows "
                        "the unit under test instead of an external boundary."
                    ),
                    evidence=patch.raw_expr,
                    remediation=(
                        "Stop mocking the unit under test; execute the real implementation and mock "
                        "only external I/O boundaries (HTTP, DB, clock, filesystem)."
                    ),
                    mock_targets=(patch.target,),
                )
            )
        elif is_same_module_internal:
            sev = (
                Severity.HIGH
                if (profile.total_real_assertions == 0 or profile.strong_assertions == 0)
                else Severity.MEDIUM
            )
            findings.append(
                StaticFinding(
                    rule_id="TS007",
                    rule_name="internal-unit-mocking",
                    severity=sev,
                    file=module.rel_path,
                    line=patch.line,
                    end_line=patch.end_line,
                    test_name=test_fn.qualname,
                    message=(
                        f"Test `{test_fn.qualname}` patches internal symbol `{patch.target}` "
                        f"inside module `{mod_match}` under test."
                    ),
                    evidence=patch.raw_expr,
                    remediation=(
                        "Verify whether mocking an internal helper hides bugs in `{}`.".format(mod_match)
                    ),
                    mock_targets=(patch.target,),
                )
            )

    return findings


def _is_external_boundary(target: str, boundary_prefixes: tuple[str, ...]) -> bool:
    for prefix in boundary_prefixes:
        if target == prefix or target.startswith(prefix):
            return True
    return False


def _test_name_targets_symbol(test_name: str, symbol_name: str) -> bool:
    t = test_name.lower().removeprefix("test_")
    s = symbol_name.lower()
    return s in t and len(s) >= 3


def _collect_patch_sites(
    module: ParsedModule,
    test_fn: ParsedTestFunction,
    alias_to_module: dict[str, str],
    alias_to_symbol: dict[str, str],
) -> list[PatchSite]:
    sites: list[PatchSite] = []

    # 1. Function decorators (`@patch("...")`, `@patch.object(...)`)
    for dec in test_fn.node.decorator_list:
        site = _extract_patch_from_call(dec, alias_to_module, alias_to_symbol)
        if site is not None:
            sites.append(site)

    # 2. Class decorators when test is a method on `class Test*:`
    if test_fn.class_name:
        for stmt in module.tree.body:
            if isinstance(stmt, ast.ClassDef) and stmt.name == test_fn.class_name:
                for dec in stmt.decorator_list:
                    site = _extract_patch_from_call(dec, alias_to_module, alias_to_symbol)
                    if site is not None:
                        sites.append(site)

    # 3. Calls inside test body (`with patch(...)`, `mocker.patch(...)`, `monkeypatch.setattr(...)`)
    for node in iter_own_nodes(test_fn.node):
        if isinstance(node, ast.Call):
            site = _extract_patch_from_call(node, alias_to_module, alias_to_symbol)
            if site is not None:
                sites.append(site)

    return sites


def _extract_patch_from_call(
    node: ast.AST,
    alias_to_module: dict[str, str],
    alias_to_symbol: dict[str, str],
) -> PatchSite | None:
    if not isinstance(node, ast.Call):
        return None
    dotted = expr_to_dotted_name(node.func) or ""
    tail = dotted.split(".")[-1]

    # `patch("pkg.mod.fn")` / `unittest.mock.patch("...")` / `mocker.patch("...")`
    # Avoid matching HTTP client calls like `client.patch("/items/1")` or `requests.patch(...)`.
    if dotted in {
        "patch",
        "mock.patch",
        "unittest.mock.patch",
        "mocker.patch",
    }:
        target = _extract_string_target(node)
        if target:
            return PatchSite(
                target=target,
                line=node.lineno,
                end_line=getattr(node, "end_lineno", node.lineno),
                raw_expr=safe_unparse(node),
            )

    # `patch.object(obj, "attr")` / `mocker.patch.object(obj, "attr")`
    if dotted in {"patch.object", "mock.patch.object", "unittest.mock.patch.object", "mocker.patch.object"} and len(node.args) >= 2:
        obj_expr = expr_to_dotted_name(node.args[0])
        attr_name = _str_const(node.args[1])
        if obj_expr and attr_name:
            resolved_obj = resolve_expression(obj_expr, alias_to_module, alias_to_symbol)
            return PatchSite(
                target=f"{resolved_obj}.{attr_name}",
                line=node.lineno,
                end_line=getattr(node, "end_lineno", node.lineno),
                raw_expr=safe_unparse(node),
            )

    # `monkeypatch.setattr("pkg.mod.fn", ...)` OR `monkeypatch.setattr(mod, "fn", ...)`
    if tail == "setattr" and ("monkeypatch" in dotted or dotted == "setattr"):
        if len(node.args) >= 2:
            first_str = _str_const(node.args[0])
            if first_str:
                return PatchSite(
                    target=first_str,
                    line=node.lineno,
                    end_line=getattr(node, "end_lineno", node.lineno),
                    raw_expr=safe_unparse(node),
                )
            obj_expr = expr_to_dotted_name(node.args[0])
            attr_name = _str_const(node.args[1])
            if obj_expr and attr_name:
                resolved_obj = resolve_expression(obj_expr, alias_to_module, alias_to_symbol)
                return PatchSite(
                    target=f"{resolved_obj}.{attr_name}",
                    line=node.lineno,
                    end_line=getattr(node, "end_lineno", node.lineno),
                    raw_expr=safe_unparse(node),
                )

    return None


def _extract_string_target(call: ast.Call) -> str | None:
    if call.args:
        val = _str_const(call.args[0])
        if val:
            return val
    for kw in call.keywords:
        if kw.arg == "target":
            val = _str_const(kw.value)
            if val:
                return val
    return None


def _str_const(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None
