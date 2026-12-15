"""Safe Python AST parsing, suppression comments, and structural AST helpers."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
import re

from mutlens.models import ParseIssue


SUPPRESS_RE = re.compile(r"#\s*mutlens\s*:\s*ignore\s*=?\s*([A-Za-z0-9_,\s-]+)?")


@dataclass(frozen=True)
class ParsedTestFunction:
    """Metadata and AST node for a discovered pytest test function or method."""

    qualname: str
    name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    class_name: str | None
    start_line: int
    end_line: int


@dataclass
class ParsedModule:
    """Parsed AST + source lines + inline rule suppressions."""

    path: Path
    rel_path: str
    source: str
    lines: list[str]
    tree: ast.Module
    suppressions_by_line: dict[int, set[str]]  # empty set means ignore all rules


def parse_suppressions(lines: list[str]) -> dict[int, set[str]]:
    """Extract `# mutlens: ignore=TS003,TS007` directives keyed by 1-based line number."""
    result: dict[int, set[str]] = {}
    for idx, line in enumerate(lines, start=1):
        match = SUPPRESS_RE.search(line)
        if not match:
            continue
        raw_rules = (match.group(1) or "").strip()
        if not raw_rules:
            result[idx] = set()
        else:
            tokens = {
                tok.strip().upper()
                for tok in re.split(r"[,\s]+", raw_rules)
                if tok.strip()
            }
            result[idx] = tokens
    return result


def is_line_suppressed(
    suppressions: dict[int, set[str]],
    rule_id: str,
    line: int,
    test_start_line: int | None = None,
) -> bool:
    """Return True if a rule is suppressed on the finding line or test def line."""
    check_lines = [line]
    if test_start_line is not None and test_start_line != line:
        check_lines.append(test_start_line)
    # Also check decorator/comment line right above test_start_line
    if test_start_line is not None and test_start_line > 1:
        check_lines.append(test_start_line - 1)

    target = rule_id.upper()
    for ln in check_lines:
        if ln in suppressions:
            rules = suppressions[ln]
            if not rules or target in rules or "ALL" in rules:
                return True
    return False


def parse_python_file(path: Path, root: Path) -> tuple[ParsedModule | None, ParseIssue | None]:
    """Safely read and parse a Python file without crashing on malformed input."""
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()

    try:
        source = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        try:
            source = path.read_text(encoding="latin-1")
        except OSError as exc:
            return None, ParseIssue(file=rel, error_type="IOError", message=str(exc))
    except OSError as exc:
        return None, ParseIssue(file=rel, error_type="IOError", message=str(exc))

    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError as exc:
        return None, ParseIssue(
            file=rel,
            error_type="SyntaxError",
            message=exc.msg or str(exc),
            line=exc.lineno,
        )
    except RecursionError:
        return None, ParseIssue(
            file=rel,
            error_type="RecursionError",
            message="AST recursion depth exceeded while parsing file",
        )

    lines = source.splitlines()
    suppressions = parse_suppressions(lines)
    return (
        ParsedModule(
            path=path,
            rel_path=rel,
            source=source,
            lines=lines,
            tree=tree,
            suppressions_by_line=suppressions,
        ),
        None,
    )


def discover_test_functions(tree: ast.Module) -> list[ParsedTestFunction]:
    """Find top-level `test_*` functions and `Test*` class methods."""
    tests: list[ParsedTestFunction] = []
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.name.startswith("test_") and not _has_fixture_decorator(stmt):
                tests.append(
                    ParsedTestFunction(
                        qualname=stmt.name,
                        name=stmt.name,
                        node=stmt,
                        class_name=None,
                        start_line=stmt.lineno,
                        end_line=getattr(stmt, "end_lineno", stmt.lineno),
                    )
                )
        elif isinstance(stmt, ast.ClassDef) and stmt.name.startswith("Test"):
            for member in stmt.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if member.name.startswith("test_") and not _has_fixture_decorator(member):
                        tests.append(
                            ParsedTestFunction(
                                qualname=f"{stmt.name}.{member.name}",
                                name=member.name,
                                node=member,
                                class_name=stmt.name,
                                start_line=member.lineno,
                                end_line=getattr(member, "end_lineno", member.lineno),
                            )
                        )
    return tests


def _has_fixture_decorator(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        dotted = expr_to_dotted_name(dec)
        if dotted and dotted.endswith("fixture"):
            return True
    return False


def iter_own_nodes(fn_node: ast.FunctionDef | ast.AsyncFunctionDef):
    """Yield AST nodes belonging directly to `fn_node`, skipping nested def/class bodies."""
    for stmt in fn_node.body:
        yield from _iter_non_nested(stmt)


def _iter_non_nested(node: ast.AST):
    yield node
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return
    for child in ast.iter_child_nodes(node):
        yield from _iter_non_nested(child)


def expr_to_dotted_name(node: ast.AST | None) -> str | None:
    """Convert Name / Attribute / Call(func) to dotted string where possible."""
    if node is None:
        return None
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = expr_to_dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return expr_to_dotted_name(node.func)
    return None


def ast_equal(a: ast.AST | None, b: ast.AST | None) -> bool:
    """Compare two AST subtrees structurally ignoring source locations."""
    if a is None or b is None:
        return a is b
    if type(a) is not type(b):
        return False
    return ast.dump(a, include_attributes=False) == ast.dump(b, include_attributes=False)


def safe_unparse(node: ast.AST) -> str:
    """Unparse an AST node safely, truncating overly long snippets."""
    try:
        text = ast.unparse(node)
    except Exception:
        return "<expr>"
    text = " ".join(text.split())
    if len(text) > 100:
        return text[:97] + "..."
    return text


def extract_imports(tree: ast.Module) -> tuple[dict[str, str], dict[str, str]]:
    """
    Extract module/symbol import aliases from a module AST.

    Returns:
        alias_to_module: local alias -> dotted module (for `import x.y as z`)
        alias_to_symbol: local alias -> dotted symbol (for `from x.y import a as b`)
    """
    alias_to_module: dict[str, str] = {}
    alias_to_symbol: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.asname:
                    alias_to_module[local] = alias.name
                else:
                    # `import pkg.sub` binds `pkg` in Python namespace
                    alias_to_module[local] = alias.name.split(".")[0]
                    alias_to_module[alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            prefix = "." * node.level + mod
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                full = f"{prefix}.{alias.name}" if mod else f"{prefix}{alias.name}"
                alias_to_symbol[local] = full
    return alias_to_module, alias_to_symbol
