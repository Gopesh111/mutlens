"""Static analysis engine orchestrating file discovery, AST parsing, rules, and mapping."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path

from mutlens.analyzer.assertions import analyze_assertions
from mutlens.analyzer.ast_utils import (
    ParsedModule,
    discover_test_functions,
    is_line_suppressed,
    parse_python_file,
)
from mutlens.analyzer.exceptions import analyze_exceptions
from mutlens.analyzer.mocks import analyze_mocks
from mutlens.analyzer.source_mapping import (
    SourceIndex,
    build_source_index,
    map_test_to_sources,
    prepare_test_module_context,
)
from mutlens.config import MutLensConfig
from mutlens.models import ParseIssue, SourceTestLink, StaticFinding


@dataclass
class StaticAnalysisResult:
    """Outputs produced by the static analysis phase."""

    parsed_sources: list[ParsedModule] = field(default_factory=list)
    parsed_tests: list[ParsedModule] = field(default_factory=list)
    source_index: SourceIndex | None = None
    test_functions_scanned: int = 0
    findings: list[StaticFinding] = field(default_factory=list)
    parse_issues: list[ParseIssue] = field(default_factory=list)
    links: list[SourceTestLink] = field(default_factory=list)


def is_test_file(path: Path, root: Path) -> bool:
    """Identify Python test files by pytest conventions."""
    name = path.name
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith("_test.py"):
        return True
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        rel_parts = path.parts
    if "tests" in rel_parts and name not in {"conftest.py", "__init__.py"} and name.endswith(".py"):
        return True
    return False


def is_test_support_file(path: Path, root: Path) -> bool:
    """Return True for test-directory support files (`tests/conftest.py`, `tests/__init__.py`) that are neither tests nor production sources."""
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        rel_parts = path.parts
    return any(p in {"tests", "test"} for p in rel_parts) and path.name in {"conftest.py", "__init__.py"}


def discover_python_files(root: Path, cfg: MutLensConfig) -> tuple[list[Path], list[Path]]:
    """Discover non-test source files and test files under `root` respecting ignore rules."""
    source_files: list[Path] = []
    test_files: list[Path] = []

    if root.is_file():
        if root.suffix == ".py":
            if is_test_file(root, root.parent):
                test_files.append(root)
            elif not is_test_support_file(root, root.parent):
                source_files.append(root)
        return source_files, test_files

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in cfg.ignore_dirs and not d.endswith(".egg-info")
        )
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            fpath = Path(dirpath) / fname
            if is_test_file(fpath, root):
                test_files.append(fpath)
            elif not is_test_support_file(fpath, root):
                source_files.append(fpath)

    # Apply explicit source/test path filters if provided
    if cfg.source_paths:
        allowed_src = {_norm_subpath(root, p) for p in cfg.source_paths}
        source_files = [
            f for f in source_files if _matches_any_prefix(f, root, allowed_src)
        ]
    if cfg.test_paths:
        allowed_tests = {_norm_subpath(root, p) for p in cfg.test_paths}
        test_files = [
            f for f in test_files if _matches_any_prefix(f, root, allowed_tests)
        ]

    return source_files, test_files


def _norm_subpath(root: Path, raw: str) -> str:
    p = Path(raw)
    if not p.is_absolute():
        p = (root / p).resolve()
    try:
        return p.relative_to(root.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


def _matches_any_prefix(fpath: Path, root: Path, prefixes: set[str]) -> bool:
    try:
        rel = fpath.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = fpath.as_posix()
    return any(rel == pref or rel.startswith(pref.rstrip("/") + "/") for pref in prefixes)


def analyze_static(
    root: Path,
    cfg: MutLensConfig,
    changed_test_files: set[str] | None = None,
) -> StaticAnalysisResult:
    """Run P0 static test-theater analysis across discovered Python files."""
    root = root.resolve()
    source_paths, test_paths = discover_python_files(root, cfg)

    result = StaticAnalysisResult()

    for spath in source_paths:
        parsed, issue = parse_python_file(spath, root)
        if issue:
            result.parse_issues.append(issue)
        elif parsed:
            result.parsed_sources.append(parsed)

    index = build_source_index(root, result.parsed_sources)
    result.source_index = index

    for tpath in test_paths:
        try:
            rel = tpath.relative_to(root).as_posix()
        except ValueError:
            rel = tpath.as_posix()
        if changed_test_files is not None and rel not in changed_test_files:
            continue

        parsed, issue = parse_python_file(tpath, root)
        if issue:
            result.parse_issues.append(issue)
            continue
        if not parsed:
            continue

        result.parsed_tests.append(parsed)
        test_fns = discover_test_functions(parsed.tree)
        result.test_functions_scanned += len(test_fns)
        test_ctx = prepare_test_module_context(parsed, index)

        for tfn in test_fns:
            links, exercised_symbols, imported_modules = map_test_to_sources(
                parsed, tfn, index, ctx=test_ctx
            )
            result.links.extend(links)

            fn_findings, profile = analyze_assertions(parsed, tfn)
            fn_findings.extend(analyze_exceptions(parsed, tfn))
            fn_findings.extend(
                analyze_mocks(
                    module=parsed,
                    test_fn=tfn,
                    profile=profile,
                    index=index,
                    exercised_symbols=exercised_symbols,
                    imported_modules=imported_modules,
                    boundary_prefixes=cfg.boundary_mock_prefixes,
                    ctx=test_ctx,
                )
            )

            for finding in fn_findings:
                if finding.rule_id.upper() in cfg.ignore_rules:
                    continue
                if is_line_suppressed(
                    parsed.suppressions_by_line,
                    finding.rule_id,
                    finding.line,
                    test_start_line=tfn.start_line,
                ):
                    continue
                result.findings.append(finding)

    return result
