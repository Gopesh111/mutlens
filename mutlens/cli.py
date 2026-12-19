"""Command-line interface for MutLens."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from mutlens import __version__
from mutlens.analyzer.engine import analyze_static
from mutlens.attribution.correlator import attribute_survivors
from mutlens.config import load_config
from mutlens.git_diff import compute_git_diff_scope
from mutlens.models import AnalysisReport, Severity
from mutlens.mutation.operators import generate_mutants
from mutlens.mutation.runner import run_mutations
from mutlens.policy import evaluate_policies, load_baseline_report
from mutlens.reporting import format_json, format_markdown, format_sarif, format_terminal


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mutlens",
        description="AST test-theater detector and diff-scoped mutation auditor for Python pytest suites.",
    )
    parser.add_argument("--version", action="version", version=f"mutlens {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_p = subparsers.add_parser(
        "analyze",
        help="Analyze a Python project for test theater and surviving mutants.",
    )
    analyze_p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository or file path (default: current directory).",
    )
    analyze_p.add_argument(
        "--static-only",
        action="store_true",
        help="Run AST test-theater checks only without executing mutants.",
    )
    analyze_p.add_argument(
        "--diff",
        dest="diff_ref",
        default=None,
        help="Scope mutation and test checks to files/lines changed relative to git ref (e.g., origin/main or HEAD~1).",
    )
    analyze_p.add_argument(
        "--source",
        action="append",
        dest="source_paths",
        default=None,
        help="Restrict source indexing/mutation to specific path(s). Repeatable.",
    )
    analyze_p.add_argument(
        "--tests",
        action="append",
        dest="test_paths",
        default=None,
        help="Restrict test scanning to specific path(s). Repeatable.",
    )
    analyze_p.add_argument(
        "--ignore",
        action="append",
        dest="ignore_rules",
        default=None,
        help="Ignore rule ID(s), e.g. --ignore TS003. Repeatable.",
    )
    analyze_p.add_argument(
        "--max-mutants",
        type=int,
        default=None,
        help="Maximum number of mutation candidates to execute (default: 60).",
    )
    analyze_p.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Per-mutant test-execution timeout in seconds (default: 20.0).",
    )
    analyze_p.add_argument(
        "--format",
        choices=["terminal", "json", "markdown", "sarif"],
        default="terminal",
        help="Output report format (default: terminal).",
    )
    analyze_p.add_argument(
        "--output",
        default=None,
        help="Write formatted output to a file path instead of stdout.",
    )
    analyze_p.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        default=None,
        help="Return exit code 1 if any static finding meets or exceeds this severity.",
    )
    analyze_p.add_argument(
        "--min-kill-rate",
        type=float,
        default=None,
        help="Return exit code 1 if mutation kill rate falls below this percentage (0-100; timeouts excluded from kills).",
    )
    analyze_p.add_argument(
        "--max-inconclusive",
        type=int,
        default=None,
        help="Return exit code 1 if inconclusive mutants (timeout/error/skipped) exceed this count.",
    )
    analyze_p.add_argument(
        "--baseline",
        default=None,
        help="Path to a prior MutLens JSON report for baseline delta comparison.",
    )
    analyze_p.add_argument(
        "--max-kill-rate-drop",
        type=float,
        default=None,
        help="Return exit code 1 if mutation kill rate drops below baseline by more than this percentage.",
    )
    analyze_p.add_argument(
        "--inherit-env",
        action="store_true",
        help="Forward all host environment variables (including tokens/keys) to pytest subprocesses.",
    )
    analyze_p.add_argument(
        "--verbose",
        action="store_true",
        help="Show detailed evidence snippets in terminal output.",
    )
    return parser


def _resolve_project_root(target: Path) -> Path:
    """Resolve repository root when `target` is a single file inside a project."""
    if target.is_dir():
        return target
    start = target.parent
    for candidate in (start, *start.parents):
        if (candidate / "pyproject.toml").is_file() or (candidate / ".git").exists() or (candidate / "setup.cfg").is_file():
            return candidate
        if candidate.name == "tests" and candidate.parent != candidate:
            return candidate.parent
    return start


def run_analyze(args: argparse.Namespace) -> tuple[AnalysisReport, int]:
    """Execute static analysis, targeted mutation testing, and attribution."""
    target = Path(args.path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    root = _resolve_project_root(target)
    cfg = load_config(root)

    if args.static_only:
        cfg.static_only = True
    if args.diff_ref:
        cfg.diff_ref = args.diff_ref
    if args.source_paths:
        cfg.source_paths = args.source_paths
    if args.test_paths:
        cfg.test_paths = args.test_paths
    elif target.is_file():
        try:
            cfg.test_paths = [target.relative_to(root).as_posix()]
        except ValueError:
            cfg.test_paths = [str(target)]
    if args.ignore_rules:
        cfg.ignore_rules.update(r.upper() for r in args.ignore_rules)
    if args.max_mutants is not None:
        cfg.max_mutants = max(1, args.max_mutants)
    if args.timeout is not None:
        cfg.timeout_sec = max(0.5, args.timeout)
    if getattr(args, "fail_on", None):
        cfg.fail_on = args.fail_on
    if getattr(args, "min_kill_rate", None) is not None:
        cfg.min_kill_rate = args.min_kill_rate
    if getattr(args, "max_inconclusive", None) is not None:
        cfg.max_inconclusive = max(0, args.max_inconclusive)
    if getattr(args, "baseline", None):
        cfg.baseline_path = args.baseline
    if getattr(args, "max_kill_rate_drop", None) is not None:
        cfg.max_kill_rate_drop = max(0.0, args.max_kill_rate_drop)
    if getattr(args, "inherit_env", False):
        cfg.inherit_env = True

    target_lines_by_file: dict[str, set[int]] | None = None
    diff_notes: list[str] = []
    if cfg.diff_ref:
        diff_scope = compute_git_diff_scope(root, cfg.diff_ref)
        if diff_scope.error:
            diff_notes.append(diff_scope.error)
        else:
            target_lines_by_file = diff_scope.changed_lines_by_file
            if not target_lines_by_file:
                diff_notes.append(f"Git diff against `{cfg.diff_ref}` found 0 changed Python lines.")

    static_res = analyze_static(root, cfg)

    report = AnalysisReport(
        root_path=str(target),
        mode="static-only" if cfg.static_only else "full",
        test_files_scanned=len(static_res.parsed_tests),
        test_functions_scanned=static_res.test_functions_scanned,
        source_files_indexed=static_res.source_index.files_indexed if static_res.source_index else 0,
        static_findings=static_res.findings,
        parse_issues=static_res.parse_issues,
        links=static_res.links,
        notes=diff_notes,
        diff_ref=cfg.diff_ref,
    )

    if not cfg.static_only:
        preferred_symbols: dict[str, set[str]] = {}
        for lnk in static_res.links:
            if lnk.symbol_name:
                preferred_symbols.setdefault(lnk.source_file, set()).add(lnk.symbol_name)
        if static_res.source_index:
            for finding in static_res.findings:
                for mtarget in finding.mock_targets:
                    _, sym_match = static_res.source_index.resolve_dotted_target(mtarget)
                    if sym_match is not None:
                        preferred_symbols.setdefault(sym_match.file, set()).add(sym_match.qualname)

        mutants = generate_mutants(
            static_res.parsed_sources,
            max_mutants=cfg.max_mutants,
            target_lines_by_file=target_lines_by_file,
            preferred_symbols_by_file=preferred_symbols or None,
        )
        all_test_files = [t.rel_path for t in static_res.parsed_tests]
        mut_results, baseline_ok, mut_notes = run_mutations(
            root=root,
            mutants=mutants,
            links=static_res.links,
            all_test_files=all_test_files,
            cfg=cfg,
        )
        report.mutant_results = mut_results
        report.baseline_passed = baseline_ok
        report.notes.extend(mut_notes)
        report.attributions = attribute_survivors(
            mutant_results=mut_results,
            static_findings=static_res.findings,
            links=static_res.links,
        )

    baseline_data = None
    baseline_error: str | None = None
    if cfg.baseline_path:
        b_path = Path(cfg.baseline_path)
        if not b_path.is_absolute():
            b_path = (root / b_path).resolve()
        baseline_data, baseline_error = load_baseline_report(b_path)
        if baseline_error:
            report.notes.append(baseline_error)

    policy_checks, baseline_cmp, exit_code = evaluate_policies(
        report,
        cfg,
        baseline_data=baseline_data,
        baseline_error=baseline_error,
    )
    report.policy_checks = policy_checks
    report.baseline_comparison = baseline_cmp
    return report, exit_code


def compute_exit_code(
    report: AnalysisReport,
    fail_on: str | None,
    min_kill_rate: float | None,
) -> int:
    """Backward-compatible exit code helper for simple static/kill-rate gates."""
    from mutlens.config import MutLensConfig

    cfg = MutLensConfig(fail_on=fail_on, min_kill_rate=min_kill_rate)
    _, _, code = evaluate_policies(report, cfg)
    return code


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        try:
            report, exit_code = run_analyze(args)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            rendered = format_json(report)
        elif args.format == "markdown":
            rendered = format_markdown(report)
        elif args.format == "sarif":
            rendered = format_sarif(report)
        else:
            rendered = format_terminal(report, verbose=args.verbose)

        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return exit_code

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
