"""Markdown report formatter for PR comments and documentation."""

from __future__ import annotations

from mutlens.models import AnalysisReport, MutantStatus, Severity


def format_markdown(report: AnalysisReport) -> str:
    """Format an AnalysisReport as clean GitHub-Flavored Markdown."""
    summary = report.summary_dict()
    by_sev = summary["static_findings_by_severity"]
    mut_counts = summary["mutants_by_status"]
    kr = summary["mutation_kill_rate_pct"]
    kr_str = f"{kr:.1f}%" if kr is not None else "n/a"

    lines: list[str] = [
        "# MutLens Verification Audit Report",
        "",
        f"- **Target:** `{report.root_path}`",
        f"- **Mode:** `{report.mode}`",
    ]
    if report.diff_ref:
        lines.append(f"- **Git Diff Scope:** `{report.diff_ref}`")
    lines.extend(
        [
            "",
            "## Summary",
            "",
            "| Metric | Value |",
            "|---|---:|",
            f"| Test files scanned | {summary['test_files_scanned']} |",
            f"| Test functions scanned | {summary['test_functions_scanned']} |",
            f"| Source files indexed | {summary['source_files_indexed']} |",
            f"| Static findings | {summary['static_findings_total']} (high: {by_sev['high']}, medium: {by_sev['medium']}, low: {by_sev['low']}) |",
        ]
    )

    if report.mode == "full":
        lines.extend(
            [
                f"| Mutants evaluated | {summary['mutants_total']} (killed: {mut_counts[MutantStatus.KILLED.value]}, survived: {mut_counts[MutantStatus.SURVIVED.value]}, timeout: {mut_counts[MutantStatus.TIMEOUT.value]}, error: {mut_counts[MutantStatus.ERROR.value]}) |",
                f"| Mutation kill rate | {kr_str} |",
            ]
        )

    lines.extend(["", "## Static Test-Theater Findings", ""])
    if not report.static_findings:
        lines.append("No static test-theater patterns detected.")
    else:
        severity_order = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
        ordered = sorted(
            report.static_findings,
            key=lambda f: (severity_order[f.severity], f.file, f.line),
        )
        lines.extend(
            [
                "| Severity | Rule | Location | Test | Diagnosis |",
                "|---|---|---|---|---|",
            ]
        )
        for f in ordered:
            msg = f.message.replace("|", "\\|")
            lines.append(
                f"| `{f.severity.value}` | `{f.rule_id}` ({f.rule_name}) | `{f.file}:{f.line}` | `{f.test_name}` | {msg} |"
            )

    if report.attributions:
        lines.extend(["", "## Surviving Mutant Attribution (Suspected Root Causes)", ""])
        for attr in report.attributions:
            lines.append(
                f"### `{attr.source_file}:{attr.line}` — `{attr.func_name}` (`{attr.operator}`, **{attr.confidence.value} confidence**)"
            )
            lines.append(f"- **Mutation:** {attr.mutation_description}")
            lines.append(f"- **Suspected Cause:** `{attr.suspected_category}` — {attr.summary}")
            for ev in attr.evidence:
                lines.append(f"  - {ev}")
            lines.append("")

    if report.parse_issues:
        lines.extend(["", "## Parse Issues", ""])
        for p in report.parse_issues:
            loc = f":{p.line}" if p.line else ""
            lines.append(f"- `{p.file}{loc}` ({p.error_type}): {p.message}")

    if report.notes:
        lines.extend(["", "## Notes", ""])
        for n in report.notes:
            lines.append(f"- {n}")

    return "\n".join(lines)
