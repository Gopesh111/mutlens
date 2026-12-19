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
        base_str = (
            "passed"
            if report.baseline_passed is True
            else ("failed" if report.baseline_passed is False else "n/a")
        )
        lines.extend(
            [
                f"| Baseline pytest run | `{base_str}` |",
                f"| Mutants evaluated | {summary['mutants_total']} (killed: {mut_counts[MutantStatus.KILLED.value]}, survived: {mut_counts[MutantStatus.SURVIVED.value]}, inconclusive: {summary['inconclusive_mutants_total']} [timeout: {mut_counts[MutantStatus.TIMEOUT.value]}, error: {mut_counts[MutantStatus.ERROR.value]}, skipped: {mut_counts[MutantStatus.SKIPPED.value]}]) |",
                f"| Mutation kill rate | {kr_str} (timeouts/errors/skipped excluded from kills) |",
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
        lines.extend(["", "## Surviving Mutant Attribution (Correlated Suspects, Not Causal Proof)", ""])
        for attr in report.attributions:
            lines.append(
                f"### `{attr.source_file}:{attr.line}` — `{attr.func_name}` (`{attr.operator}`, **{attr.confidence.value} confidence**, `{attr.evidence_kind}`)"
            )
            lines.append(f"- **Mutation:** {attr.mutation_description}")
            lines.append(f"- **Suspected Cause:** `{attr.suspected_category}` — {attr.summary}")
            if attr.next_step:
                lines.append(f"- **Investigate Next:** {attr.next_step}")
            for ev in attr.evidence:
                lines.append(f"  - {ev}")
            lines.append("")

    if report.baseline_comparison:
        cmp = report.baseline_comparison
        delta = cmp.get("kill_rate_delta_pct")
        delta_str = f"{delta:+.1f}%" if isinstance(delta, (int, float)) else "n/a"
        s_delta = cmp.get("static_findings_delta")
        h_delta = cmp.get("high_findings_delta")
        s_delta_str = f"{s_delta:+d}" if isinstance(s_delta, int) and not isinstance(s_delta, bool) else "n/a"
        h_delta_str = f"{h_delta:+d}" if isinstance(h_delta, int) and not isinstance(h_delta, bool) else "n/a"
        lines.extend(
            [
                "",
                "## Baseline Comparison",
                "",
                f"- **Kill Rate:** `{cmp.get('baseline_kill_rate_pct')}` -> `{cmp.get('current_kill_rate_pct')}` (delta: `{delta_str}`)",
                f"- **Static Findings Delta:** `{s_delta_str}` (high severity: `{h_delta_str}`)",
            ]
        )
        if cmp.get("normalization_note"):
            lines.append(f"- **Normalization Note:** {cmp['normalization_note']}")

    if report.policy_checks:
        lines.extend(
            [
                "",
                "## Policy Checks",
                "",
                "| Policy | Scope | Status | Detail |",
                "|---|---|---|---|",
            ]
        )
        for chk in report.policy_checks:
            lines.append(f"| `{chk.name}` | `{chk.scope}` | `{chk.status}` | {chk.reason} |")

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
