"""Human-readable terminal report formatter (ASCII-safe across Windows and POSIX)."""

from __future__ import annotations

from mutlens import __version__
from mutlens.models import AnalysisReport, MutantStatus, Severity


def format_terminal(report: AnalysisReport, verbose: bool = False) -> str:
    """Format an AnalysisReport into a crisp terminal summary."""
    lines: list[str] = []
    summary = report.summary_dict()

    lines.append("=" * 72)
    lines.append(f"MutLens v{__version__} | mode={report.mode} | target={report.root_path}")
    if report.diff_ref:
        lines.append(f"Git diff scope: {report.diff_ref}")
    lines.append("=" * 72)
    lines.append(
        f"Scanned: {summary['test_files_scanned']} test file(s), "
        f"{summary['test_functions_scanned']} test function(s), "
        f"{summary['source_files_indexed']} source file(s)"
    )

    by_sev = summary["static_findings_by_severity"]
    lines.append(
        f"Static test-theater findings: {summary['static_findings_total']} "
        f"(high={by_sev['high']}, medium={by_sev['medium']}, low={by_sev['low']})"
    )

    if report.mode == "full":
        mut_counts = summary["mutants_by_status"]
        kr = summary["mutation_kill_rate_pct"]
        kr_str = f"{kr:.1f}%" if kr is not None else "n/a"
        inc = summary["inconclusive_mutants_total"]
        base_str = (
            "passed"
            if report.baseline_passed is True
            else ("FAILED" if report.baseline_passed is False else "n/a")
        )
        lines.append(
            f"Baseline tests: {base_str} | Mutations: {summary['mutants_total']} total | "
            f"killed={mut_counts[MutantStatus.KILLED.value]}, "
            f"survived={mut_counts[MutantStatus.SURVIVED.value]}, "
            f"inconclusive={inc} (timeout={mut_counts[MutantStatus.TIMEOUT.value]}, "
            f"error={mut_counts[MutantStatus.ERROR.value]}, "
            f"skipped={mut_counts[MutantStatus.SKIPPED.value]}) | "
            f"kill rate={kr_str}"
        )

    if report.parse_issues:
        lines.append("")
        lines.append(f"[Parse Issues ({len(report.parse_issues)})]")
        for issue in report.parse_issues:
            loc = f":{issue.line}" if issue.line else ""
            lines.append(f"  - {issue.file}{loc} [{issue.error_type}] {issue.message}")

    if report.static_findings:
        lines.append("")
        lines.append("[Static Test-Theater Findings]")
        severity_order = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
        ordered = sorted(
            report.static_findings,
            key=lambda f: (severity_order[f.severity], f.file, f.line),
        )
        for f in ordered:
            lines.append(
                f"  [{f.severity.value.upper():6s}] {f.rule_id} ({f.rule_name}) "
                f"{f.file}:{f.line} in {f.test_name}"
            )
            lines.append(f"           {f.message}")
            if verbose:
                lines.append(f"           Evidence: {f.evidence}")
            lines.append(f"           Fix: {f.remediation}")
    else:
        lines.append("")
        lines.append("[Static Test-Theater Findings] None detected.")

    if report.attributions:
        lines.append("")
        lines.append("[Surviving Mutant Attribution (Correlated Suspects, Not Causal Proof)]")
        for attr in report.attributions:
            lines.append(
                f"  [{attr.confidence.value.upper():6s} CONFIDENCE | {attr.evidence_kind}] "
                f"{attr.source_file}:{attr.line} ({attr.func_name}) [{attr.operator}] "
                f"-> {attr.suspected_category}"
            )
            lines.append(f"           Mutation: {attr.mutation_description}")
            lines.append(f"           Diagnosis: {attr.summary}")
            if attr.next_step:
                lines.append(f"           Next: {attr.next_step}")
            for ev in attr.evidence[:4]:
                lines.append(f"           - {ev}")

    if report.baseline_comparison:
        cmp = report.baseline_comparison
        lines.append("")
        lines.append("[Baseline Comparison]")
        delta = cmp.get("kill_rate_delta_pct")
        delta_str = f"{delta:+.1f}%" if isinstance(delta, (int, float)) else "n/a"
        s_delta = cmp.get("static_findings_delta")
        h_delta = cmp.get("high_findings_delta")
        s_delta_str = f"{s_delta:+d}" if isinstance(s_delta, int) and not isinstance(s_delta, bool) else "n/a"
        h_delta_str = f"{h_delta:+d}" if isinstance(h_delta, int) and not isinstance(h_delta, bool) else "n/a"
        lines.append(
            f"  Kill rate: baseline={cmp.get('baseline_kill_rate_pct')} -> "
            f"current={cmp.get('current_kill_rate_pct')} (delta={delta_str}) | "
            f"static delta={s_delta_str}, "
            f"high delta={h_delta_str}"
        )
        if cmp.get("normalization_note"):
            lines.append(f"  Note: {cmp['normalization_note']}")

    if report.policy_checks:
        lines.append("")
        lines.append("[Policy Checks]")
        for chk in report.policy_checks:
            lines.append(
                f"  [{chk.status.upper():12s}] {chk.name} ({chk.scope}) - {chk.reason}"
            )

    if report.notes:
        lines.append("")
        lines.append("[Notes]")
        for note in report.notes:
            lines.append(f"  * {note}")

    lines.append("=" * 72)
    return "\n".join(lines)
