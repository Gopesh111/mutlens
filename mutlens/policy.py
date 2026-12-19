"""Responsible CI policy evaluation, module thresholds, and baseline comparisons."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mutlens.config import ModulePolicy, MutLensConfig
from mutlens.models import (
    AnalysisReport,
    MutantResult,
    MutantStatus,
    PolicyCheck,
    Severity,
    StaticFinding,
    compute_kill_rate,
)


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


def _as_nonbool_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _as_nonbool_float(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def load_baseline_report(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Load a prior MutLens JSON report safely for baseline comparison."""
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except OSError as exc:
        return None, f"Could not read baseline report `{path}`: {exc}"
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON in baseline report `{path}`: {exc}"

    if not isinstance(data, dict) or data.get("tool") != "mutlens" or not isinstance(data.get("summary"), dict):
        return None, f"Baseline file `{path}` does not appear to be a MutLens JSON report."
    return data, None


def evaluate_policies(
    report: AnalysisReport,
    cfg: MutLensConfig,
    baseline_data: dict[str, Any] | None = None,
    baseline_error: str | None = None,
) -> tuple[list[PolicyCheck], dict[str, Any] | None, int]:
    """
    Evaluate global, module-specific, inconclusive, and baseline CI gates.

    Returns:
        (policy_checks, baseline_comparison, exit_code)
    """
    checks: list[PolicyCheck] = []
    comparison: dict[str, Any] | None = None

    has_mutation_gate = (
        cfg.min_kill_rate is not None
        or cfg.max_inconclusive is not None
        or cfg.max_kill_rate_drop is not None
        or any(p.min_kill_rate is not None or p.max_inconclusive is not None for p in cfg.module_policies)
    )

    if report.mode == "full" and report.baseline_passed is False and has_mutation_gate:
        checks.append(
            PolicyCheck(
                name="baseline-green-gate",
                scope="suite",
                status="inconclusive",
                reason="Baseline test suite failed before mutation testing; mutation quality gates cannot pass cleanly.",
                actual="failed",
                threshold="passed",
            )
        )

    if cfg.fail_on:
        checks.append(_check_static_severity("static-severity-gate", "repository", report.static_findings, cfg.fail_on))

    if report.mode == "static-only":
        if cfg.min_kill_rate is not None:
            checks.append(
                PolicyCheck(
                    name="min-kill-rate",
                    scope="repository",
                    status="inconclusive",
                    reason="Mutation kill-rate gate cannot be verified in `--static-only` mode.",
                    actual="static-only",
                    threshold=cfg.min_kill_rate,
                )
            )
        if cfg.max_inconclusive is not None:
            checks.append(
                PolicyCheck(
                    name="max-inconclusive-mutants",
                    scope="repository",
                    status="inconclusive",
                    reason="Inconclusive-mutant gate cannot be verified in `--static-only` mode.",
                    actual="static-only",
                    threshold=cfg.max_inconclusive,
                )
            )
    else:
        if cfg.min_kill_rate is not None:
            checks.append(_check_kill_rate("min-kill-rate", "repository", report.mutant_results, cfg.min_kill_rate, report.baseline_passed))
        if cfg.max_inconclusive is not None:
            checks.append(_check_inconclusive("max-inconclusive-mutants", "repository", report.mutant_results, cfg.max_inconclusive))

    for pol in cfg.module_policies:
        checks.extend(_evaluate_module_policy(pol, report))

    if baseline_error is not None:
        checks.append(
            PolicyCheck(
                name="baseline-regression-gate",
                scope="baseline",
                status="inconclusive",
                reason=f"Requested baseline could not be loaded: {baseline_error}",
                actual="invalid_or_missing",
                threshold=cfg.max_kill_rate_drop if cfg.max_kill_rate_drop is not None else "valid baseline JSON",
            )
        )
    elif baseline_data is not None:
        comparison, baseline_check = _compare_with_baseline(report, baseline_data, cfg.max_kill_rate_drop)
        if baseline_check is not None:
            checks.append(baseline_check)
        elif report.mode == "static-only" and cfg.max_kill_rate_drop is not None:
            checks.append(
                PolicyCheck(
                    name="baseline-regression-gate",
                    scope="baseline",
                    status="inconclusive",
                    reason="Kill-rate drop gate cannot be verified in `--static-only` mode.",
                    actual="static-only",
                    threshold=cfg.max_kill_rate_drop,
                )
            )

    exit_code = 1 if any(c.status in {"failed", "inconclusive"} for c in checks) else 0
    return checks, comparison, exit_code


def _check_static_severity(
    name: str,
    scope: str,
    findings: list[StaticFinding],
    threshold_str: str,
) -> PolicyCheck:
    try:
        threshold = Severity(threshold_str.lower())
    except ValueError:
        return PolicyCheck(
            name=name,
            scope=scope,
            status="inconclusive",
            reason=f"Invalid fail_on severity `{threshold_str}`.",
            actual=len(findings),
            threshold=threshold_str,
        )
    req_rank = _SEVERITY_RANK[threshold]
    hits = [f for f in findings if _SEVERITY_RANK[f.severity] >= req_rank]
    if hits:
        return PolicyCheck(
            name=name,
            scope=scope,
            status="failed",
            reason=f"{len(hits)} static finding(s) meet or exceed severity `{threshold.value}`.",
            actual=len(hits),
            threshold=f"0 >= {threshold.value}",
        )
    return PolicyCheck(
        name=name,
        scope=scope,
        status="passed",
        reason=f"0 static findings meet or exceed severity `{threshold.value}`.",
        actual=0,
        threshold=f"0 >= {threshold.value}",
    )


def _scoped_kill_rate(mutants: list[MutantResult]) -> tuple[float | None, int, int]:
    return compute_kill_rate(mutants)


def _check_kill_rate(
    name: str,
    scope: str,
    mutants: list[MutantResult],
    min_kill_rate: float,
    baseline_passed: bool | None,
) -> PolicyCheck:
    if baseline_passed is False:
        return PolicyCheck(
            name=name,
            scope=scope,
            status="inconclusive",
            reason="Baseline pytest failed before mutation execution.",
            actual=None,
            threshold=min_kill_rate,
        )
    kr, evaluated_count, inconclusive = _scoped_kill_rate(mutants)
    if kr is None:
        if inconclusive > 0:
            return PolicyCheck(
                name=name,
                scope=scope,
                status="inconclusive",
                reason=f"All {inconclusive} scoped mutant(s) were inconclusive (skipped/error/timeout).",
                actual=None,
                threshold=min_kill_rate,
            )
        return PolicyCheck(
            name=name,
            scope=scope,
            status="inconclusive",
            reason="No evaluated mutants in scope; cannot verify minimum kill rate.",
            actual="n/a",
            threshold=min_kill_rate,
        )
    if kr < min_kill_rate:
        return PolicyCheck(
            name=name,
            scope=scope,
            status="failed",
            reason=(
                f"Kill rate {kr:.1f}% is below required {min_kill_rate:.1f}% "
                f"(timeouts/errors/skipped excluded from kills; inconclusive={inconclusive})."
            ),
            actual=kr,
            threshold=min_kill_rate,
        )
    return PolicyCheck(
        name=name,
        scope=scope,
        status="passed",
        reason=f"Kill rate {kr:.1f}% meets threshold {min_kill_rate:.1f}% across {evaluated_count} evaluated mutant(s).",
        actual=kr,
        threshold=min_kill_rate,
    )


def _check_inconclusive(
    name: str,
    scope: str,
    mutants: list[MutantResult],
    max_inconclusive: int,
) -> PolicyCheck:
    inconclusive = sum(
        1 for m in mutants if m.status in (MutantStatus.TIMEOUT, MutantStatus.ERROR, MutantStatus.SKIPPED)
    )
    if inconclusive > max_inconclusive:
        return PolicyCheck(
            name=name,
            scope=scope,
            status="inconclusive",
            reason=f"{inconclusive} inconclusive mutant(s) (timeout/error/skipped) exceed max_inconclusive={max_inconclusive}.",
            actual=inconclusive,
            threshold=max_inconclusive,
        )
    return PolicyCheck(
        name=name,
        scope=scope,
        status="passed",
        reason=f"Inconclusive mutants ({inconclusive}) within limit ({max_inconclusive}).",
        actual=inconclusive,
        threshold=max_inconclusive,
    )


def _matches_policy_path(rel_file: str, prefixes: tuple[str, ...]) -> bool:
    norm = rel_file.replace("\\", "/").lstrip("./")
    return any(norm == p.rstrip("/") or norm.startswith(p.rstrip("/") + "/") for p in prefixes)


def _evaluate_module_policy(pol: ModulePolicy, report: AnalysisReport) -> list[PolicyCheck]:
    scope = ", ".join(pol.paths)
    checks: list[PolicyCheck] = []

    if pol.fail_on:
        non_import_outside = {
            (lnk.test_file, lnk.test_name)
            for lnk in report.links
            if lnk.link_kind in {"direct_call", "transitive_call"}
            and not _matches_policy_path(lnk.source_file, pol.paths)
        }
        linked_tests = {
            (lnk.test_file, lnk.test_name)
            for lnk in report.links
            if _matches_policy_path(lnk.source_file, pol.paths)
            and (
                lnk.link_kind != "module_import"
                or (lnk.test_file, lnk.test_name) not in non_import_outside
            )
        }
        scoped_findings = [
            f
            for f in report.static_findings
            if _matches_policy_path(f.file, pol.paths) or (f.file, f.test_name) in linked_tests
        ]
        checks.append(_check_static_severity(f"module-policy:{pol.name}:static", scope, scoped_findings, pol.fail_on))

    if report.mode == "static-only":
        if pol.max_inconclusive is not None:
            checks.append(
                PolicyCheck(
                    name=f"module-policy:{pol.name}:inconclusive",
                    scope=scope,
                    status="inconclusive",
                    reason="Module inconclusive-mutant gate cannot be verified in `--static-only` mode.",
                    actual="static-only",
                    threshold=pol.max_inconclusive,
                )
            )
        if pol.min_kill_rate is not None:
            checks.append(
                PolicyCheck(
                    name=f"module-policy:{pol.name}:kill-rate",
                    scope=scope,
                    status="inconclusive",
                    reason="Module kill-rate gate cannot be verified in `--static-only` mode.",
                    actual="static-only",
                    threshold=pol.min_kill_rate,
                )
            )
        return checks

    scoped_mutants = [m for m in report.mutant_results if _matches_policy_path(m.mutant.file, pol.paths)]
    if pol.max_inconclusive is not None:
        checks.append(_check_inconclusive(f"module-policy:{pol.name}:inconclusive", scope, scoped_mutants, pol.max_inconclusive))
    if pol.min_kill_rate is not None:
        checks.append(
            _check_kill_rate(
                f"module-policy:{pol.name}:kill-rate",
                scope,
                scoped_mutants,
                pol.min_kill_rate,
                report.baseline_passed,
            )
        )
    return checks


def _compare_with_baseline(
    report: AnalysisReport,
    baseline_data: dict[str, Any],
    max_kill_rate_drop: float | None,
) -> tuple[dict[str, Any], PolicyCheck | None]:
    prev_summary = baseline_data.get("summary")
    if not isinstance(prev_summary, dict):
        return (
            {
                "baseline_kill_rate_pct": None,
                "current_kill_rate_pct": report.kill_rate,
                "kill_rate_delta_pct": None,
                "static_findings_delta": None,
                "high_findings_delta": None,
            },
            PolicyCheck(
                name="baseline-regression-gate",
                scope="baseline",
                status="inconclusive",
                reason="Baseline JSON is missing a valid `summary` object.",
                actual="invalid_summary",
                threshold="valid baseline JSON",
            ),
        )

    raw_prev_kr = prev_summary.get("mutation_kill_rate_pct")
    if raw_prev_kr is not None and _as_nonbool_float(raw_prev_kr) is None:
        return (
            {
                "baseline_kill_rate_pct": None,
                "current_kill_rate_pct": report.kill_rate,
                "kill_rate_delta_pct": None,
                "static_findings_delta": None,
                "high_findings_delta": None,
            },
            PolicyCheck(
                name="baseline-regression-gate",
                scope="baseline",
                status="inconclusive",
                reason="Baseline `summary.mutation_kill_rate_pct` has a non-numeric type.",
                actual=str(type(raw_prev_kr).__name__),
                threshold="float or null",
            ),
        )
    prev_kr = _as_nonbool_float(raw_prev_kr)

    prev_static = _as_nonbool_int(prev_summary.get("static_findings_total", 0))
    raw_by_sev = prev_summary.get("static_findings_by_severity")
    if raw_by_sev is None and "static_findings_by_severity" not in prev_summary:
        raw_by_sev = {}
    prev_high = _as_nonbool_int(raw_by_sev.get("high", 0)) if isinstance(raw_by_sev, dict) else None

    if prev_static is None or prev_high is None:
        return (
            {
                "baseline_kill_rate_pct": prev_kr,
                "current_kill_rate_pct": report.kill_rate,
                "kill_rate_delta_pct": None,
                "static_findings_delta": None,
                "high_findings_delta": None,
            },
            PolicyCheck(
                name="baseline-regression-gate",
                scope="baseline",
                status="inconclusive",
                reason="Baseline JSON summary has malformed or null static finding metric fields.",
                actual="malformed_summary",
                threshold="valid integer summary counts",
            ),
        )

    curr_static = len(report.static_findings)
    curr_high = sum(1 for f in report.static_findings if f.severity == Severity.HIGH)
    curr_kr = report.kill_rate

    prev_version = str(baseline_data.get("version") or "")
    mut_status = prev_summary.get("mutants_by_status")
    normalized_note: str | None = None
    incompatible_v01 = False

    if isinstance(mut_status, dict):
        k = _as_nonbool_int(mut_status.get("killed", 0))
        s = _as_nonbool_int(mut_status.get("survived", 0))
        t = _as_nonbool_int(mut_status.get("timeout", 0))
        err = _as_nonbool_int(mut_status.get("error", 0))
        skip = _as_nonbool_int(mut_status.get("skipped", 0))
        if None in (k, s, t, err, skip):
            incompatible_v01 = True
        else:
            assert k is not None and s is not None and t is not None and err is not None and skip is not None
            executed = k + s + t
            if executed > 0:
                recomputed = round((k / (executed + err + skip)) * 100.0, 2)
                if prev_kr is not None and abs(recomputed - prev_kr) > 0.05:
                    normalized_note = (
                        f"Normalized historical v{prev_version or 'unknown'} baseline kill rate "
                        f"from {prev_kr:.2f}% to {recomputed:.2f}% under v0.2.0 semantics."
                    )
                    prev_kr = recomputed
    elif prev_version.startswith("0.1.") and prev_kr is not None:
        incompatible_v01 = True

    if incompatible_v01:
        return (
            {
                "baseline_version": prev_version or None,
                "baseline_kill_rate_pct": prev_kr,
                "current_kill_rate_pct": curr_kr,
                "kill_rate_delta_pct": None,
                "static_findings_delta": curr_static - prev_static,
                "high_findings_delta": curr_high - prev_high,
            },
            PolicyCheck(
                name="baseline-regression-gate",
                scope="baseline",
                status="inconclusive",
                reason=(
                    "Baseline v0.1.0 kill rate cannot be normalized to v0.2.0 semantics because "
                    "`summary.mutants_by_status` is missing or malformed (v0.1.0 counted timeouts as killed)."
                ),
                actual=prev_kr,
                threshold="v0.2.0-compatible baseline or `mutants_by_status`",
            ),
        )

    kr_delta = round(curr_kr - prev_kr, 2) if (curr_kr is not None and prev_kr is not None) else None
    comparison: dict[str, Any] = {
        "baseline_kill_rate_pct": prev_kr,
        "current_kill_rate_pct": curr_kr,
        "kill_rate_delta_pct": kr_delta,
        "static_findings_delta": curr_static - prev_static,
        "high_findings_delta": curr_high - prev_high,
    }
    if normalized_note:
        comparison["normalization_note"] = normalized_note

    if max_kill_rate_drop is None or report.mode != "full":
        return comparison, None

    if kr_delta is None:
        return comparison, PolicyCheck(
            name="baseline-regression-gate",
            scope="baseline",
            status="inconclusive",
            reason="Could not compare kill rates because baseline or current run produced no evaluated mutants.",
            actual=curr_kr,
            threshold=prev_kr,
        )

    assert prev_kr is not None and curr_kr is not None
    allowed_min = round(prev_kr - max_kill_rate_drop, 2)
    if -kr_delta > max_kill_rate_drop:
        return comparison, PolicyCheck(
            name="baseline-regression-gate",
            scope="baseline",
            status="failed",
            reason=f"Kill rate dropped from {prev_kr:.1f}% to {curr_kr:.1f}% (delta {kr_delta:+.1f}%, max allowed drop {max_kill_rate_drop:.1f}%).",
            actual=curr_kr,
            threshold=allowed_min,
        )

    norm_suffix = f" ({normalized_note})" if normalized_note else ""
    return comparison, PolicyCheck(
        name="baseline-regression-gate",
        scope="baseline",
        status="passed",
        reason=f"Kill rate delta {kr_delta:+.1f}% vs baseline ({prev_kr:.1f}% -> {curr_kr:.1f}%) within allowed drop {max_kill_rate_drop:.1f}%{norm_suffix}.",
        actual=curr_kr,
        threshold=allowed_min,
    )
