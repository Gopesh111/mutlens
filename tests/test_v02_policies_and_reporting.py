"""Tests for MutLens v0.2.0 CI policies, module gates, baseline deltas, TS009 edges, and reporting."""

import json
from pathlib import Path
import textwrap

from mutlens.analyzer.engine import analyze_static
from mutlens.cli import main
from mutlens.config import MutLensConfig
from mutlens.models import (
    AnalysisReport,
    Attribution,
    Confidence,
    MutantResult,
    MutantSpec,
    MutantStatus,
    PolicyCheck,
    Severity,
    StaticFinding,
)
from mutlens.policy import evaluate_policies
from mutlens.reporting import format_json, format_markdown, format_sarif, format_terminal


def test_ts009_variants_false_positives_and_suppression(tmp_path: Path) -> None:
    app = tmp_path / "web"
    app.mkdir()
    (app / "__init__.py").write_text("", encoding="utf-8")
    (app / "handlers.py").write_text(
        textwrap.dedent(
            """
            class Resp:
                def __init__(self, status_code: int, ok: bool, data: dict):
                    self.status_code = status_code
                    self.ok = ok
                    self.data = data

            def create_order(amount: float) -> Resp:
                if amount <= 0:
                    return Resp(422, False, {"err": "invalid"})
                return Resp(201, True, {"total": round(amount * 1.18, 2)})
            """
        ),
        encoding="utf-8",
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_handlers.py").write_text(
        textwrap.dedent(
            """
            import unittest
            from web.handlers import create_order

            def test_ok_flag_only():
                assert create_order(10.0).ok

            def test_with_payload_check_is_clean():
                r = create_order(10.0)
                assert r.status_code == 201
                assert r.data["total"] == 11.8

            def test_validation_error_422_is_clean():
                assert create_order(-1.0).status_code == 422

            def test_suppressed_status_only():  # mutlens: ignore=TS009
                assert create_order(10.0).status_code == 201

            class TestUnittestStatus(unittest.TestCase):
                def test_unittest_status_only(self):
                    self.assertEqual(create_order(10.0).status_code, 201)
            """
        ),
        encoding="utf-8",
    )
    res = analyze_static(tmp_path, MutLensConfig(static_only=True))
    ts009 = {f.test_name for f in res.findings if f.rule_id == "TS009"}
    assert ts009 == {"test_ok_flag_only", "TestUnittestStatus.test_unittest_status_only"}


def test_module_specific_billing_policy_and_timeout_gate(tmp_path: Path) -> None:
    billing = tmp_path / "billing"
    billing.mkdir()
    (billing / "__init__.py").write_text("", encoding="utf-8")
    (billing / "claims.py").write_text(
        "def copay(amount: float) -> float:\n    return round(amount * 0.2, 2)\n",
        encoding="utf-8",
    )
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "__init__.py").write_text("", encoding="utf-8")
    (ui / "labels.py").write_text(
        "def format_badge(code: str) -> str:\n    return code.upper()\n",
        encoding="utf-8",
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_all.py").write_text(
        textwrap.dedent(
            """
            from billing.claims import copay
            from ui.labels import format_badge

            def test_copay_weak():
                assert copay(100.0) is not None

            def test_badge():
                assert format_badge("ok") == "OK"
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        textwrap.dedent(
            """
            [tool.mutlens]
            max_mutants = 10
            timeout_sec = 10.0

            [[tool.mutlens.policies]]
            name = "critical-billing"
            paths = ["billing/"]
            min_kill_rate = 80.0
            fail_on = "medium"
            max_inconclusive = 0
            """
        ),
        encoding="utf-8",
    )

    out_json = tmp_path / "policy_report.json"
    rc = main(["analyze", str(tmp_path), "--format", "json", "--output", str(out_json)])
    assert rc == 1
    data = json.loads(out_json.read_text(encoding="utf-8"))
    checks = {c["name"]: c for c in data["policy_checks"]}
    assert checks["module-policy:critical-billing:static"]["status"] == "failed"
    assert checks["module-policy:critical-billing:kill-rate"]["status"] == "failed"
    assert checks["module-policy:critical-billing:inconclusive"]["status"] == "passed"


def test_inconclusive_policy_rejects_timeouts_and_baseline_regression(tmp_path: Path) -> None:
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(
        json.dumps(
            {
                "tool": "mutlens",
                "version": "0.2.0",
                "summary": {
                    "mutation_kill_rate_pct": 90.0,
                    "static_findings_total": 0,
                    "static_findings_by_severity": {"high": 0, "medium": 0, "low": 0},
                },
            }
        ),
        encoding="utf-8",
    )

    spec = MutantSpec(
        mutant_id="m1",
        operator="AOR",
        file="billing/claims.py",
        module="billing.claims",
        func_name="copay",
        line=2,
        end_line=2,
        original_snippet="amount * 0.2",
        mutated_snippet="amount / 0.2",
        description="Swapped `amount * 0.2` to `amount / 0.2`",
    )
    report = AnalysisReport(
        root_path=str(tmp_path),
        mode="full",
        baseline_passed=True,
        mutant_results=[
            MutantResult(mutant=spec, status=MutantStatus.KILLED, duration_sec=0.1),
            MutantResult(mutant=spec, status=MutantStatus.SURVIVED, duration_sec=0.1),
            MutantResult(mutant=spec, status=MutantStatus.TIMEOUT, duration_sec=1.0),
        ],
    )
    cfg = MutLensConfig(min_kill_rate=50.0, max_inconclusive=0, max_kill_rate_drop=10.0)
    baseline_data = json.loads(baseline_file.read_text(encoding="utf-8"))

    checks, cmp, exit_code = evaluate_policies(report, cfg, baseline_data=baseline_data)
    assert exit_code == 1
    assert cmp["kill_rate_delta_pct"] == -56.67  # 1 / 3 = 33.33% vs 90.0%
    by_name = {c.name: c for c in checks}
    assert by_name["min-kill-rate"].status == "failed"
    assert by_name["max-inconclusive-mutants"].status == "inconclusive"
    assert by_name["baseline-regression-gate"].status == "failed"


def test_all_report_formats_render_v02_fields(tmp_path: Path) -> None:
    finding = StaticFinding(
        rule_id="TS009",
        rule_name="status-only-assertion",
        severity=Severity.LOW,
        file="tests/test_api.py",
        line=10,
        end_line=10,
        test_name="test_status_only",
        message="Checks only status code.",
        evidence="assert resp.status_code == 200",
        remediation="Check response payload.",
        evidence_kind="structural_pattern",
    )
    attr = Attribution(
        mutant_id="abc123",
        source_file="shop/billing.py",
        func_name="compute_tax",
        line=4,
        operator="AOR",
        mutation_description="Swapped `subtotal * 0.18` to `subtotal / 0.18`",
        suspected_category="status_only_assertion",
        confidence=Confidence.MEDIUM,
        summary="Suspected status-only check in `test_status_only`.",
        evidence=("Linked via `transitive_call`.",),
        related_findings=(finding,),
        related_tests=("tests/test_api.py::test_status_only",),
        evidence_kind="heuristic_inference",
        next_step="Assert concrete payload values computed by `compute_tax`.",
    )
    report = AnalysisReport(
        root_path=str(tmp_path),
        mode="full",
        test_files_scanned=1,
        test_functions_scanned=1,
        source_files_indexed=1,
        static_findings=[finding],
        attributions=[attr],
        baseline_passed=True,
        baseline_comparison={
            "baseline_kill_rate_pct": 80.0,
            "current_kill_rate_pct": 50.0,
            "kill_rate_delta_pct": -30.0,
            "static_findings_delta": 1,
            "high_findings_delta": 0,
        },
        policy_checks=[
            PolicyCheck(
                name="min-kill-rate",
                scope="repository",
                status="failed",
                reason="Kill rate 50.0% below 80.0%",
                actual=50.0,
                threshold=80.0,
            )
        ],
    )

    term = format_terminal(report, verbose=True)
    assert "Correlated Suspects, Not Causal Proof" in term
    assert "Next: Assert concrete payload values" in term
    assert "[Policy Checks]" in term
    assert "[Baseline Comparison]" in term

    md = format_markdown(report)
    assert "## Policy Checks" in md
    assert "## Baseline Comparison" in md
    assert "Investigate Next:" in md

    parsed_json = json.loads(format_json(report))
    assert parsed_json["policy_checks"][0]["status"] == "failed"
    assert parsed_json["attributions"][0]["next_step"]

    sarif = json.loads(format_sarif(report))
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert {"TS009", "MUT-SURVIVED", "MUT-POLICY-FAILED"}.issubset(set(rule_ids))
