"""Phase 3 feedback-driven regression scenarios for MutLens v0.2.0 evolution.

These tests capture realistic developer-feedback scenarios around:
1. HTTP 200 / status-only API assertions (`TS009`)
2. Cross-module and re-exported internal business-logic mocks (`TS007`)
3. Excessive internal collaborator mocking (`TS010`) vs. legitimate external boundaries
4. Genuine business-logic assertions and killed mutants
5. Legitimate health/404 status tests and suppressed smoke tests (false-positive guards)
6. Honest handling of timeouts/inconclusive mutants in quality gates (`kill_rate`)
7. Static uncertainty under dynamic dispatch / dependency injection
"""

from pathlib import Path
import textwrap

from mutlens.analyzer.engine import analyze_static
from mutlens.attribution.correlator import attribute_survivors
from mutlens.config import MutLensConfig
from mutlens.models import Confidence, MutantResult, MutantSpec, MutantStatus
from mutlens.mutation.operators import generate_mutants
from mutlens.mutation.runner import run_mutations


def _create_layered_api_project(tmp_path: Path, test_code: str) -> Path:
    app = tmp_path / "shop"
    app.mkdir()
    (app / "__init__.py").write_text("", encoding="utf-8")
    (app / "billing.py").write_text(
        textwrap.dedent(
            """
            def compute_tax(subtotal: float) -> float:
                if subtotal < 0:
                    raise ValueError("subtotal cannot be negative")
                return round(subtotal * 0.18, 2)

            def compute_total(subtotal: float) -> float:
                return round(subtotal + compute_tax(subtotal), 2)
            """
        ),
        encoding="utf-8",
    )
    (app / "policy.py").write_text(
        textwrap.dedent(
            """
            def check_eligibility(amount: float) -> bool:
                return amount >= 10.0
            """
        ),
        encoding="utf-8",
    )
    (app / "api.py").write_text(
        textwrap.dedent(
            """
            import json
            import urllib.request
            from shop.billing import compute_total
            from shop.policy import check_eligibility

            class Response:
                def __init__(self, status_code: int, payload: dict):
                    self.status_code = status_code
                    self._payload = payload

                def json(self) -> dict:
                    return self._payload

            def health_endpoint() -> Response:
                return Response(200, {"ok": True})

            def get_order_endpoint(order_id: str) -> Response:
                if order_id == "missing":
                    return Response(404, {"error": "not found"})
                return Response(200, {"order_id": order_id})

            def checkout_endpoint(subtotal: float) -> Response:
                if not check_eligibility(subtotal):
                    return Response(422, {"error": "below minimum"})
                total = compute_total(subtotal)
                return Response(200, {"total": total})

            def notify_gateway_endpoint(subtotal: float) -> Response:
                total = compute_total(subtotal)
                with urllib.request.urlopen("https://pay.example.invalid/charge") as res:
                    payload = json.loads(res.read().decode("utf-8"))
                return Response(200, {"total": total, "ref": payload["ref"]})
            """
        ),
        encoding="utf-8",
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_api.py").write_text(textwrap.dedent(test_code), encoding="utf-8")
    return tmp_path


def test_scenario_1_and_5_status_only_api_assertion_and_surviving_mutant(tmp_path: Path) -> None:
    root = _create_layered_api_project(
        tmp_path,
        """
        from shop.api import checkout_endpoint

        def test_checkout_status_only():
            resp = checkout_endpoint(100.0)
            assert resp.status_code == 200
        """,
    )
    cfg = MutLensConfig(max_mutants=20, timeout_sec=10.0)
    static_res = analyze_static(root, cfg)

    assert any(f.rule_id == "TS009" and f.test_name == "test_checkout_status_only" for f in static_res.findings)

    mutants = generate_mutants(
        static_res.parsed_sources,
        max_mutants=20,
        preferred_symbols_by_file={"shop/billing.py": {"compute_tax", "compute_total"}},
    )
    results, baseline_ok, _ = run_mutations(
        root=root,
        mutants=mutants,
        links=static_res.links,
        all_test_files=[t.rel_path for t in static_res.parsed_tests],
        cfg=cfg,
    )
    assert baseline_ok is True
    tax_aor = [r for r in results if r.mutant.func_name == "compute_tax" and r.mutant.operator == "AOR"]
    assert tax_aor and all(r.status == MutantStatus.SURVIVED for r in tax_aor)

    attrs = attribute_survivors(results, static_res.findings, static_res.links)
    tax_attr = next((a for a in attrs if a.func_name == "compute_tax" and a.operator == "AOR"), None)
    assert tax_attr is not None
    assert tax_attr.suspected_category == "status_only_assertion"
    assert tax_attr.confidence in {Confidence.MEDIUM, Confidence.HIGH}
    assert tax_attr.next_step


def test_scenario_2_cross_module_internal_collaborator_mock(tmp_path: Path) -> None:
    root = _create_layered_api_project(
        tmp_path,
        """
        from unittest.mock import patch
        from shop.api import checkout_endpoint

        @patch("shop.api.compute_total", return_value=118.0)
        def test_checkout_mocks_imported_billing(mock_total):
            resp = checkout_endpoint(100.0)
            assert resp.status_code == 200
            assert resp.json()["total"] == 118.0

        @patch("shop.billing.compute_tax", return_value=18.0)
        def test_checkout_mocks_transitive_billing_module(mock_tax):
            resp = checkout_endpoint(100.0)
            assert resp.status_code == 200
            assert resp.json()["total"] == 118.0
        """,
    )
    cfg = MutLensConfig(max_mutants=20, timeout_sec=10.0)
    static_res = analyze_static(root, cfg)

    ts007_tests = {f.test_name for f in static_res.findings if f.rule_id == "TS007"}
    assert "test_checkout_mocks_imported_billing" in ts007_tests
    assert "test_checkout_mocks_transitive_billing_module" in ts007_tests


def test_scenario_3_excessive_internal_mock_chain_vs_external_boundary(tmp_path: Path) -> None:
    root = _create_layered_api_project(
        tmp_path,
        """
        from unittest.mock import patch
        from shop.api import checkout_endpoint, notify_gateway_endpoint

        @patch("shop.policy.check_eligibility", return_value=True)
        @patch("shop.billing.compute_total", return_value=118.0)
        def test_checkout_excessive_internal_mocks(mock_total, mock_elig):
            resp = checkout_endpoint(100.0)
            assert resp.status_code == 200
            assert resp.json()["total"] == 118.0

        @patch("urllib.request.urlopen")
        def test_notify_mocks_only_external_http_boundary(mock_urlopen):
            mock_urlopen.return_value.__enter__.return_value.read.return_value = b'{"ref": "pay_123"}'
            resp = notify_gateway_endpoint(100.0)
            assert resp.status_code == 200
            assert resp.json() == {"total": 118.0, "ref": "pay_123"}
        """,
    )
    cfg = MutLensConfig(static_only=True)
    static_res = analyze_static(root, cfg)

    ts010_tests = {f.test_name for f in static_res.findings if f.rule_id == "TS010"}
    assert "test_checkout_excessive_internal_mocks" in ts010_tests
    assert "test_notify_mocks_only_external_http_boundary" not in ts010_tests
    assert not any(
        f.test_name == "test_notify_mocks_only_external_http_boundary"
        for f in static_res.findings
    )


def test_scenario_4_and_6_strong_business_logic_and_killed_mutants(tmp_path: Path) -> None:
    root = _create_layered_api_project(
        tmp_path,
        """
        from shop.api import checkout_endpoint

        def test_checkout_validates_business_values():
            ok = checkout_endpoint(100.0)
            assert ok.status_code == 200
            assert ok.json()["total"] == 118.0

            low = checkout_endpoint(5.0)
            assert low.status_code == 422
        """,
    )
    cfg = MutLensConfig(max_mutants=20, timeout_sec=10.0)
    static_res = analyze_static(root, cfg)
    assert static_res.findings == []

    mutants = generate_mutants(
        static_res.parsed_sources,
        max_mutants=20,
        preferred_symbols_by_file={"shop/billing.py": {"compute_tax", "compute_total"}},
    )
    results, baseline_ok, _ = run_mutations(
        root=root,
        mutants=mutants,
        links=static_res.links,
        all_test_files=[t.rel_path for t in static_res.parsed_tests],
        cfg=cfg,
    )
    assert baseline_ok is True
    tax_aor = [r for r in results if r.mutant.func_name == "compute_tax" and r.mutant.operator == "AOR"]
    assert tax_aor and all(r.status == MutantStatus.KILLED for r in tax_aor)


def test_scenario_7_legitimate_smoke_and_status_contract_tests_not_flagged(tmp_path: Path) -> None:
    root = _create_layered_api_project(
        tmp_path,
        """
        from shop.api import get_order_endpoint, health_endpoint

        def test_health_returns_200():
            assert health_endpoint().status_code == 200

        def test_missing_order_returns_404():
            resp = get_order_endpoint("missing")
            assert resp.status_code == 404

        def test_startup_smoke():  # mutlens: ignore=TS001
            health_endpoint()
        """,
    )
    res = analyze_static(root, MutLensConfig(static_only=True))
    assert res.findings == []


def test_scenario_6_timeouts_do_not_inflate_kill_rate() -> None:
    from mutlens.models import AnalysisReport

    spec = MutantSpec(
        mutant_id="m1",
        operator="AOR",
        file="pkg/mod.py",
        module="pkg.mod",
        func_name="f",
        line=1,
        end_line=1,
        original_snippet="a + b",
        mutated_snippet="a - b",
        description="a + b -> a - b",
    )
    report = AnalysisReport(
        root_path=".",
        mode="full",
        mutant_results=[
            MutantResult(mutant=spec, status=MutantStatus.KILLED, duration_sec=0.1),
            MutantResult(mutant=spec, status=MutantStatus.SURVIVED, duration_sec=0.1),
            MutantResult(mutant=spec, status=MutantStatus.TIMEOUT, duration_sec=1.0),
            MutantResult(mutant=spec, status=MutantStatus.TIMEOUT, duration_sec=1.0),
        ],
    )
    # Timeouts must never count as KILLED (1 killed out of 4 evaluated = 25.0%, not 75.0%)
    assert report.kill_rate == 25.0
    summary = report.summary_dict()
    assert summary["inconclusive_mutants_total"] == 2


def test_scenario_8_dynamic_di_uncertainty_does_not_overclaim(tmp_path: Path) -> None:
    pkg = tmp_path / "svc"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "runner.py").write_text(
        textwrap.dedent(
            """
            def execute_step(handler, x: int) -> int:
                fn = getattr(handler, "run")
                return fn(x)
            """
        ),
        encoding="utf-8",
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_runner.py").write_text(
        textwrap.dedent(
            """
            from unittest.mock import MagicMock
            from svc.runner import execute_step

            def test_dynamic_handler_dispatch():
                handler = MagicMock()
                handler.run.return_value = 42
                assert execute_step(handler, 1) == 42
            """
        ),
        encoding="utf-8",
    )
    res = analyze_static(tmp_path, MutLensConfig(static_only=True))
    # Static analysis must not falsely claim TS007 self-mocking on dynamic getattr dispatch
    assert not any(f.rule_id == "TS007" for f in res.findings)
    assert not any(f.rule_id == "TS010" for f in res.findings)
