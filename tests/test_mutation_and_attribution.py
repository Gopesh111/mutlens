"""Tests for P1 mutation operators, isolated runner, and evidence-based attribution."""

from pathlib import Path
import textwrap

from mutlens.analyzer.engine import analyze_static
from mutlens.attribution.correlator import attribute_survivors
from mutlens.config import MutLensConfig
from mutlens.models import Confidence, MutantStatus
from mutlens.mutation.operators import generate_mutants
from mutlens.mutation.runner import run_mutations


def _create_repo(tmp_path: Path, src_code: str, test_code: str) -> Path:
    pkg = tmp_path / "app"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "calc.py").write_text(textwrap.dedent(src_code), encoding="utf-8")

    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_calc.py").write_text(textwrap.dedent(test_code), encoding="utf-8")
    return tmp_path


def test_mutation_operators_cover_all_conservative_types(tmp_path: Path) -> None:
    root = _create_repo(
        tmp_path,
        """
        def evaluate(x: int, flag: bool) -> int:
            if x >= 10 and not flag:
                return x + 5
            if x < 0:
                raise ValueError("negative")
            return 0
        """,
        "from app.calc import evaluate\n\ndef test_ok():\n    assert evaluate(10, False) == 15\n",
    )
    cfg = MutLensConfig()
    static_res = analyze_static(root, cfg)
    mutants = generate_mutants(static_res.parsed_sources, max_mutants=50)
    ops = {m.spec.operator for m in mutants}
    assert {"ROR", "BCR", "AOR", "CBR", "RVR", "ESR"}.issubset(ops)


def test_runner_kills_strong_tests_and_preserves_original_files(tmp_path: Path) -> None:
    src_text = textwrap.dedent(
        """
        def discount(price: int, threshold: int) -> int:
            if price >= threshold:
                return price - 10
            return price
        """
    )
    root = _create_repo(
        tmp_path,
        src_text,
        """
        from app.calc import discount

        def test_discount_boundaries():
            assert discount(100, 100) == 90
            assert discount(99, 100) == 99
            assert discount(150, 100) == 140
        """,
    )
    cfg = MutLensConfig(max_mutants=20, timeout_sec=10.0)
    static_res = analyze_static(root, cfg)
    mutants = generate_mutants(static_res.parsed_sources, max_mutants=cfg.max_mutants)
    results, baseline_ok, _ = run_mutations(
        root=root,
        mutants=mutants,
        links=static_res.links,
        all_test_files=[t.rel_path for t in static_res.parsed_tests],
        cfg=cfg,
    )
    assert baseline_ok is True
    assert results
    assert all(r.status == MutantStatus.KILLED for r in results)
    # Original file remains completely untouched
    assert (root / "app" / "calc.py").read_text(encoding="utf-8") == src_text


def test_runner_skips_when_baseline_fails(tmp_path: Path) -> None:
    root = _create_repo(
        tmp_path,
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        "from app.calc import add\n\ndef test_broken():\n    assert add(1, 1) == 999\n",
    )
    cfg = MutLensConfig(max_mutants=10)
    static_res = analyze_static(root, cfg)
    mutants = generate_mutants(static_res.parsed_sources, max_mutants=10)
    results, baseline_ok, notes = run_mutations(
        root=root,
        mutants=mutants,
        links=static_res.links,
        all_test_files=[t.rel_path for t in static_res.parsed_tests],
        cfg=cfg,
    )
    assert baseline_ok is False
    assert all(r.status == MutantStatus.SKIPPED for r in results)
    assert notes


def test_runner_handles_infinite_loop_timeout(tmp_path: Path) -> None:
    root = _create_repo(
        tmp_path,
        """
        def loop_until(limit: int) -> int:
            i = 0
            while i < limit:
                i = i + 1
            return i
        """,
        "from app.calc import loop_until\n\ndef test_loop():\n    assert loop_until(3) == 3\n",
    )
    cfg = MutLensConfig(max_mutants=15, timeout_sec=1.0)
    static_res = analyze_static(root, cfg)
    mutants = generate_mutants(static_res.parsed_sources, max_mutants=15)
    results, baseline_ok, _ = run_mutations(
        root=root,
        mutants=mutants,
        links=static_res.links,
        all_test_files=[t.rel_path for t in static_res.parsed_tests],
        cfg=cfg,
    )
    assert baseline_ok is True
    # `i + 1` -> `i - 1` (AOR) creates an infinite loop caught via TIMEOUT,
    # while non-looping `return None` (RVR) must still be KILLED even when
    # Python/pytest startup exceeds 1.0s.
    assert any(r.status == MutantStatus.TIMEOUT and r.mutant.operator == "AOR" for r in results)
    assert any(r.status == MutantStatus.KILLED and r.mutant.operator == "RVR" for r in results)


def test_attribution_links_self_mock_and_weak_assert_with_confidence(tmp_path: Path) -> None:
    root = _create_repo(
        tmp_path,
        """
        def compute_fee(amount: int) -> int:
            if amount >= 100:
                return amount + 20
            return amount
        """,
        """
        from unittest.mock import patch
        from app.calc import compute_fee

        @patch("app.calc.compute_fee", return_value=120)
        def test_compute_fee_self_mock(mock_fn):
            res = compute_fee(100)
            assert res == 120
        """,
    )
    cfg = MutLensConfig(max_mutants=15, timeout_sec=10.0)
    static_res = analyze_static(root, cfg)
    mutants = generate_mutants(static_res.parsed_sources, max_mutants=15)
    results, baseline_ok, _ = run_mutations(
        root=root,
        mutants=mutants,
        links=static_res.links,
        all_test_files=[t.rel_path for t in static_res.parsed_tests],
        cfg=cfg,
    )
    assert baseline_ok is True
    assert any(r.status == MutantStatus.SURVIVED for r in results)

    attrs = attribute_survivors(results, static_res.findings, static_res.links)
    assert attrs
    assert all(a.confidence == Confidence.HIGH for a in attrs)
    assert all(a.suspected_category == "self_target_or_internal_mocking" for a in attrs)


def test_attribution_does_not_falsely_blame_is_not_none_for_rvr(tmp_path: Path) -> None:
    root = _create_repo(
        tmp_path,
        """
        def score(x: int) -> int:
            return x + 10
        """,
        """
        from app.calc import score

        def test_weak_not_none():
            out = score(5)
            assert out is not None
        """,
    )
    cfg = MutLensConfig(max_mutants=10, timeout_sec=10.0)
    static_res = analyze_static(root, cfg)
    mutants = generate_mutants(static_res.parsed_sources, max_mutants=10)
    results, baseline_ok, _ = run_mutations(
        root=root,
        mutants=mutants,
        links=static_res.links,
        all_test_files=[t.rel_path for t in static_res.parsed_tests],
        cfg=cfg,
    )
    assert baseline_ok is True
    by_op = {r.mutant.operator: r.status for r in results}
    # `return None` MUST be killed by `assert out is not None`, while `x + 10` -> `x - 10` survives!
    assert by_op["RVR"] == MutantStatus.KILLED
    assert by_op["AOR"] == MutantStatus.SURVIVED

    attrs = attribute_survivors(results, static_res.findings, static_res.links)
    assert len(attrs) == 1
    assert attrs[0].operator == "AOR"
    assert attrs[0].suspected_category == "weak_existence_assertion"
    assert attrs[0].confidence == Confidence.MEDIUM


def test_attribution_links_mocked_internal_helper_to_ts007_high_confidence(tmp_path: Path) -> None:
    root = _create_repo(
        tmp_path,
        """
        def _tier_bonus(points: int) -> int:
            if points >= 500:
                return 25
            return 0

        def total_credit(base: int, points: int) -> int:
            return base + _tier_bonus(points)
        """,
        """
        from unittest.mock import patch
        from app.calc import total_credit

        @patch("app.calc._tier_bonus", return_value=25)
        def test_total_credit(mock_bonus):
            assert total_credit(100, 600) == 125
        """,
    )
    cfg = MutLensConfig(max_mutants=15, timeout_sec=10.0)
    static_res = analyze_static(root, cfg)
    mutants = generate_mutants(
        static_res.parsed_sources,
        max_mutants=15,
        preferred_symbols_by_file={"app/calc.py": {"total_credit", "_tier_bonus"}},
    )
    results, baseline_ok, _ = run_mutations(
        root=root,
        mutants=mutants,
        links=static_res.links,
        all_test_files=[t.rel_path for t in static_res.parsed_tests],
        cfg=cfg,
    )
    assert baseline_ok is True
    attrs = attribute_survivors(results, static_res.findings, static_res.links)
    helper_attrs = [a for a in attrs if a.func_name == "_tier_bonus"]
    assert helper_attrs
    assert all(a.confidence == Confidence.HIGH for a in helper_attrs)
    assert all(a.suspected_category == "self_target_or_internal_mocking" for a in helper_attrs)
