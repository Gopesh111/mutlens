"""Unit tests for P0 static AST test-theater rules (TS001-TS008)."""

from pathlib import Path
import textwrap

from mutlens.analyzer.engine import analyze_static
from mutlens.config import MutLensConfig


def _write_project(tmp_path: Path, source_code: str, test_code: str) -> Path:
    pkg = tmp_path / "mypkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "billing.py").write_text(textwrap.dedent(source_code), encoding="utf-8")

    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_billing.py").write_text(textwrap.dedent(test_code), encoding="utf-8")
    return tmp_path


def test_ts001_assertion_free_test(tmp_path: Path) -> None:
    root = _write_project(
        tmp_path,
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        """
        from mypkg.billing import add

        def test_add_no_assert():
            add(2, 3)

        def test_add_skipped():
            import pytest
            pytest.skip("not ready")
        """,
    )
    res = analyze_static(root, MutLensConfig(static_only=True))
    rule_ids = [(f.rule_id, f.test_name) for f in res.findings]
    assert ("TS001", "test_add_no_assert") in rule_ids
    assert ("TS001", "test_add_skipped") not in rule_ids


def test_ts002_always_true_and_tuple_assert(tmp_path: Path) -> None:
    root = _write_project(
        tmp_path,
        "def double(x: int) -> int:\n    return x * 2\n",
        """
        from mypkg.billing import double

        def test_tuple_bug():
            res = double(4)
            assert (res == 999, "tuple makes this always true")

        def test_literal_true():
            assert True
        """,
    )
    res = analyze_static(root, MutLensConfig(static_only=True))
    ts002 = [f for f in res.findings if f.rule_id == "TS002"]
    assert len(ts002) == 2


def test_ts003_weak_existence_only_assertion(tmp_path: Path) -> None:
    root = _write_project(
        tmp_path,
        "def compute(x: int) -> dict:\n    return {'v': x + 1}\n",
        """
        from mypkg.billing import compute

        def test_weak():
            out = compute(5)
            assert out is not None
            assert isinstance(out, dict)

        def test_strong():
            out = compute(5)
            assert out is not None
            assert out["v"] == 6
        """,
    )
    res = analyze_static(root, MutLensConfig(static_only=True))
    ts003_tests = [f.test_name for f in res.findings if f.rule_id == "TS003"]
    assert ts003_tests == ["test_weak"]


def test_ts004_uncalled_mock_assertion(tmp_path: Path) -> None:
    root = _write_project(
        tmp_path,
        "def run(cb):\n    return cb()\n",
        """
        from unittest.mock import MagicMock
        from mypkg.billing import run

        def test_forgot_parens():
            cb = MagicMock(return_value=10)
            assert run(cb) == 10
            cb.assert_called_once
        """,
    )
    res = analyze_static(root, MutLensConfig(static_only=True))
    assert any(f.rule_id == "TS004" for f in res.findings)


def test_ts005_tautological_and_echo_assertions(tmp_path: Path) -> None:
    root = _write_project(
        tmp_path,
        "def calc(x: int) -> int:\n    return x + 10\n",
        """
        from mypkg.billing import calc

        def test_self_eq():
            val = calc(3)
            assert val == val

        def test_echo_call():
            expected = calc(3)
            assert calc(3) == expected
        """,
    )
    res = analyze_static(root, MutLensConfig(static_only=True))
    ts005 = [f.test_name for f in res.findings if f.rule_id == "TS005"]
    assert set(ts005) == {"test_self_eq", "test_echo_call"}


def test_ts006_and_ts007_mock_theater_vs_external_boundary(tmp_path: Path) -> None:
    root = _write_project(
        tmp_path,
        """
        import requests

        def fetch_price(sku: str) -> float:
            return requests.get(f"https://example.com/{sku}").json()["price"]

        def apply_discount(price: float, pct: float) -> float:
            return price * (1.0 - pct / 100.0)
        """,
        """
        from unittest.mock import MagicMock, patch
        from mypkg.billing import apply_discount, fetch_price

        @patch("mypkg.billing.apply_discount", return_value=80.0)
        def test_apply_discount_self_mock(mock_fn):
            res = apply_discount(100.0, 20.0)
            assert res == 80.0

        def test_mock_only_callback():
            cb = MagicMock()
            cb("hello")
            cb.assert_called_once_with("hello")

        @patch("requests.get")
        def test_external_http_boundary(mock_get):
            mock_get.return_value.json.return_value = {"price": 42.5}
            assert fetch_price("abc") == 42.5
        """,
    )
    res = analyze_static(root, MutLensConfig(static_only=True))
    findings = {(f.rule_id, f.test_name) for f in res.findings}
    assert ("TS007", "test_apply_discount_self_mock") in findings
    assert ("TS006", "test_mock_only_callback") in findings
    # Legitimate external HTTP boundary mock must NOT trigger TS007
    assert ("TS007", "test_external_http_boundary") not in findings


def test_ts008_swallowed_exception_and_inline_suppression(tmp_path: Path) -> None:
    root = _write_project(
        tmp_path,
        "def risky(x: int) -> int:\n    if x < 0:\n        raise ValueError('bad')\n    return x\n",
        """
        from mypkg.billing import risky

        def test_swallow():
            try:
                risky(-1)
            except Exception:
                pass
            assert True

        def test_suppressed():  # mutlens: ignore=TS001
            risky(1)
        """,
    )
    res = analyze_static(root, MutLensConfig(static_only=True))
    rule_ids = {(f.rule_id, f.test_name) for f in res.findings}
    assert ("TS008", "test_swallow") in rule_ids
    assert ("TS002", "test_swallow") in rule_ids
    assert ("TS001", "test_suppressed") not in rule_ids


def test_phase9_audit_false_positive_and_edge_case_regressions(tmp_path: Path) -> None:
    root = _write_project(
        tmp_path,
        """
        import urllib.request

        class Job:
            called = True

        def compute(x: int) -> int:
            return x * 2

        def run_job() -> Job:
            return Job()

        def fetch_url(u: str) -> str:
            return urllib.request.urlopen(u).read().decode()
        """,
        """
        import unittest
        from unittest.mock import patch
        from mypkg.billing import compute, fetch_url, run_job

        class TestUnittestWeak(unittest.TestCase):
            def test_weak_is_not_none(self):
                self.assertIsNotNone(compute(2))

        def test_state_retention_literal_not_tautology():
            rv = []
            rv.append(1)
            rv.pop()
            assert rv == []

        def test_annassign_echo_is_tautology():
            exp: int = compute(3)
            assert compute(3) == exp

        def test_domain_called_attr_not_mock():
            job = run_job()
            assert job.called is True

        def test_raise_assertion_error_counts_as_assertion():
            if compute(2) != 4:
                raise AssertionError("unexpected")

        def test_http_client_patch_not_mock_patch(client):
            client.patch("mypkg.billing", json={})
            assert compute(2) == 4

        @patch("mypkg.billing.urllib.request.urlopen")
        def test_import_site_stdlib_mock_not_self_mock(mock_open):
            mock_open.return_value.read.return_value = b"ok"
            assert fetch_url("https://example.invalid") == "ok"
        """,
    )
    res = analyze_static(root, MutLensConfig(static_only=True))
    pairs = {(f.rule_id, f.test_name) for f in res.findings}
    assert ("TS003", "TestUnittestWeak.test_weak_is_not_none") in pairs
    assert ("TS005", "test_annassign_echo_is_tautology") in pairs
    assert ("TS005", "test_state_retention_literal_not_tautology") not in pairs
    assert ("TS006", "test_domain_called_attr_not_mock") not in pairs
    assert ("TS001", "test_raise_assertion_error_counts_as_assertion") not in pairs
    assert ("TS007", "test_http_client_patch_not_mock_patch") not in pairs
    assert ("TS007", "test_import_site_stdlib_mock_not_self_mock") not in pairs
