"""Regression and CLI integration tests for v0.2.0 release blockers and security hardening."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import time

import pytest

from mutlens.analyzer.engine import analyze_static
from mutlens.attribution.correlator import attribute_survivors
from mutlens.cli import main
from mutlens.config import MutLensConfig
from mutlens.models import (
    AnalysisReport,
    Confidence,
    MutantResult,
    MutantSpec,
    MutantStatus,
    Severity,
    StaticFinding,
)
from mutlens.mutation.operators import generate_mutants
from mutlens.mutation.runner import _build_isolated_env, _copy_project_for_isolation, run_mutations
from mutlens.policy import evaluate_policies


def _write_repo(
    root: Path,
    sources: dict[str, str],
    tests: dict[str, str],
    pyproject: str | None = None,
) -> Path:
    for rel, body in sources.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body).lstrip("\n"), encoding="utf-8")
    for rel, body in tests.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body).lstrip("\n"), encoding="utf-8")
    if pyproject is not None:
        (root / "pyproject.toml").write_text(textwrap.dedent(pyproject).lstrip("\n"), encoding="utf-8")
    return root


def test_crit1_segment_safe_external_boundary_prefix_matching(tmp_path: Path) -> None:
    root = _write_repo(
        tmp_path,
        {
            "open_billing/__init__.py": "",
            "open_billing/engine.py": "def calc_tax(x: float) -> float:\n    return x * 0.18\n",
            "logging_utils/__init__.py": "",
            "logging_utils/audit.py": "def emit_record(x: str) -> str:\n    return x.upper()\n",
            "random_forest/__init__.py": "",
            "random_forest/model.py": "def predict(x: float) -> float:\n    return x + 1.0\n",
            "requests_client/__init__.py": "",
            "requests_client/api.py": "def send(x: str) -> str:\n    return x\n",
            "socket_server/__init__.py": "",
            "socket_server/handler.py": "def handle(x: int) -> int:\n    return x * 2\n",
            "external_caller/__init__.py": "",
            "external_caller/io.py": (
                "import logging, random, requests, socket\n"
                "def ping() -> int:\n"
                "    with open('dummy.txt') as f:\n"
                "        return len(f.read())\n"
            ),
        },
        {
            "tests/test_prefixes.py": """
            import logging
            import random
            from unittest.mock import patch
            from open_billing.engine import calc_tax
            from logging_utils.audit import emit_record
            from random_forest.model import predict
            from requests_client.api import send
            from socket_server.handler import handle
            from external_caller.io import ping

            @patch("open_billing.engine.calc_tax", return_value=1.0)
            def test_open_billing(m):
                assert calc_tax(10.0) == 1.0

            @patch("logging_utils.audit.emit_record", return_value="OK")
            def test_logging_utils(m):
                assert emit_record("a") == "OK"

            @patch("random_forest.model.predict", return_value=2.0)
            def test_random_forest(m):
                assert predict(1.0) == 2.0

            @patch("requests_client.api.send", return_value="x")
            def test_requests_client(m):
                assert send("a") == "x"

            @patch("socket_server.handler.handle", return_value=4)
            def test_socket_server(m):
                assert handle(2) == 4

            @patch("builtins.open")
            @patch("requests.get")
            @patch("logging.info")
            @patch("random.randint", return_value=1)
            @patch("socket.socket")
            def test_real_external_boundaries(m_sock, m_rand, m_log, m_req, m_open):
                assert ping() >= 0
            """,
        },
    )

    res = analyze_static(root, MutLensConfig(static_only=True))
    ts007_tests = {f.test_name for f in res.findings if f.rule_id == "TS007"}
    assert ts007_tests == {
        "test_open_billing",
        "test_logging_utils",
        "test_random_forest",
        "test_requests_client",
        "test_socket_server",
    }
    assert not any(f.test_name == "test_real_external_boundaries" and f.rule_id in {"TS007", "TS010"} for f in res.findings)


def test_crit2_and_crit3_invalid_missing_corrupt_malformed_baselines(tmp_path: Path) -> None:
    root = _write_repo(
        tmp_path,
        {"pkg/__init__.py": "", "pkg/ops.py": "def inc(x: int) -> int:\n    return x + 1\n"},
        {"tests/test_ops.py": "from pkg.ops import inc\ndef test_inc():\n    assert inc(1) == 2\n"},
    )
    out_json = root / "out.json"
    out_md = root / "out.md"
    out_sarif = root / "out.sarif"

    # 1. Missing baseline JSON
    rc_missing = main([
        "analyze", str(root), "--static-only",
        "--baseline", str(root / "missing.json"),
        "--max-kill-rate-drop", "5.0",
        "--format", "json", "--output", str(out_json),
    ])
    assert rc_missing == 1
    d_missing = json.loads(out_json.read_text(encoding="utf-8"))
    assert any(c["name"] == "baseline-regression-gate" and c["status"] == "inconclusive" for c in d_missing["policy_checks"])

    # 2. Corrupt JSON baseline
    corrupt = root / "corrupt.json"
    corrupt.write_text("{bad json", encoding="utf-8")
    rc_corrupt = main(["analyze", str(root), "--static-only", "--baseline", str(corrupt)])
    assert rc_corrupt == 1

    # 3. Non-MutLens JSON baseline
    wrong_tool = root / "wrong.json"
    wrong_tool.write_text(json.dumps({"tool": "other", "summary": {}}), encoding="utf-8")
    assert main(["analyze", str(root), "--static-only", "--baseline", str(wrong_tool)]) == 1

    # 4. Null / malformed summary metrics must never crash with TypeError
    malformed = root / "malformed.json"
    malformed.write_text(
        json.dumps({
            "tool": "mutlens",
            "version": "0.2.0",
            "summary": {
                "mutation_kill_rate_pct": 80.0,
                "static_findings_total": None,
                "static_findings_by_severity": {"high": None},
            },
        }),
        encoding="utf-8",
    )
    rc_mal = main(["analyze", str(root), "--static-only", "--baseline", str(malformed), "--format", "markdown", "--output", str(out_md)])
    assert rc_mal == 1
    assert "Baseline Comparison" in out_md.read_text(encoding="utf-8")

    rc_sarif = main(["analyze", str(root), "--static-only", "--baseline", str(malformed), "--format", "sarif", "--output", str(out_sarif)])
    assert rc_sarif == 1
    sarif_doc = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert any(r["ruleId"] == "MUT-POLICY-FAILED" for r in sarif_doc["runs"][0]["results"])


def test_crit4_v01_baseline_normalization_and_rejection(tmp_path: Path) -> None:
    root = _write_repo(
        tmp_path,
        {"pkg/__init__.py": "", "pkg/ops.py": "def inc(x: int) -> int:\n    return x + 1\n"},
        {"tests/test_ops.py": "from pkg.ops import inc\ndef test_inc():\n    assert inc(1) == 2\n"},
    )
    out_json = root / "report.json"

    # Case A: v0.1.0 baseline with mutants_by_status -> normalized from 100.0% (1 killed + 1 timeout) to 50.0%
    v01_with_counts = root / "v01_counts.json"
    v01_with_counts.write_text(
        json.dumps({
            "tool": "mutlens",
            "version": "0.1.0",
            "summary": {
                "mutation_kill_rate_pct": 100.0,
                "mutants_by_status": {"killed": 1, "survived": 0, "timeout": 1, "error": 0, "skipped": 0},
                "static_findings_total": 0,
                "static_findings_by_severity": {"high": 0, "medium": 0, "low": 0},
            },
        }),
        encoding="utf-8",
    )
    rc_norm = main([
        "analyze", str(root),
        "--baseline", str(v01_with_counts),
        "--max-kill-rate-drop", "5.0",
        "--format", "json", "--output", str(out_json),
    ])
    assert rc_norm == 0
    d_norm = json.loads(out_json.read_text(encoding="utf-8"))
    assert d_norm["baseline_comparison"]["baseline_kill_rate_pct"] == 50.0
    assert "normalization_note" in d_norm["baseline_comparison"]

    # Case B: v0.1.0 baseline without mutants_by_status -> rejected explicitly as inconclusive
    v01_no_counts = root / "v01_nocounts.json"
    v01_no_counts.write_text(
        json.dumps({
            "tool": "mutlens",
            "version": "0.1.0",
            "summary": {
                "mutation_kill_rate_pct": 100.0,
                "static_findings_total": 0,
                "static_findings_by_severity": {"high": 0, "medium": 0, "low": 0},
            },
        }),
        encoding="utf-8",
    )
    rc_rej = main([
        "analyze", str(root),
        "--baseline", str(v01_no_counts),
        "--max-kill-rate-drop", "5.0",
        "--format", "json", "--output", str(out_json),
    ])
    assert rc_rej == 1
    d_rej = json.loads(out_json.read_text(encoding="utf-8"))
    gate = next(c for c in d_rej["policy_checks"] if c["name"] == "baseline-regression-gate")
    assert gate["status"] == "inconclusive"
    assert "v0.1.0" in gate["reason"]


def test_crit5_static_only_and_zero_mutant_module_scopes_cannot_pass(tmp_path: Path) -> None:
    root = _write_repo(
        tmp_path,
        {
            "a_first/__init__.py": "",
            "a_first/early.py": "\n".join(
                f"def f_{i}(x: int) -> int:\n    return x + {i}\n" for i in range(6)
            ),
            "billing/__init__.py": "",
            "billing/claims.py": "def copay(x: float) -> float:\n    return x * 0.2\n",
        },
        {
            "tests/test_all.py": """
            from a_first.early import f_0
            from billing.claims import copay

            def test_ok():
                assert f_0(1) == 1
                assert copay(10.0) == 2.0
            """,
        },
        pyproject="""
        [tool.mutlens]
        [[tool.mutlens.policies]]
        name = "critical-billing"
        paths = ["billing/"]
        min_kill_rate = 85.0
        """,
    )

    # 1. Global --min-kill-rate in --static-only must return inconclusive (exit 1)
    rc_static_global = main(["analyze", str(root), "--static-only", "--min-kill-rate", "80.0"])
    assert rc_static_global == 1

    # 2. Module policy min_kill_rate in --static-only must return inconclusive (exit 1)
    out_json = root / "static_pol.json"
    rc_static_mod = main(["analyze", str(root), "--static-only", "--format", "json", "--output", str(out_json)])
    assert rc_static_mod == 1
    d_mod = json.loads(out_json.read_text(encoding="utf-8"))
    assert any(c["name"] == "module-policy:critical-billing:kill-rate" and c["status"] == "inconclusive" for c in d_mod["policy_checks"])

    # 3. Diff-scoped full run leaving 0 mutants in billing/ cannot pass billing min_kill_rate=85
    #    Simulate zero mutants in billing/ via unit-scoped policy evaluation and via CLI --source a_first
    out_zero = root / "zero_billing.json"
    rc_zero = main([
        "analyze", str(root), "--source", "a_first", "--max-mutants", "2",
        "--format", "json", "--output", str(out_zero),
    ])
    assert rc_zero == 1
    d_zero = json.loads(out_zero.read_text(encoding="utf-8"))
    chk = next(c for c in d_zero["policy_checks"] if c["name"] == "module-policy:critical-billing:kill-rate")
    assert chk["status"] == "inconclusive"


def test_crit6_correlator_filters_by_executed_tests_only(tmp_path: Path) -> None:
    root = _write_repo(
        tmp_path,
        {
            "shop/__init__.py": "",
            "shop/calc.py": """
            MY_CONST = 42

            def calc_discount(x: int) -> int:
                if x >= 10:
                    return x - 2
                return x
            """,
        },
        {
            "tests/test_calc.py": """
            from shop.calc import MY_CONST, calc_discount

            def test_strong():
                assert calc_discount(10) == 8

            def test_weak_const_only():
                _ = MY_CONST
            """,
        },
    )
    cfg = MutLensConfig(max_mutants=10, timeout_sec=10.0)
    sres = analyze_static(root, cfg)
    muts = generate_mutants(sres.parsed_sources, max_mutants=10)
    mres, base_ok, _ = run_mutations(root, muts, sres.links, [t.rel_path for t in sres.parsed_tests], cfg)
    assert base_ok is True
    attrs = attribute_survivors(mres, sres.findings, sres.links)
    assert attrs
    for a in attrs:
        assert "tests/test_calc.py::test_weak_const_only" not in a.related_tests
        assert a.related_tests == ("tests/test_calc.py::test_strong",)
        assert a.suspected_category == "missing_edge_case_or_equivalent_mutant"


def test_high1_lazy_mutant_generation_scales_with_max_mutants(tmp_path: Path) -> None:
    sources = {"big/__init__.py": ""}
    for i in range(10):
        sources[f"big/mod_{i}.py"] = "\n".join(
            f"def fn_{i}_{j}(x: int) -> int:\n    if x >= {j}:\n        return x + {j}\n    return 0\n"
            for j in range(25)
        )
    root = _write_repo(
        tmp_path,
        sources,
        {"tests/test_big.py": "from big.mod_0 import fn_0_0\ndef test_ok():\n    assert fn_0_0(1) == 1\n"},
    )
    sres = analyze_static(root, MutLensConfig(max_mutants=20))
    t0 = time.perf_counter()
    muts = generate_mutants(sres.parsed_sources, max_mutants=20)
    elapsed = time.perf_counter() - t0
    assert len(muts) == 20
    assert elapsed < 3.0


def test_high2_error_and_skipped_mutants_do_not_inflate_kill_rate(tmp_path: Path) -> None:
    spec = MutantSpec("m1", "AOR", "billing/claims.py", "billing.claims", "copay", 1, 1, "a*b", "a/b", "d")

    rep_err = AnalysisReport(
        root_path=str(tmp_path),
        mode="full",
        baseline_passed=True,
        mutant_results=[MutantResult(spec, MutantStatus.KILLED, 0.1)]
        + [MutantResult(spec, MutantStatus.ERROR, 0.1)] * 19,
    )
    assert rep_err.kill_rate == 5.0
    checks, _, rc = evaluate_policies(rep_err, MutLensConfig(min_kill_rate=90.0))
    assert rc == 1
    assert checks[0].status == "failed"

    rep_skip = AnalysisReport(
        root_path=str(tmp_path),
        mode="full",
        baseline_passed=True,
        mutant_results=[MutantResult(spec, MutantStatus.KILLED, 0.1)] * 9
        + [MutantResult(spec, MutantStatus.SKIPPED, 0.0)],
    )
    assert rep_skip.kill_rate == 90.0

    rep_all_err = AnalysisReport(
        root_path=str(tmp_path),
        mode="full",
        baseline_passed=True,
        mutant_results=[MutantResult(spec, MutantStatus.ERROR, 0.1)] * 3,
    )
    assert rep_all_err.kill_rate is None
    checks_all_err, _, rc_all_err = evaluate_policies(rep_all_err, MutLensConfig(min_kill_rate=80.0))
    assert rc_all_err == 1
    assert checks_all_err[0].status == "inconclusive"


def test_high3_mixed_mocked_and_unmocked_tests_downgrade_confidence(tmp_path: Path) -> None:
    root = _write_repo(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/calc.py": """
            def fee(x: int) -> int:
                if x > 100:
                    return x + 10
                return x
            """,
        },
        {
            "tests/test_calc.py": """
            from unittest.mock import patch
            import app.calc
            from app.calc import fee

            def test_real_unmocked_misses_boundary():
                assert fee(50) == 50
                assert fee(200) == 210

            @patch("app.calc.fee", return_value=50)
            def test_mocked(m):
                assert app.calc.fee(10) == 50
            """,
        },
    )
    cfg = MutLensConfig(max_mutants=10, timeout_sec=10.0)
    sres = analyze_static(root, cfg)
    muts = generate_mutants(sres.parsed_sources, max_mutants=10)
    mres, base_ok, _ = run_mutations(root, muts, sres.links, [t.rel_path for t in sres.parsed_tests], cfg)
    assert base_ok is True
    attrs = attribute_survivors(mres, sres.findings, sres.links)
    assert attrs
    assert all(a.confidence == Confidence.MEDIUM for a in attrs)
    assert all(any("without detected static smells also executed" in ev for ev in a.evidence) for a in attrs)


def test_high4_shared_test_file_imports_do_not_fail_unrelated_module_policy(tmp_path: Path) -> None:
    root = _write_repo(
        tmp_path,
        {
            "billing/__init__.py": "",
            "billing/claims.py": "def copay(x: float) -> float:\n    return round(x * 0.2, 2)\n",
            "billing_extra/__init__.py": "",
            "billing_extra/helper.py": "def extra(x: int) -> int:\n    return x + 1\n",
        },
        {
            "tests/test_shared.py": """
            from billing.claims import copay
            from billing_extra.helper import extra

            def test_copay():
                assert copay(10.0) == 2.0

            def test_extra_weak():
                assert extra(1) is not None
            """,
        },
        pyproject="""
        [tool.mutlens]
        [[tool.mutlens.policies]]
        name = "billing-strict"
        paths = ["billing"]
        fail_on = "medium"
        """,
    )
    out_json = root / "pol.json"
    rc = main(["analyze", str(root), "--static-only", "--format", "json", "--output", str(out_json)])
    assert rc == 0
    data = json.loads(out_json.read_text(encoding="utf-8"))
    chk = next(c for c in data["policy_checks"] if c["name"] == "module-policy:billing-strict:static")
    assert chk["status"] == "passed"


def test_security_sensitive_files_env_symlinks_and_timeout_cleanup(monkeypatch, tmp_path: Path) -> None:
    src = tmp_path / "repo"
    dst = tmp_path / "isolated_copy"
    outside = tmp_path / "outside_host_secret.txt"
    outside.write_text("TOP_SECRET_HOST_DATA", encoding="utf-8")

    _write_repo(
        src,
        {"pkg/__init__.py": "", "pkg/mod.py": "def ok(x: int) -> int:\n    return x + 1\n"},
        {"tests/test_ok.py": "from pkg.mod import ok\ndef test_ok():\n    assert ok(1) == 2\n"},
    )
    (src / ".env").write_text("A=1\n", encoding="utf-8")
    (src / ".env.local").write_text("STRIPE_LIVE=sk_123\n", encoding="utf-8")
    (src / ".env.example").write_text("EXAMPLE=1\n", encoding="utf-8")
    (src / "id_rsa").write_text("PRIVATE\n", encoding="utf-8")
    (src / "cert.pem").write_text("CERT\n", encoding="utf-8")
    (src / "secrets.json").write_text("{}\n", encoding="utf-8")
    (src / ".aws").mkdir()
    (src / ".aws" / "credentials").write_text("secret\n", encoding="utf-8")

    symlink_created = False
    try:
        (src / "escape_link.txt").symlink_to(outside)
        symlink_created = True
    except OSError:
        pass

    _copy_project_for_isolation(src, dst, MutLensConfig())
    assert not (dst / ".env").exists()
    assert not (dst / ".env.local").exists()
    assert (dst / ".env.example").exists()
    assert not (dst / "id_rsa").exists()
    assert not (dst / "cert.pem").exists()
    assert not (dst / "secrets.json").exists()
    assert not (dst / ".aws").exists()
    if symlink_created:
        assert not (dst / "escape_link.txt").exists()

    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/secret")
    monkeypatch.setenv("STRIPE_LIVE", "sk_live_secret")
    monkeypatch.setenv("NPM_TOKEN", "npm_secret")
    monkeypatch.setenv("MUTLENS_SAFE_FLAG", "keep-me")
    env = _build_isolated_env(dst, inherit_env=False)
    assert "SLACK_WEBHOOK_URL" not in env
    assert "STRIPE_LIVE" not in env
    assert "NPM_TOKEN" not in env
    assert env["MUTLENS_SAFE_FLAG"] == "keep-me"

    # Spawned grandchild cleanup on mutant timeout
    proj = tmp_path / "timeout_proj"
    pid_file = tmp_path / "grandchild.pid"
    _write_repo(
        proj,
        {
            "loop/__init__.py": "",
            "loop/work.py": """
            import os, subprocess, sys, time

            def wait_or_spin(flag: bool) -> int:
                if not flag:
                    return 1
                marker = os.environ.get("MUTLENS_TEST_PID_FILE")
                p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
                if marker:
                    with open(marker, "w", encoding="utf-8") as fh:
                        fh.write(str(p.pid))
                time.sleep(20)
                return 0
            """,
        },
        {
            "tests/test_work.py": """
            from loop.work import wait_or_spin

            def test_fast_green():
                # flag=False passes fast baseline; CBR flips False->True or ROR flips `not flag` -> enters sleep+child
                assert wait_or_spin(False) == 1
            """,
        },
    )
    monkeypatch.setenv("MUTLENS_TEST_PID_FILE", str(pid_file))
    cfg = MutLensConfig(max_mutants=5, timeout_sec=0.8)
    sres = analyze_static(proj, cfg)
    muts = [m for m in generate_mutants(sres.parsed_sources, max_mutants=5) if m.spec.operator == "BCR"]
    assert muts
    mres, base_ok, _ = run_mutations(proj, muts[:1], sres.links, [t.rel_path for t in sres.parsed_tests], cfg)
    assert base_ok is True
    assert mres[0].status == MutantStatus.TIMEOUT
    assert pid_file.is_file()
    gpid = int(pid_file.read_text(encoding="utf-8").strip())
    time.sleep(0.2)
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        h = k32.OpenProcess(0x00100000, False, gpid)
        if h:
            wait_rc = k32.WaitForSingleObject(h, 0)
            k32.CloseHandle(h)
            assert wait_rc == 0
    else:
        with pytest.raises(ProcessLookupError):
            os.kill(gpid, 0)
