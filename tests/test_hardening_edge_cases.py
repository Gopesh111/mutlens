"""Phase 6 hardening tests: malformed files, fixtures, parametrize, async, nested fns, src layout."""

from pathlib import Path
import textwrap

from mutlens.analyzer.engine import analyze_static
from mutlens.cli import main
from mutlens.config import MutLensConfig
from mutlens.models import MutantStatus
from mutlens.mutation.operators import generate_mutants
from mutlens.mutation.runner import run_mutations


def test_malformed_python_and_latin1_files_do_not_crash(tmp_path: Path) -> None:
    src = tmp_path / "pkg"
    src.mkdir()
    (src / "__init__.py").write_text("", encoding="utf-8")
    (src / "broken_src.py").write_text("def oops(:\n    pass\n", encoding="utf-8")
    # Valid latin-1 file with non-utf8 comment
    (src / "latin.py").write_bytes(b"# caf\xe9\ndef ok(x):\n    return x + 1\n")

    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_broken.py").write_text("def test_bad(:\n    assert True\n", encoding="utf-8")
    (tests / "test_ok.py").write_text(
        "from pkg.latin import ok\n\ndef test_ok():\n    assert ok(2) == 3\n",
        encoding="utf-8",
    )

    res = analyze_static(tmp_path, MutLensConfig(static_only=True))
    assert len(res.parse_issues) == 2
    assert {p.error_type for p in res.parse_issues} == {"SyntaxError"}
    assert res.test_functions_scanned == 1
    assert res.findings == []


def test_fixtures_class_methods_parametrize_and_nested_helpers(tmp_path: Path) -> None:
    pkg = tmp_path / "src" / "myservice"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "rules.py").write_text(
        textwrap.dedent(
            """
            def is_adult(age: int) -> bool:
                return age >= 18
            """
        ),
        encoding="utf-8",
    )

    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_rules.py").write_text(
        textwrap.dedent(
            """
            from unittest.mock import patch
            import pytest
            import myservice.rules
            from myservice.rules import is_adult

            @pytest.fixture
            def sample_ages():
                return [17, 18, 25]

            @pytest.mark.parametrize("age,expected", [(17, False), (18, True), (30, True)])
            def test_is_adult_param(age, expected):
                def _local_helper():
                    return age
                assert is_adult(_local_helper()) is expected

            @patch("myservice.rules.is_adult", return_value=True)
            class TestAdultTheater:
                def test_class_patch(self, mock_fn):
                    assert myservice.rules.is_adult(10) is True
            """
        ),
        encoding="utf-8",
    )

    cfg = MutLensConfig(max_mutants=10, timeout_sec=10.0)
    res = analyze_static(tmp_path, cfg)
    # Fixture must not be counted as a test function; only the 2 tests count
    assert res.test_functions_scanned == 2
    # Class-level @patch on `myservice.rules.is_adult` must trigger TS007
    assert any(f.rule_id == "TS007" and f.test_name == "TestAdultTheater.test_class_patch" for f in res.findings)

    # Ensure `src/` layout + parametrized test execution kills mutants of `is_adult`
    mutants = generate_mutants(res.parsed_sources, max_mutants=10)
    mut_results, baseline_ok, _ = run_mutations(
        root=tmp_path,
        mutants=mutants,
        links=res.links,
        all_test_files=[t.rel_path for t in res.parsed_tests],
        cfg=cfg,
    )
    assert baseline_ok is True
    assert mut_results
    # Note: TestAdultTheater.test_class_patch also runs against `rules.py`, while test_is_adult_param kills ROR/CBR/RVR!
    assert any(r.status == MutantStatus.KILLED for r in mut_results)


def test_pyproject_config_and_missing_target_path(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[tool.mutlens]\nignore_rules = ["TS003"]\n',
        encoding="utf-8",
    )
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "a.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_a.py").write_text("from pkg.a import f\n\ndef test_f():\n    assert f(1) is not None\n", encoding="utf-8")

    # TS003 ignored via pyproject.toml -> exit code 0 even with --fail-on high/medium
    assert main(["analyze", str(tmp_path), "--static-only", "--fail-on", "medium"]) == 0
    # Single-file target resolves project root and still indexes sources
    assert main(["analyze", str(tmp_path / "tests" / "test_a.py"), "--static-only"]) == 0
    # Missing path returns exit code 2 cleanly
    assert main(["analyze", str(tmp_path / "does_not_exist")]) == 2


def test_isolated_env_scrubs_sensitive_vars_by_default(monkeypatch, tmp_path: Path) -> None:
    from mutlens.mutation.runner import _build_isolated_env

    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-value")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp-secret")
    monkeypatch.setenv("MUTLENS_SAFE_VAR", "keep-me")

    scrubbed = _build_isolated_env(tmp_path, inherit_env=False)
    assert "OPENAI_API_KEY" not in scrubbed
    assert "AWS_SECRET_ACCESS_KEY" not in scrubbed
    assert "GITHUB_TOKEN" not in scrubbed
    assert scrubbed["MUTLENS_SAFE_VAR"] == "keep-me"

    inherited = _build_isolated_env(tmp_path, inherit_env=True)
    assert inherited["OPENAI_API_KEY"] == "sk-secret-value"
