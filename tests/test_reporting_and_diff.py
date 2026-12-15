"""Tests for P2 JSON/Markdown/SARIF reports, git-diff scoping, and CI exit codes."""

import json
from pathlib import Path
import subprocess
import textwrap

from mutlens.cli import main


def _init_git_repo(tmp_path: Path) -> Path:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=tmp_path, check=True, capture_output=True)
    return tmp_path


def test_json_markdown_sarif_outputs_and_exit_codes(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "math_ops.py").write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")

    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_math.py").write_text(
        "from pkg.math_ops import inc\n\ndef test_weak():\n    assert inc(1) is not None\n",
        encoding="utf-8",
    )

    json_out = tmp_path / "out" / "report.json"
    md_out = tmp_path / "out" / "report.md"
    sarif_out = tmp_path / "out" / "report.sarif"

    rc_fail = main(["analyze", str(tmp_path), "--static-only", "--fail-on", "medium", "--format", "json", "--output", str(json_out)])
    assert rc_fail == 1
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["tool"] == "mutlens"
    assert data["summary"]["static_findings_total"] == 1

    rc_ok = main(["analyze", str(tmp_path), "--static-only", "--fail-on", "high", "--format", "markdown", "--output", str(md_out)])
    assert rc_ok == 0
    md_text = md_out.read_text(encoding="utf-8")
    assert "# MutLens Verification Audit Report" in md_text
    assert "TS003" in md_text

    rc_sarif = main(["analyze", str(tmp_path), "--format", "sarif", "--output", str(sarif_out)])
    assert rc_sarif == 0
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert "TS003" in rule_ids
    assert "MUT-SURVIVED" in rule_ids


def test_git_diff_scopes_mutations_to_changed_lines(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    mod = pkg / "ops.py"
    mod.write_text(
        textwrap.dedent(
            """
            def untouched(x: int) -> int:
                return x + 10

            def changed_fn(x: int) -> int:
                return x + 1
            """
        ),
        encoding="utf-8",
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_ops.py").write_text(
        textwrap.dedent(
            """
            from pkg.ops import untouched, changed_fn

            def test_both():
                assert untouched(1) == 11
                assert changed_fn(1) == 2
            """
        ),
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "initial"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    # Modify only `changed_fn`
    mod.write_text(
        textwrap.dedent(
            """
            def untouched(x: int) -> int:
                return x + 10

            def changed_fn(x: int) -> int:
                if x > 0:
                    return x + 2
                return 0
            """
        ),
        encoding="utf-8",
    )
    json_out = tmp_path / "diff_report.json"
    rc = main(["analyze", str(tmp_path), "--diff", "HEAD", "--format", "json", "--output", str(json_out)])
    assert rc == 0
    data = json.loads(json_out.read_text(encoding="utf-8"))
    mut_funcs = {m["mutant"]["func_name"] for m in data["mutant_results"]}
    assert "changed_fn" in mut_funcs
    assert "untouched" not in mut_funcs
