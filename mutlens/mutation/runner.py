"""Safe, isolated pytest mutant execution inside a temporary directory copy."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time

from mutlens.config import MutLensConfig
from mutlens.models import MutantResult, MutantStatus, SourceTestLink
from mutlens.mutation.operators import GeneratedMutant


_TIMEOUT_EXIT_CODE = 124

# Runs pytest inside a fresh isolated subprocess while separating interpreter
# startup and test collection overhead from the mutant test-execution timeout.
_MUTANT_PYTEST_HARNESS = textwrap.dedent(
    """
    import os
    import sys
    import threading
    import pytest


    class _MutantExecutionTimerPlugin:
        def __init__(self, timeout_sec: float) -> None:
            self.timeout_sec = timeout_sec
            self._timer = None

        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtestloop(self, session):
            def _abort() -> None:
                sys.stderr.write(
                    f"\\n[mutlens-timeout] test execution exceeded {self.timeout_sec:.2f}s\\n"
                )
                sys.stderr.flush()
                os._exit(124)

            self._timer = threading.Timer(self.timeout_sec, _abort)
            self._timer.daemon = True
            self._timer.start()
            try:
                yield
            finally:
                if self._timer is not None:
                    self._timer.cancel()


    def _main() -> int:
        timeout_sec = float(sys.argv[1])
        pytest_args = sys.argv[2:]
        sys.argv = ["pytest", *pytest_args]
        return int(pytest.main(pytest_args, plugins=[_MutantExecutionTimerPlugin(timeout_sec)]))


    raise SystemExit(_main())
    """
).strip()


def run_mutations(
    root: Path,
    mutants: list[GeneratedMutant],
    links: list[SourceTestLink],
    all_test_files: list[str],
    cfg: MutLensConfig,
) -> tuple[list[MutantResult], bool, list[str]]:
    """
    Execute mutants inside an isolated temporary workspace copy.

    Never writes to or modifies the user's original repository files.

    Returns:
        (mutant_results, baseline_passed, notes)
    """
    notes: list[str] = []
    if not mutants:
        return [], True, notes

    if not all_test_files:
        notes.append("No test files found to execute mutants against.")
        return (
            [
                MutantResult(
                    mutant=m.spec,
                    status=MutantStatus.SKIPPED,
                    duration_sec=0.0,
                    detail="No test files discovered.",
                )
                for m in mutants
            ],
            True,
            notes,
        )

    root = root.resolve()
    with tempfile.TemporaryDirectory(prefix="mutlens_", ignore_cleanup_errors=True) as tmp_dir:
        tmp_repo = Path(tmp_dir) / "repo"
        _copy_project_for_isolation(root, tmp_repo, cfg)
        env = _build_isolated_env(tmp_repo, inherit_env=cfg.inherit_env)

        # Verify baseline green tests on relevant test files before mutating
        baseline_targets = sorted(_collect_relevant_test_files(mutants, links, all_test_files))
        baseline_exec_timeout = max(cfg.timeout_sec * 3, 20.0)
        baseline_start = time.monotonic()
        baseline_ok, baseline_detail = _run_pytest(
            cwd=tmp_repo,
            targets=baseline_targets,
            env=env,
            timeout_sec=baseline_exec_timeout,
            outer_timeout_sec=baseline_exec_timeout + 60.0,
        )
        baseline_wall_sec = time.monotonic() - baseline_start
        mutant_outer_cap = cfg.timeout_sec + max(45.0, baseline_wall_sec * 3.0)
        if not baseline_ok:
            notes.append(
                "Baseline pytest run failed before mutation; mutation testing skipped to avoid false kills. "
                f"Detail: {baseline_detail}"
            )
            return (
                [
                    MutantResult(
                        mutant=m.spec,
                        status=MutantStatus.SKIPPED,
                        duration_sec=0.0,
                        detail="Skipped because baseline test suite did not pass.",
                    )
                    for m in mutants
                ],
                False,
                notes,
            )

        # Cache original file contents inside temp repo so each mutant restores cleanly
        original_cache: dict[str, str] = {}
        results: list[MutantResult] = []

        tmp_repo_resolved = tmp_repo.resolve()
        for item in mutants:
            spec = item.spec
            target_file = (tmp_repo / spec.file).resolve()
            if not target_file.is_relative_to(tmp_repo_resolved) or target_file.is_symlink() or not target_file.is_file():
                results.append(
                    MutantResult(
                        mutant=spec,
                        status=MutantStatus.ERROR,
                        duration_sec=0.0,
                        detail=f"Mutant target file missing or unsafe in temp workspace: {spec.file}",
                    )
                )
                continue

            if spec.file not in original_cache:
                original_cache[spec.file] = target_file.read_text(encoding="utf-8")

            test_targets = _select_tests_for_mutant(spec.file, spec.func_name, links, all_test_files)
            start = time.monotonic()
            try:
                target_file.write_text(item.mutated_source, encoding="utf-8")
                status, detail = _execute_mutant_pytest(
                    cwd=tmp_repo,
                    targets=test_targets,
                    env=env,
                    timeout_sec=cfg.timeout_sec,
                    outer_timeout_sec=mutant_outer_cap,
                )
            finally:
                target_file.write_text(original_cache[spec.file], encoding="utf-8")
            elapsed = time.monotonic() - start

            results.append(
                MutantResult(
                    mutant=spec,
                    status=status,
                    duration_sec=elapsed,
                    tests_run=tuple(test_targets),
                    detail=detail,
                )
            )

    return results, True, notes


def _copy_project_for_isolation(src: Path, dst: Path, cfg: MutLensConfig) -> None:
    def _ignore(_dir: str, names: list[str]) -> set[str]:
        ignored: set[str] = set()
        for name in names:
            if name in cfg.ignore_dirs or name.endswith(".egg-info") or name.startswith(".mutlens"):
                ignored.add(name)
        return ignored

    shutil.copytree(src, dst, ignore=_ignore, symlinks=True)


_SENSITIVE_ENV_MARKERS: tuple[str, ...] = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "AUTH",
    "PRIVATE",
    "DSN",
)
_SENSITIVE_ENV_PREFIXES: tuple[str, ...] = (
    "AWS_",
    "AZURE_",
    "GCP_",
    "GOOGLE_APPLICATION_",
    "GITHUB_",
    "GITLAB_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "DATABASE_URL",
    "PGPASSWORD",
)


def _is_sensitive_env_var(name: str) -> bool:
    upper = name.upper()
    if upper in {"PATHEXT", "KEYSTORE"}:
        return False
    if any(upper.startswith(p) for p in _SENSITIVE_ENV_PREFIXES):
        return True
    return any(marker in upper for marker in _SENSITIVE_ENV_MARKERS)


def _build_isolated_env(tmp_repo: Path, inherit_env: bool = False) -> dict[str, str]:
    if inherit_env:
        env = os.environ.copy()
    else:
        env = {k: v for k, v in os.environ.items() if not _is_sensitive_env_var(k)}

    py_paths = [str(tmp_repo)]
    src_dir = tmp_repo / "src"
    if src_dir.is_dir():
        py_paths.insert(0, str(src_dir))
    existing = env.get("PYTHONPATH", "")
    if existing:
        py_paths.append(existing)
    env["PYTHONPATH"] = os.pathsep.join(py_paths)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _collect_relevant_test_files(
    mutants: list[GeneratedMutant],
    links: list[SourceTestLink],
    all_test_files: list[str],
) -> set[str]:
    mutant_files = {m.spec.file for m in mutants}
    relevant = {lnk.test_file for lnk in links if lnk.source_file in mutant_files}
    return relevant if relevant else set(all_test_files)


def _select_tests_for_mutant(
    source_file: str,
    func_name: str,
    links: list[SourceTestLink],
    all_test_files: list[str],
) -> list[str]:
    """Select exact pytest node IDs (or files) mapped to `source_file`/`func_name`."""
    exact_nodes: list[str] = []
    file_level: set[str] = set()

    for lnk in links:
        if lnk.source_file != source_file:
            continue
        file_level.add(lnk.test_file)
        if lnk.symbol_name == func_name:
            node_id = _to_pytest_node_id(lnk.test_file, lnk.test_name)
            if node_id not in exact_nodes:
                exact_nodes.append(node_id)

    if exact_nodes:
        return exact_nodes
    if file_level:
        return sorted(file_level)
    return sorted(all_test_files)


def _to_pytest_node_id(test_file: str, test_qualname: str) -> str:
    if "." in test_qualname:
        cls_name, fn_name = test_qualname.split(".", 1)
        return f"{test_file}::{cls_name}::{fn_name}"
    return f"{test_file}::{test_qualname}"


def _build_pytest_harness_cmd(
    targets: list[str],
    exec_timeout_sec: float,
    extra_flags: tuple[str, ...],
) -> list[str]:
    """Build subprocess command running pytest inside the execution-timer harness."""
    return [
        sys.executable,
        "-c",
        _MUTANT_PYTEST_HARNESS,
        f"{exec_timeout_sec:.3f}",
        *targets,
        *extra_flags,
        "-q",
        "--no-header",
        "--rootdir=.",
        "-o",
        "cache_dir=.mutlens_pytest_cache",
    ]


def _run_pytest(
    cwd: Path,
    targets: list[str],
    env: dict[str, str],
    timeout_sec: float,
    outer_timeout_sec: float | None = None,
) -> tuple[bool, str]:
    cap = outer_timeout_sec if outer_timeout_sec is not None else timeout_sec + 45.0
    cmd = _build_pytest_harness_cmd(
        targets=targets,
        exec_timeout_sec=timeout_sec,
        extra_flags=("--tb=short",),
    )
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=cap,
        )
    except subprocess.TimeoutExpired:
        return False, f"Baseline pytest exceeded infrastructure+execution cap ({cap:.1f}s)"
    except OSError as exc:
        return False, f"Failed to start pytest: {exc}"

    if proc.returncode == 0:
        return True, ""
    if proc.returncode == _TIMEOUT_EXIT_CODE:
        return False, f"Baseline pytest test execution timed out after {timeout_sec:.1f}s"
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return False, _truncate_output(output, 400)


def _execute_mutant_pytest(
    cwd: Path,
    targets: list[str],
    env: dict[str, str],
    timeout_sec: float,
    outer_timeout_sec: float | None = None,
) -> tuple[MutantStatus, str]:
    cap = outer_timeout_sec if outer_timeout_sec is not None else timeout_sec + 45.0
    cmd = _build_pytest_harness_cmd(
        targets=targets,
        exec_timeout_sec=timeout_sec,
        extra_flags=("-x", "--tb=line"),
    )
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=cap,
        )
    except subprocess.TimeoutExpired:
        return MutantStatus.TIMEOUT, f"Execution exceeded infrastructure+test cap ({cap:.1f}s)."
    except OSError as exc:
        return MutantStatus.ERROR, f"Subprocess error: {exc}"

    if proc.returncode == 0:
        return MutantStatus.SURVIVED, "All executed tests passed against mutant."
    if proc.returncode == 1:
        summary = _truncate_output((proc.stdout or proc.stderr).strip(), 220)
        return MutantStatus.KILLED, summary
    if proc.returncode == _TIMEOUT_EXIT_CODE:
        return MutantStatus.TIMEOUT, f"Execution timed out after {timeout_sec:.1f}s (likely infinite loop)."
    if proc.returncode == 5:
        return MutantStatus.SKIPPED, "No tests collected for target selection."

    detail = _truncate_output((proc.stderr or proc.stdout).strip(), 240)
    return MutantStatus.ERROR, f"pytest exited with code {proc.returncode}: {detail}"


def _truncate_output(text: str, limit: int) -> str:
    compact = " | ".join(line.strip() for line in text.splitlines() if line.strip())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3] + "..."
