"""Configuration loading and defaults for MutLens."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import tomllib


DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        ".env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        ".eggs",
        "*.egg-info",
        ".tox",
        ".nox",
    }
)

# Common external I/O, network, clock, random, and OS boundary modules that are
# usually legitimate to mock in unit tests.
DEFAULT_BOUNDARY_MOCK_PREFIXES: tuple[str, ...] = (
    "requests",
    "httpx",
    "aiohttp",
    "urllib",
    "urllib3",
    "http.",
    "boto3",
    "botocore",
    "sqlite3",
    "psycopg",
    "psycopg2",
    "pymysql",
    "mysql.",
    "pymongo",
    "redis",
    "smtplib",
    "ftplib",
    "paramiko",
    "socket",
    "ssl",
    "subprocess",
    "shutil",
    "os.environ",
    "os.getenv",
    "os.system",
    "os.popen",
    "builtins.open",
    "open",
    "datetime",
    "time.",
    "uuid",
    "random",
    "secrets",
    "logging",
    "getpass",
    "sys.",
    "pathlib.Path.open",
    "pathlib.Path.read_text",
    "pathlib.Path.write_text",
    "pathlib.Path.unlink",
)


@dataclass
class MutLensConfig:
    """Runtime configuration resolved from pyproject.toml and CLI arguments."""

    ignore_rules: set[str] = field(default_factory=set)
    ignore_dirs: set[str] = field(default_factory=lambda: set(DEFAULT_IGNORE_DIRS))
    boundary_mock_prefixes: tuple[str, ...] = DEFAULT_BOUNDARY_MOCK_PREFIXES
    max_mutants: int = 60
    timeout_sec: float = 20.0
    static_only: bool = False
    diff_ref: str | None = None
    source_paths: list[str] = field(default_factory=list)
    test_paths: list[str] = field(default_factory=list)
    fail_on: str | None = None  # "high" | "medium" | "low"
    min_kill_rate: float | None = None
    inherit_env: bool = False


def load_config(root: Path) -> MutLensConfig:
    """Load [tool.mutlens] settings from pyproject.toml if present."""
    cfg = MutLensConfig()
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return cfg

    try:
        raw = pyproject.read_bytes()
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return cfg

    section = parsed.get("tool", {}).get("mutlens", {})
    if not isinstance(section, dict):
        return cfg

    if isinstance(section.get("ignore_rules"), list):
        cfg.ignore_rules = {str(r).upper() for r in section["ignore_rules"]}
    if isinstance(section.get("ignore_dirs"), list):
        cfg.ignore_dirs.update(str(d) for d in section["ignore_dirs"])
    if isinstance(section.get("boundary_mock_prefixes"), list):
        extra = tuple(str(p) for p in section["boundary_mock_prefixes"])
        cfg.boundary_mock_prefixes = cfg.boundary_mock_prefixes + extra
    if isinstance(section.get("max_mutants"), int) and section["max_mutants"] > 0:
        cfg.max_mutants = section["max_mutants"]
    if isinstance(section.get("timeout_sec"), (int, float)) and section["timeout_sec"] > 0:
        cfg.timeout_sec = float(section["timeout_sec"])
    if isinstance(section.get("min_kill_rate"), (int, float)):
        cfg.min_kill_rate = float(section["min_kill_rate"])
    if isinstance(section.get("fail_on"), str):
        cfg.fail_on = section["fail_on"].lower()
    if isinstance(section.get("source_paths"), list):
        cfg.source_paths = [str(p) for p in section["source_paths"]]
    if isinstance(section.get("test_paths"), list):
        cfg.test_paths = [str(p) for p in section["test_paths"]]

    return cfg
