"""Git diff parsing for diff-scoped mutation and test-theater auditing."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import subprocess


HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class GitDiffScope:
    """Changed line numbers per file relative to repository root."""

    diff_ref: str
    changed_lines_by_file: dict[str, set[int]] = field(default_factory=dict)
    error: str | None = None

    @property
    def changed_files(self) -> set[str]:
        return set(self.changed_lines_by_file.keys())


def compute_git_diff_scope(root: Path, diff_ref: str) -> GitDiffScope:
    """Parse `git diff --unified=0 <diff_ref>` into changed 1-based line sets per file."""
    scope = GitDiffScope(diff_ref=diff_ref)
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", "diff", "--unified=0", "--no-color", diff_ref, "--", "*.py"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
    except FileNotFoundError:
        scope.error = "`git` executable not found on PATH; falling back to full scope."
        return scope
    except subprocess.TimeoutExpired:
        scope.error = f"`git diff {diff_ref}` timed out; falling back to full scope."
        return scope
    except OSError as exc:
        scope.error = f"Unable to run git diff: {exc}; falling back to full scope."
        return scope

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        scope.error = f"`git diff {diff_ref}` failed ({err}); falling back to full scope."
        return scope

    current_file: str | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            rel = line[6:].strip()
            current_file = Path(rel).as_posix()
            scope.changed_lines_by_file.setdefault(current_file, set())
        elif line.startswith("+++ /dev/null"):
            current_file = None
        elif current_file and line.startswith("@@ "):
            match = HUNK_RE.match(line)
            if not match:
                continue
            start_line = int(match.group(1))
            count = int(match.group(2)) if match.group(2) is not None else 1
            if count == 0:
                # Pure deletion: anchor on start_line so surrounding context isn't dropped completely
                if start_line > 0:
                    scope.changed_lines_by_file[current_file].add(start_line)
            else:
                for ln in range(start_line, start_line + count):
                    scope.changed_lines_by_file[current_file].add(ln)

    return scope
