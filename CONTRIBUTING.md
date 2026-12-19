# Contributing to MutLens

Thank you for contributing to MutLens! We welcome bug reports, false-positive/false-negative test cases, new AST detection rules, and documentation improvements.

## Development Setup

MutLens uses Python 3.11+ and keeps runtime dependencies minimal (`pytest` only; core static analysis and reporting use the Python standard library).

```bash
git clone <your-fork-url>
cd mutlens
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
```

## Running the Test Suite

```bash
python -m pytest tests/ -v
```

You can also run MutLens against the included realistic sample project:

```bash
python -m mutlens.cli analyze examples/sample_project --verbose
```

## Adding a Detection Rule or Mutation Operator

1. **Detection Rules (`mutlens/analyzer/`):**
   - Implement pure AST analysis without executing user code.
   - Guard against false positives (for example, external I/O mocks vs. internal-unit mocks, or `pytest.skip` vs. empty tests).
   - Register semantic compatibility in `mutlens/attribution/confidence.py`, next-step hints in `mutlens/attribution/correlator.py`, and rule metadata in `mutlens/reporting/sarif_report.py`.
   - Add positive, negative, and false-positive guard tests in `tests/test_static_rules.py` or `tests/test_v02_feedback_regressions.py`.

2. **Mutation Operators (`mutlens/mutation/operators.py`):**
   - Prefer conservative, high-signal transformations that minimize equivalent mutants.
   - Ensure `ast.unparse()` succeeds cleanly and never writes to the user's original repository.
   - Add unit tests in `tests/test_mutation_and_attribution.py`.

## Pull Request Checklist

- All existing and new `pytest` tests pass (`python -m pytest tests/ -v`).
- Static self-check passes (`python -m mutlens.cli analyze . --static-only --source mutlens --tests tests --fail-on high`).
- No hardcoded secrets or platform-specific assumptions (must run on Windows, Linux, and macOS).
- Any new limitations or heuristics are documented honestly in `README.md` and `docs/ARCHITECTURE.md`.
