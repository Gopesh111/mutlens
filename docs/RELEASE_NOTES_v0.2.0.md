# MutLens v0.2.0

**Release Summary:** Feedback-driven evolution of **MutLens** strengthening cross-module mock-chain analysis, HTTP status-only assertion checks, honest mutation metrics, module-scoped CI policies, and temp-workspace security hardening while remaining framework-independent and zero-API-key.

## Added

- **Status-Only API Assertion Rule (`TS009`):** Framework-independent AST detection for tests asserting only HTTP 2xx status (`resp.status_code == 200`, `resp.ok`, `unittest` `assertEqual(resp.status_code, 200)`) with zero payload or state assertions, exempting health/probe tests and `4xx`/`5xx` contract checks.
- **Excessive Internal Mocking Rule (`TS010`):** Flags tests patching `>= 2` internal project units or pairing internal mocks with zero strong value assertions, while preserving external I/O boundary mocks and marking static call chains as structural heuristics rather than runtime proof.
- **Responsible CI Quality Policies (`mutlens/policy.py`):**
  - Per-module gates via `[[tool.mutlens.policies]]` in `pyproject.toml`.
  - Baseline report comparison via `--baseline <report.json>` and `--max-kill-rate-drop`.
  - Inconclusive mutant thresholds via `--max-inconclusive` and structured `policy_checks` across Terminal, JSON, Markdown, and SARIF 2.1.0.
- **Billing Policy Demo (`examples/billing_policy_demo/`):** Reproducible example combining `TS009`, `TS010`, and module-scoped `billing/` gates.
- **Attribution Epistemic Metadata:** Added `evidence_kind` and `next_step` investigation guidance to survivor attributions.

## Improved

- **Cross-Module Call-Chain Mock Resolution (`TS007` upgrade):** `SourceIndex` resolves local re-exported imports (`shop.api.compute_total` -> `shop.billing.compute_total`) and static AST call edges up to 3 hops (`transitive_call`).
- **Honest Kill-Rate Semantics (Migration Note):** `TIMEOUT` mutants are **no longer counted as `KILLED`** in `mutation_kill_rate_pct`. Once at least one mutant executes, `TIMEOUT`, `ERROR`, and `SKIPPED` all remain non-killed in the denominator.
- **Calibrated Confidence & Lazy Mutant Generation:** Downgrades `TS007`/`TS010`/`TS008` attribution confidence to `medium` when unflagged covering tests also execute the target, and defers AST deep-copy/`unparse` until after round-robin `max_mutants` selection.

## Fixed

- **Segment-safe external boundary matching:** Bare boundary prefixes (such as `"open"`, `"logging"`, `"random"`) now match dotted module boundaries only, preventing silent `TS007`/`TS010` suppression on internal packages like `open_billing`.
- **Strict baseline, static-only, and zero-mutant policy enforcement:** Missing, corrupt, or malformed `--baseline` JSON reports emit `inconclusive` policy checks (`exit 1`) without crashing; `v0.1.0` baselines are normalized via `mutants_by_status` or rejected explicitly; `--static-only` and zero-mutant module scopes cannot silently pass configured mutation gates.
- **Attribution & module-policy isolation:** Survivor attribution filters by `MutantResult.tests_run` to avoid blaming unexecuted `module_import` tests, and `module_import` links from shared test files no longer leak unrelated static failures into module policies.
- **Workspace & process-tree isolation:** Temp copies exclude `.env.*` (except example templates), private key/credential files, and external-pointing symlinks; host secret env-var scrubbing covers broader service prefixes (`STRIPE_*`, `SLACK_*`, `*WEBHOOK*`, `*COOKIE*`, etc.); timeouts terminate spawned child process trees via Windows Job Objects / POSIX process groups.

## Validation Status

- **Local Suite:** Verified locally on Windows (Python `3.11.6`, `42 passed` across unit, integration, and regression tests, plus passing static self-check).
- **Hosted CI (`3.11`, `3.12`, `3.13`):** Pending push to `main`.
- **External Repositories (`pluggy`, `flask`, `httpx`):** Validation script prepared; live execution remains pending in a networked Docker environment.

## Known Limitations

- Temporary-directory isolation is **not** an OS security sandbox; `pytest` still runs repository code with host user permissions—audit untrusted repositories inside a container or VM.
- Static call chains and mock analysis cannot prove runtime behavior under dynamic dispatch (`getattr`), fixture-injected mocks, or DI overrides (`Depends`).
- `TS009` focuses on common status-only patterns (`status_code == 200`, `resp.ok`); non-HTTP `.ok`/`.status` attributes or `204` endpoints may require `# mutlens: ignore=TS009`, while chained/compound status checks are not all covered yet.
- Mutation kill rate is a complementary quality signal and does not substitute for domain validation, code review, integration testing, or security testing.
