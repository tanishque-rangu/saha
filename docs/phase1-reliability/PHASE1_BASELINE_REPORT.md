# SAHA AI — Reboot Phase 1: Reliability Baseline Report

- **Branch**: `reboot/phase-1-reliability` (branched from `security-hardening` at `8fa1ad8`)
- **Assessment**: **CONDITIONAL GO** for Phase 2

## 1. Confirmed Reliability Defects Fixed in Phase 1
1. **HTTP body dropped in executor (`backend/executor.py`, `backend/verifiers.py`)**: `execute_step` omitted `"body"` from `http_get`/`http_request` results, causing `expected_body_substring` probes to fail (`""`) and starving downstream `depends_on` steps. Fixed by storing redacted bounded `body` (up to 24,576 chars) and propagating bounded, `wrap_untrusted_data()`-wrapped `depends_on` outputs to downstream `write_file` worker prompts.
2. **Optional deterministic content probes (`backend/verifiers.py`)**: Added optional `expected_substrings` / `expected_output` verification to `verify_write_file` so content-level assertions work deterministically in all modes (including `public`/`personal` where `run_shell` is disabled).
3. **Duplicate execution guards (`backend/executor.py`, `backend/api.py`)**: Added `_ACTIVE_TASK_KEYS` in-process execution tracking around `run_task()`, `is_task_actively_running()` checks in `POST /tasks/{id}/run` and `POST /tasks/{id}/resume`, and early return in `execute_step()` for already `verified`/`superseded` steps.
4. **Policy `DENY` vs `NEEDS_APPROVAL` at task creation (`backend/api.py`)**: Fixed `create_task()` to pass `task_id`/`owner_id`/`db_path` to `evaluate_step_policy()`, log `audit_events` (`status="denied"`), and create `approvals` rows **only** for `PolicyDecision.NEEDS_APPROVAL` (never `PolicyDecision.DENY`).
5. **Drift replan retry & second-round drift (`backend/planner.py`, `backend/resume.py`)**: Added `max_retries` validation retry loop, empty-plan rejection, and `MAX_PUBLIC_STEPS` enforcement to `replan_drift()`; excluded already-resolved drifted steps from re-reconciliation in `resume_task()`; preserved still-verified `depends_on` references on same-path repair steps.
6. **Subprocess recovery wait (`scripts/unmocked_crash_worker.py`)**: Waits for daemon auto-heal threads started by `recover_stale_running_tasks()` before exiting the recovery worker process.

## 2. Reproducible Commands & Logs

### Offline Unit, Security & Reliability Suite (Zero real LLM calls)
```powershell
cd C:\dev\saha
$env:NEBIUS_API_KEY = ""
Remove-Item Env:SAHA_ALLOW_REAL_LLM_TESTS -ErrorAction SilentlyContinue
.\.venv\Scripts\pytest.exe -v --tb=short -rf
```
- **Result**: `169 passed, 5 skipped in 48.58s`
- **Log**: `docs/phase1-reliability/offline_suite.log`
- **Skipped (5)**:
  - `tests/test_container_verification.py::test_container_verification_script` (Docker CLI absent on Windows host; opt-in `SAHA_RUN_CONTAINER_TESTS=1`)
  - `tests/test_preflight_fixes.py::test_symlink_escape_rejection` (Windows unprivileged symlink creation)
  - 3 tests in `tests/test_unmocked_phase1_e2e.py` (opt-in `SAHA_ALLOW_REAL_LLM_TESTS=1`)

### Opt-In Fully Unmocked Integration Suite (Real Nebius LLMs + Crossref/DOI + OS Crash)
```powershell
cd C:\dev\saha
$env:SAHA_ALLOW_REAL_LLM_TESTS = "1"
.\.venv\Scripts\pytest.exe tests/test_unmocked_phase1_e2e.py -v --tb=short
```
- **Result**: `3 passed in 79.50s`
- **Log**: `docs/phase1-reliability/unmocked_e2e.log`

### Reproducible Unmocked Evidence & Artifact Capture
```powershell
cd C:\dev\saha
$env:SAHA_ALLOW_REAL_LLM_TESTS = "1"
.\.venv\Scripts\python.exe scripts/phase1_reliability_evidence.py
```
- **Artifacts**:
  - `docs/phase1-reliability/unmocked_evidence_run.log`
  - `docs/phase1-reliability/sample_research_report.md`

## 3. Flagship Workflow Capability & Limitations
- **Presentation (`.pptx`) generation**: **Unsupported** in existing Saha tools (`write_file`, `read_file`, `run_shell`, `http_get`, `list_files`; no presentation libraries in `requirements.txt`).
- **Supported artifact validated**: Structured Markdown research brief (`research_report.md`) populated from real `https://api.crossref.org/works` metadata (3 peer-reviewed 2023 papers), verified for DOI Handle resolvability (`https://doi.org/api/handles/<doi>`, HTTP 200 `responseCode=1`), exact title/author/year match (`2023–2025`), and real drift repair after corrupting the artifact while preserving Step 1 (`http_get`).
- **Demonstration clips**: Not recorded on this headless Windows session; reproducible ledger logs and verified artifacts are saved in `docs/phase1-reliability/`.
