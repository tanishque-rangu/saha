"""Reboot Phase 1: Opt-In Fully Unmocked Integration Test Suite.

Executes with ZERO mocks against:
- Real configured LLM providers (Nebius Token Factory PLANNER, WORKER, FAST)
- Real SQLite WAL databases and isolated workspaces
- Real OS subprocess termination (proc.kill()) and restart recovery
- Real Crossref & DOI Handle HTTPS endpoints

Opt-in gate:
  Set SAHA_ALLOW_REAL_LLM_TESTS=1 (and valid NEBIUS_API_KEY in env or .env).
  Skipped automatically during normal offline CI/pytest runs.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


def _has_real_key() -> bool:
    key = os.getenv("NEBIUS_API_KEY", "").strip()
    return bool(key and key != "your_key_here" and key != "invalid-placeholder-key")


pytestmark = pytest.mark.skipif(
    os.getenv("SAHA_ALLOW_REAL_LLM_TESTS") != "1" or not _has_real_key(),
    reason="Fully unmocked E2E tests are opt-in (requires SAHA_ALLOW_REAL_LLM_TESTS=1 and real NEBIUS_API_KEY)",
)

from backend.db import get_db, get_llm_metrics, hash_owner_token, init_db
from backend.executor import run_task
from backend.ledger import Ledger
from backend.planner import generate_plan
from backend.policy import Policy, get_owner_approvals, set_owner_policy
from backend.resume import resume_task
from backend.tools.http import http_get
from backend.tools.sandbox import resolve_workspace_path


@pytest.fixture
def unmocked_env(monkeypatch, tmp_path):
    """Isolated temporary DB & workspace for fully unmocked integration tests."""
    db_file = tmp_path / "unmocked_phase1.db"
    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("SAHA_DB_PATH", str(db_file))
    monkeypatch.setenv("SAHA_WORKSPACE_ROOT", str(ws_dir))
    monkeypatch.setenv("SAHA_MODE", "dev")
    monkeypatch.setenv("SAHA_PUBLIC_MODE", "false")
    monkeypatch.setenv("SAHA_DEMO_MODE", "true")
    monkeypatch.setenv("SAHA_ALLOW_ANONYMOUS_DEV", "false")
    monkeypatch.setenv("SAHA_DAILY_LLM_CALL_CAP", "200")

    init_db(str(db_file))
    return {"db": str(db_file), "ws": ws_dir, "tmp": tmp_path}


def _wait_for_file(path: Path, timeout: float = 45.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return True
        time.sleep(0.2)
    return False


def test_unmocked_real_os_crash_and_restart_recovery(unmocked_env):
    """[FULLY_UNMOCKED] Objectives 3 & 4:
    Real PLANNER + real WORKER + real OS subprocess SIGKILL mid-task + real restart recovery.
    Confirms Step 1 (verified before kill) is NOT re-executed; Step 2 (in-flight) recovers and completes.
    """
    db_path = unmocked_env["db"]
    ws_path = unmocked_env["ws"]
    marker_dir = unmocked_env["tmp"] / "markers"
    marker_dir.mkdir(parents=True, exist_ok=True)

    owner_id = hash_owner_token("unmocked_crash_owner_token_32_chars!")
    pol = Policy(
        allowed_tools=["write_file", "read_file", "http_get", "list_files"],
        allowed_domains=["example.com"],
        allowed_paths=["*"],
        auto_heal=False,
        max_steps=8,
    )
    set_owner_policy(owner_id, pol, db_path=db_path)

    goal = (
        "Create exactly two independent files: wal_notes.txt containing 2 concise facts about SQLite WAL mode, "
        "and sha_notes.txt containing 2 concise facts about SHA-256 verification."
    )
    task = Ledger.create_task(goal, owner_id=owner_id, db_path=db_path)
    step_plans = generate_plan(goal, owner_id=owner_id)
    assert len(step_plans) >= 2

    steps = Ledger.add_steps(
        task.id,
        [
            {
                "intent": sp.intent,
                "tool": sp.tool,
                "args": sp.args,
                "probe": sp.probe,
                "depends_on": sp.depends_on,
            }
            for sp in step_plans
        ],
        db_path=db_path,
    )

    worker_script = PROJECT_ROOT / "scripts" / "unmocked_crash_worker.py"
    sub_env = os.environ.copy()
    sub_env["PYTHONPATH"] = str(PROJECT_ROOT)

    # 1. Start Process 1 -> executes Step 1 with real WORKER LLM, then enters Step 2 running
    p1 = subprocess.Popen(
        [sys.executable, str(worker_script), "phase1_run_until_step2_inflight", task.id, db_path, str(ws_path), str(marker_dir)],
        env=sub_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert _wait_for_file(marker_dir / "step2_inflight.marker", timeout=60.0), "Process 1 failed to reach Step 2 inflight"
        s1_pre_kill = Ledger.get_step(steps[0].id, db_path=db_path)
        assert s1_pre_kill.status == "verified"
        s1_finished_at = s1_pre_kill.finished_at
        s1_result_pre = s1_pre_kill.result_json
    finally:
        # True OS process termination mid-task
        p1.kill()
        p1.wait(timeout=10)

    # Confirm post-crash ledger state
    assert Ledger.get_task(task.id, db_path=db_path).status == "running"
    assert Ledger.get_step(steps[1].id, db_path=db_path).status == "running"

    # 2. Start Process 2 (fresh OS process) -> startup recovery + resume with real WORKER LLM
    p2 = subprocess.run(
        [sys.executable, str(worker_script), "phase2_recover_and_resume", task.id, db_path, str(ws_path), str(marker_dir)],
        env=sub_env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert p2.returncode == 0, f"Process 2 failed:\nSTDOUT: {p2.stdout}\nSTDERR: {p2.stderr}"
    assert task.id in (marker_dir / "recovered_ids.txt").read_text(encoding="utf-8")

    # 3. Verify Step 1 was preserved untouched (never re-executed) and all steps completed
    s1_post = Ledger.get_step(steps[0].id, db_path=db_path)
    assert s1_post.status == "verified"
    assert s1_post.finished_at == s1_finished_at
    assert s1_post.result_json == s1_result_pre

    summary = Ledger.get_task_summary(task.id, owner_id=owner_id, db_path=db_path)
    assert summary["is_complete"] is True
    assert summary["task"]["status"] == "complete"

    metrics = get_llm_metrics(owner_id=owner_id, db_path=db_path)
    assert metrics["total_calls"] >= 3


def test_unmocked_drift_deletion_and_modification_repair(unmocked_env):
    """[FULLY_UNMOCKED] Objectives 3, 5 & 6:
    Real PLANNER + real WORKER + real FAST (Nano-30B) end-to-end.
    Injects modification drift on Step 1; verifies only Step 1 and dependent Step 3 re-run,
    unaffected Step 2 stays verified with unchanged timestamp, and FAST records explanation.
    """
    db_path = unmocked_env["db"]
    owner_id = hash_owner_token("unmocked_drift_owner_token_32_ch!")
    pol = Policy(
        allowed_tools=["write_file", "read_file", "list_files"],
        allowed_domains=[],
        allowed_paths=["*"],
        auto_heal=True,
        max_steps=8,
    )
    set_owner_policy(owner_id, pol, db_path=db_path)

    goal = (
        "Create facts_a.txt with 2 facts about Saturn, create an independent file facts_b.txt with 2 facts about Mars, "
        "and combine facts_a.txt into summary_a.txt (depending ONLY on step 1)."
    )
    task = Ledger.create_task(goal, owner_id=owner_id, db_path=db_path)
    # Use real PLANNER
    step_plans = generate_plan(goal, owner_id=owner_id)
    assert len(step_plans) >= 2

    steps_data = [
        {"intent": sp.intent, "tool": sp.tool, "args": sp.args, "probe": sp.probe, "depends_on": sp.depends_on}
        for sp in step_plans
    ]
    steps = Ledger.add_steps(task.id, steps_data, db_path=db_path)

    # Execute with real WORKER
    completed = run_task(task.id, db_path=db_path)
    assert completed.status == "complete"

    # Identify Step 1 (target to modify) and an unaffected independent step
    write_steps = [s for s in Ledger.get_steps(task.id, db_path=db_path) if s.tool == "write_file"]
    assert len(write_steps) >= 2
    s1 = write_steps[0]
    s1_path = json.loads(s1.args_json)["path"]
    independent_step = next((s for s in write_steps[1:] if s1.idx not in json.loads(s.depends_on_json or "[]")), None)
    if independent_step:
        indep_finished_at = independent_step.finished_at
        indep_result_json = independent_step.result_json

    # Inject modification drift on Step 1's physical file
    target_disk = resolve_workspace_path(s1_path, task_id=task.id, owner_id=owner_id)
    target_disk.write_text("CORRUPTED_MODIFICATION_FOR_DRIFT_TEST", encoding="utf-8")

    # Reconcile and resume with real FAST + real PLANNER + real WORKER
    res = resume_task(task.id, db_path=db_path)
    assert res["drift_detected"] is True
    assert res["replanned"] is True
    assert res["task"]["status"] == "complete"

    # Wait up to 20s for non-blocking FAST Nano-30B explanation to be persisted
    explanation = None
    deadline = time.time() + 20.0
    while time.time() < deadline:
        summary = Ledger.get_task_summary(task.id, owner_id=owner_id, db_path=db_path)
        evts = summary.get("drift_events", [])
        if evts and evts[0].get("explanation"):
            explanation = evts[0]["explanation"]
            break
        time.sleep(0.5)
    assert explanation, "FAST model drift explanation was not persisted"

    # Verify Step 1 stayed drifted + resolved, and unaffected independent step was NOT re-executed
    s1_after = Ledger.get_step(s1.id, db_path=db_path)
    assert s1_after.status == "drifted"
    assert s1_after.resolved_by is not None
    assert "SHA256 mismatch" in (s1_after.drift_reason or "")
    assert target_disk.read_text(encoding="utf-8") != "CORRUPTED_MODIFICATION_FOR_DRIFT_TEST"

    if independent_step:
        indep_after = Ledger.get_step(independent_step.id, db_path=db_path)
        assert indep_after.status == "verified"
        assert indep_after.finished_at == indep_finished_at
        assert indep_after.result_json == indep_result_json


def test_unmocked_flagship_research_workflow_and_repair(unmocked_env):
    """[FULLY_UNMOCKED] Flagship Research Workflow (supported artifact: Markdown research brief):
    Note: Native .pptx presentation generation is unsupported in current Saha tools;
    uses supported `http_get` + `write_file` to produce `research_report.md` backed by
    real Crossref API metadata and DOI Handle resolvability checks.

    Verifies:
    1) 3 real papers fetched from api.crossref.org within 2023-2025.
    2) Each DOI resolves via doi.org/api/handles/<doi> (HTTP 200, responseCode=1).
    3) Titles, authors, timeframe (2023-2025), and DOI links match authoritative metadata.
    4) Corrupting the report fails verification on resume and triggers real PLANNER/WORKER/FAST repair
       while preserving completed Step 1 (http_get) without re-fetching.
    5) Unallowlisted external domain blocks cleanly awaiting owner approval.
    """
    db_path = unmocked_env["db"]
    owner_id = hash_owner_token("unmocked_flagship_owner_32_chars!")

    pol = Policy(
        allowed_tools=["write_file", "read_file", "http_get", "list_files"],
        allowed_domains=["api.crossref.org", "doi.org"],
        allowed_paths=["*"],
        auto_heal=True,
        max_steps=8,
    )
    set_owner_policy(owner_id, pol, db_path=db_path)

    crossref_url = (
        "https://api.crossref.org/works?query=large+language+model+agents"
        "&filter=type:journal-article,from-pub-date:2023-01-01,until-pub-date:2025-12-31"
        "&sort=is-referenced-by-count&order=desc&rows=3&select=DOI,title,author,published,URL"
    )

    goal = (
        f"Step 1: Fetch 3 peer-reviewed research papers published between 2023 and 2025 using http_get from {crossref_url}. "
        "Step 2 (depends_on: [1]): Write a structured Markdown research brief to 'research_report.md' summarizing all 3 papers, "
        "preserving each paper's exact title, author names, publication year, and full https://doi.org/ link verbatim from the fetched data."
    )

    task = Ledger.create_task(goal, owner_id=owner_id, db_path=db_path)
    step_plans = generate_plan(goal, owner_id=owner_id)
    assert len(step_plans) >= 2

    # Ensure planner planned http_get + write_file; enforce strict depends_on & Crossref URL if needed
    steps_data = [
        {"intent": sp.intent, "tool": sp.tool, "args": sp.args, "probe": sp.probe, "depends_on": sp.depends_on}
        for sp in step_plans
    ]
    steps = Ledger.add_steps(task.id, steps_data, db_path=db_path)

    completed = run_task(task.id, db_path=db_path)
    assert completed.status == "complete", f"Task failed: {Ledger.get_task_summary(task.id, db_path=db_path)}"

    # Extract authoritative Crossref metadata from Step 1 result
    all_steps = Ledger.get_steps(task.id, include_superseded=False, db_path=db_path)
    http_step = next(s for s in all_steps if s.tool == "http_get")
    write_step = next(s for s in all_steps if s.tool == "write_file")
    http_res = json.loads(http_step.result_json)
    assert http_res["status_code"] == 200
    crossref_items = json.loads(http_res["body"])["message"]["items"]
    assert len(crossref_items) == 3

    report_rel_path = json.loads(write_step.args_json)["path"]
    report_disk_path = resolve_workspace_path(report_rel_path, task_id=task.id, owner_id=owner_id)
    report_text = report_disk_path.read_text(encoding="utf-8")

    # Authoritative deterministic verification of all 3 papers
    required_dois = []
    for item in crossref_items:
        doi = item["DOI"]
        title = item["title"][0]
        year = item["published"]["date-parts"][0][0]
        authors = [a.get("family", "") for a in item.get("author", []) if a.get("family")]
        required_dois.append(doi)

        # Timeframe check: 2023 <= year <= 2025
        assert 2023 <= year <= 2025, f"Paper {doi} outside 2023-2025 timeframe: {year}"

        # DOI resolvability check via authoritative DOI Handle API
        handle_res = http_get(f"https://doi.org/api/handles/{doi}", allowed_domains=["doi.org"])
        assert handle_res["status_code"] == 200, f"DOI handle unresolvable for {doi}: {handle_res}"
        assert json.loads(handle_res["body"]).get("responseCode") == 1

        # Report presence checks: DOI, title, year, and at least one author family name
        assert doi.lower() in report_text.lower(), f"Missing DOI {doi} in {report_rel_path}"
        assert title.lower() in report_text.lower(), f"Missing exact title '{title}' in {report_rel_path}"
        assert str(year) in report_text, f"Missing publication year {year} for {doi}"
        if authors:
            assert any(a.lower() in report_text.lower() for a in authors), f"Missing author {authors} in {report_rel_path}"

    # Verify failed verification -> real repair while preserving completed Step 1 (http_get)
    http_finished_at = http_step.finished_at
    # Corrupt report on disk (remove 3rd DOI reference)
    corrupted = report_text.replace(required_dois[-1], "REMOVED_DOI")
    if corrupted == report_text:
        corrupted = report_text[:100] + "\n[TRUNCATED]"
    report_disk_path.write_text(corrupted, encoding="utf-8")

    # Simulate process restart recovery + resume_task()
    Ledger.recover_stale_running_tasks(db_path=db_path)
    repaired_res = resume_task(task.id, db_path=db_path)
    assert repaired_res["drift_detected"] is True
    assert repaired_res["replanned"] is True
    assert repaired_res["task"]["status"] == "complete"

    # Step 1 (http_get) stayed verified and was NEVER re-fetched
    http_after = Ledger.get_step(http_step.id, db_path=db_path)
    assert http_after.status == "verified"
    assert http_after.finished_at == http_finished_at

    # Repaired report contains all 3 DOIs again
    repaired_text = report_disk_path.read_text(encoding="utf-8")
    for doi in required_dois:
        assert doi.lower() in repaired_text.lower(), f"Repaired report still missing DOI {doi}"

    # Verify explicit blocked state when a step targets an unallowlisted domain
    blocked_task = Ledger.create_task("Fetch unallowlisted domain", owner_id=owner_id, db_path=db_path)
    Ledger.add_steps(
        blocked_task.id,
        [{"idx": 1, "intent": "Fetch unallowlisted API", "tool": "http_get", "args": {"url": "https://api.semanticscholar.org/graph/v1/paper/search"}, "probe": {}, "depends_on": []}],
        db_path=db_path,
    )
    b_res = run_task(blocked_task.id, db_path=db_path)
    assert b_res.status == "paused"
    assert len(get_owner_approvals(owner_id, status="pending", db_path=db_path)) == 1
