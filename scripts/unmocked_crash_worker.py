#!/usr/bin/env python3
"""Fully unmocked subprocess worker for Phase 1 real OS crash-recovery verification.

Modes:
- phase1_run_until_step2_inflight <task_id> <db_path> <ws_path> <marker_dir>:
    Executes Step 1 with real WORKER LLM, writes step1_done.marker, marks Step 2
    running, writes step2_inflight.marker, and waits to be SIGKILLed mid-task.
- phase2_recover_and_resume <task_id> <db_path> <ws_path> <marker_dir>:
    Runs real startup recovery (recover_stale_running_tasks) and resume_task()
    with zero mocks against the real SQLite WAL database and workspace.
"""

import os
import sys
import time
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
load_dotenv(PROJECT_ROOT / ".env")

from backend.db import init_db
from backend.executor import execute_step, is_task_actively_running
from backend.ledger import Ledger
from backend.resume import resume_task


def main() -> int:
    if len(sys.argv) != 6:
        print("Usage: unmocked_crash_worker.py <mode> <task_id> <db_path> <ws_path> <marker_dir>", file=sys.stderr)
        return 2

    mode, task_id, db_path, ws_path, marker_dir = sys.argv[1:6]
    os.environ["SAHA_DB_PATH"] = db_path
    os.environ["SAHA_WORKSPACE_ROOT"] = ws_path
    os.environ["SAHA_PUBLIC_MODE"] = "false"
    os.environ["SAHA_MODE"] = "dev"
    os.environ["SAHA_DEMO_MODE"] = "true"

    marker_path = Path(marker_dir)
    marker_path.mkdir(parents=True, exist_ok=True)
    init_db(db_path)

    if mode == "phase1_run_until_step2_inflight":
        steps = Ledger.get_steps(task_id, include_superseded=False, db_path=db_path)
        assert len(steps) >= 2, f"Expected >=2 steps, got {len(steps)}"
        Ledger.update_task_status(task_id, "running", db_path=db_path)

        # Execute Step 1 for real (real WORKER LLM + real file write + real SHA-256 probe)
        s1 = execute_step(steps[0].id, db_path=db_path)
        assert s1.status == "verified", f"Step 1 failed: {s1.error}"
        (marker_path / "step1_done.marker").write_text(s1.finished_at or "done", encoding="utf-8")

        # Transition Step 2 to running and pause before completion so parent can SIGKILL
        Ledger.mark_step_running(steps[1].id, db_path=db_path)
        (marker_path / "step2_inflight.marker").write_text("inflight", encoding="utf-8")

        # Wait to be terminated mid-flight
        time.sleep(30.0)
        return 0

    if mode == "phase2_recover_and_resume":
        recovered = Ledger.recover_stale_running_tasks(db_path=db_path)
        (marker_path / "recovered_ids.txt").write_text(",".join(recovered), encoding="utf-8")
        # Wait for any auto-heal daemon thread spawned by recover_stale_running_tasks
        while is_task_actively_running(task_id, db_path=db_path):
            time.sleep(0.1)
        res = resume_task(task_id, db_path=db_path)
        while is_task_actively_running(task_id, db_path=db_path):
            time.sleep(0.1)
        final_task = Ledger.get_task(task_id, db_path=db_path)
        final_status = final_task.status if final_task else res["task"]["status"]
        (marker_path / "resume_status.txt").write_text(final_status, encoding="utf-8")
        return 0 if final_status == "complete" else 1

    print(f"Unknown mode: {mode}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
