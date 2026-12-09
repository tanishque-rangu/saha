#!/usr/bin/env python3
"""Reproducible Phase 1 Evidence Runner (Fully Unmocked).

Runs in an isolated temporary DB and workspace, captures:
1. Real flagship research workflow (Crossref API + DOI Handle verification + research_report.md)
2. Real drift injection (corruption of research_report.md) & real FAST/PLANNER/WORKER repair
3. Real OS subprocess SIGKILL crash-recovery with real WORKER LLM
Writes sanitized artifacts and ledger logs to docs/phase1-reliability/.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
load_dotenv(PROJECT_ROOT / ".env")

from backend.db import get_llm_metrics, hash_owner_token, init_db
from backend.executor import run_task
from backend.ledger import Ledger
from backend.planner import generate_plan
from backend.policy import Policy, set_owner_policy
from backend.resume import resume_task
from backend.tools.http import http_get
from backend.tools.sandbox import resolve_workspace_path


def format_steps_table(steps: list[dict], title: str) -> str:
    lines = ["=" * 96, f" {title}", "=" * 96]
    lines.append(f"{'Seq':<4} {'Idx':<4} {'Status':<12} {'Tool':<12} {'Deps':<10} {'Intent'}")
    lines.append("-" * 96)
    for s in steps:
        lines.append(
            f"{s.get('seq', 0):<4} {s.get('idx', 0):<4} {s.get('status', ''):<12} "
            f"{s.get('tool', ''):<12} {str(s.get('depends_on', [])):<10} {s.get('intent', '')[:48]}"
        )
        if s.get("drift_reason"):
            lines.append(f"      -> drift_reason: {s['drift_reason']}")
        if s.get("resolved_by"):
            lines.append(f"      -> resolved_by: {s['resolved_by']}")
        if s.get("superseded_by"):
            lines.append(f"      -> superseded_by: {s['superseded_by']}")
    lines.append("=" * 96)
    return "\n".join(lines)


def main() -> int:
    if os.getenv("SAHA_ALLOW_REAL_LLM_TESTS") != "1":
        print("Set SAHA_ALLOW_REAL_LLM_TESTS=1 to run unmocked evidence capture.", file=sys.stderr)
        return 2

    out_dir = PROJECT_ROOT / "docs" / "phase1-reliability"
    out_dir.mkdir(parents=True, exist_ok=True)
    log_lines: list[str] = []

    def log(msg: str = ""):
        print(msg)
        log_lines.append(msg)

    with tempfile.TemporaryDirectory(prefix="saha_phase1_evidence_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        db_path = str(tmp_path / "evidence.db")
        ws_path = tmp_path / "workspace"
        marker_dir = tmp_path / "markers"
        ws_path.mkdir(parents=True, exist_ok=True)
        marker_dir.mkdir(parents=True, exist_ok=True)

        os.environ["SAHA_DB_PATH"] = db_path
        os.environ["SAHA_WORKSPACE_ROOT"] = str(ws_path)
        os.environ["SAHA_MODE"] = "dev"
        os.environ["SAHA_PUBLIC_MODE"] = "false"
        os.environ["SAHA_DEMO_MODE"] = "true"
        os.environ["SAHA_DAILY_LLM_CALL_CAP"] = "200"

        init_db(db_path)

        # -----------------------------------------------------------------
        # PART A: Flagship Research Workflow + Drift Repair
        # -----------------------------------------------------------------
        owner_id = hash_owner_token("phase1_evidence_owner_token_32_ch!")
        set_owner_policy(
            owner_id,
            Policy(
                allowed_tools=["write_file", "read_file", "http_get", "list_files"],
                allowed_domains=["api.crossref.org", "doi.org"],
                allowed_paths=["*"],
                auto_heal=True,
                max_steps=8,
            ),
            db_path=db_path,
        )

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

        t0 = time.perf_counter()
        task = Ledger.create_task(goal, owner_id=owner_id, db_path=db_path)
        plans = generate_plan(goal, owner_id=owner_id)
        Ledger.add_steps(
            task.id,
            [{"intent": sp.intent, "tool": sp.tool, "args": sp.args, "probe": sp.probe, "depends_on": sp.depends_on} for sp in plans],
            db_path=db_path,
        )
        completed = run_task(task.id, db_path=db_path)
        t_exec = time.perf_counter() - t0
        log(f"[PART A] Flagship workflow initial completion: status={completed.status} in {t_exec:.2f}s")
        pre_sum = Ledger.get_task_summary(task.id, owner_id=owner_id, db_path=db_path)
        log(format_steps_table(pre_sum["steps"], "FLAGSHIP WORKFLOW - INITIAL VERIFIED LEDGER"))

        # Authoritative verification against Crossref + DOI Handle API
        active = Ledger.get_steps(task.id, include_superseded=False, db_path=db_path)
        http_step = next(s for s in active if s.tool == "http_get")
        write_step = next(s for s in active if s.tool == "write_file")
        items = json.loads(json.loads(http_step.result_json)["body"])["message"]["items"]
        report_rel = json.loads(write_step.args_json)["path"]
        report_file = resolve_workspace_path(report_rel, task_id=task.id, owner_id=owner_id)
        report_text = report_file.read_text(encoding="utf-8")

        for idx, item in enumerate(items, 1):
            doi = item["DOI"]
            title = item["title"][0]
            year = item["published"]["date-parts"][0][0]
            hres = http_get(f"https://doi.org/api/handles/{doi}", allowed_domains=["doi.org"])
            log(f"  Paper {idx}: year={year}, doi={doi}, doi_handle_status={hres['status_code']}, in_report={doi.lower() in report_text.lower()}")

        # Inject drift by corrupting research_report.md on disk
        target_doi = items[-1]["DOI"]
        report_file.write_text(report_text.replace(target_doi, "REMOVED_DOI"), encoding="utf-8")
        log(f"\n[PART A] Injected modification drift into {report_rel} (removed {target_doi}). Running resume_task()...")

        t1 = time.perf_counter()
        repaired = resume_task(task.id, db_path=db_path)
        t_repair = time.perf_counter() - t1
        # Wait briefly for non-blocking FAST explanation
        deadline = time.time() + 15.0
        while time.time() < deadline:
            s_chk = Ledger.get_task_summary(task.id, owner_id=owner_id, db_path=db_path)
            if s_chk["drift_events"] and s_chk["drift_events"][0].get("explanation"):
                break
            time.sleep(0.5)

        post_sum = Ledger.get_task_summary(task.id, owner_id=owner_id, db_path=db_path)
        log(f"[PART A] Drift repair complete: status={repaired['task']['status']} in {t_repair:.2f}s")
        if post_sum["drift_events"]:
            log(f"  FAST Auditor Explanation: {post_sum['drift_events'][0].get('explanation')}")
        log(format_steps_table(post_sum["steps"], "FLAGSHIP WORKFLOW - POST DRIFT REPAIR LEDGER"))

        # Save final verified artifact copy
        shutil.copy2(report_file, out_dir / "sample_research_report.md")

        # -----------------------------------------------------------------
        # PART B: Real OS Subprocess Crash Recovery (Unmocked)
        # -----------------------------------------------------------------
        crash_goal = (
            "Create exactly two independent files: crash_a.txt with 2 facts about SQLite WAL, "
            "and crash_b.txt with 2 facts about SHA-256."
        )
        crash_task = Ledger.create_task(crash_goal, owner_id=owner_id, db_path=db_path)
        crash_plans = generate_plan(crash_goal, owner_id=owner_id)
        crash_steps = Ledger.add_steps(
            crash_task.id,
            [{"intent": sp.intent, "tool": sp.tool, "args": sp.args, "probe": sp.probe, "depends_on": sp.depends_on} for sp in crash_plans],
            db_path=db_path,
        )
        worker_script = PROJECT_ROOT / "scripts" / "unmocked_crash_worker.py"
        sub_env = os.environ.copy()
        sub_env["PYTHONPATH"] = str(PROJECT_ROOT)

        p1 = subprocess.Popen(
            [sys.executable, str(worker_script), "phase1_run_until_step2_inflight", crash_task.id, db_path, str(ws_path), str(marker_dir)],
            env=sub_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        t_wait = time.time() + 45.0
        while time.time() < t_wait and not (marker_dir / "step2_inflight.marker").exists():
            time.sleep(0.2)
        p1.kill()
        p1.wait(timeout=10)
        log(f"\n[PART B] Process 1 SIGKILLed mid-task. Step 1={Ledger.get_step(crash_steps[0].id, db_path=db_path).status}, Step 2={Ledger.get_step(crash_steps[1].id, db_path=db_path).status}")

        p2 = subprocess.run(
            [sys.executable, str(worker_script), "phase2_recover_and_resume", crash_task.id, db_path, str(ws_path), str(marker_dir)],
            env=sub_env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        crash_sum = Ledger.get_task_summary(crash_task.id, owner_id=owner_id, db_path=db_path)
        log(f"[PART B] Process 2 recovery exit={p2.returncode}, final_status={crash_sum['task']['status']}, is_complete={crash_sum['is_complete']}")
        log(format_steps_table(crash_sum["steps"], "OS CRASH RECOVERY - FINAL LEDGER"))
        assert p2.returncode == 0 and crash_sum["is_complete"], "Part B crash recovery failed"

        # LLM Telemetry summary
        metrics = get_llm_metrics(owner_id=owner_id, db_path=db_path)
        log("\n[TELEMETRY] Recorded llm_calls:")
        for m in metrics["models"]:
            log(
                f"  role={m['role']} model={m['model']} calls={m['call_count']} "
                f"avg_latency_ms={m['avg_latency_ms']:.1f} tokens={m['total_tokens']}"
            )

    (out_dir / "unmocked_evidence_run.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    print(f"\nSaved artifacts and log to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
