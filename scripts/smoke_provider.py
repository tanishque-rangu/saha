#!/usr/bin/env python3
"""Opt-in real provider smoke test.

Makes ONE tiny real call per configured role (PLANNER, WORKER, FAST)
and prints provider, model, latency, and status only.
Never prints, logs, or stores raw API keys, prompt content, or response content.

Refuses to execute unless SAHA_RUN_REAL_SMOKE=1 is explicitly set in environment.
"""

import os
import sys
import time
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.llm import call_llm, get_role_config


def run_smoke() -> int:
    # 1. Enforce strict opt-in check
    if os.getenv("SAHA_RUN_REAL_SMOKE") != "1":
        print(
            "[OPT-IN REQUIRED] scripts/smoke_provider.py makes real external network calls.\n"
            "To execute, explicitly set SAHA_RUN_REAL_SMOKE=1 in your environment.",
            file=sys.stderr,
        )
        return 1

    print("=================================================================")
    print("Saha Real Provider Smoke Verification (SAHA_RUN_REAL_SMOKE=1)")
    print("Guarantees: Status and latency reporting only. Zero secrets printed.")
    print("=================================================================")

    roles = ["PLANNER", "WORKER", "FAST"]
    failures = 0

    for role_name in roles:
        cfg = get_role_config(role_name)
        key_var = cfg.api_key_env
        has_key = bool(os.getenv(key_var) and os.getenv(key_var).strip() != "your_key_here")

        print(f"\nRole: {role_name}")
        print(f"  Provider : {cfg.provider}")
        print(f"  Model    : {cfg.model}")
        print(f"  Key Env  : {key_var} ({'Configured' if has_key else 'Missing'})")

        if not has_key:
            print(f"  Status   : SKIPPED (Environment variable '{key_var}' not set)")
            continue

        t_start = time.perf_counter()
        try:
            # Send tiny 1-token probe
            call_llm(
                role=role_name.lower(),
                messages=[{"role": "user", "content": "Respond with OK."}],
                max_tokens=8,
                timeout=20.0,
            )
            t_end = time.perf_counter()
            latency_ms = (t_end - t_start) * 1000.0
            print(f"  Latency  : {latency_ms:.1f} ms")
            print("  Status   : SUCCESS")
        except Exception as err:
            t_end = time.perf_counter()
            latency_ms = (t_end - t_start) * 1000.0
            print(f"  Latency  : {latency_ms:.1f} ms")
            print(f"  Status   : FAILED ({type(err).__name__})")
            failures += 1

    print("\n=================================================================")
    if failures == 0:
        print("Smoke verification complete: All attempted providers answered.")
        return 0
    else:
        print(f"Smoke verification complete: {failures} provider call(s) failed.")
        return 1


if __name__ == "__main__":
    sys.exit(run_smoke())
