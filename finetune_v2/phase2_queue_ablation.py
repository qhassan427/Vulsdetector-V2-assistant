"""Wait for the main Phase 2 run to finish, then run the no-tools ablation.

The two runs must not overlap: they share provider quota, and running them
concurrently would make the timing and rate-limit figures meaningless. This
polls for the main run's process to exit, then launches the ablation over the
same 243 alerts with the resolvers withheld.

Run:  python finetune_v2/phase2_queue_ablation.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PHASE2 = os.path.join(ROOT, "phase2")
MAIN_RESULTS = os.path.join(PHASE2, "results_gemini_primary.jsonl")
POLL_SECONDS = 60
EXPECTED_ALERTS = 243


def main_run_active() -> bool:
    """True while a phase2_agent process without --no-tools is alive."""
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | "
             "Where-Object { $_.CommandLine -like '*phase2_agent*' -and "
             "$_.CommandLine -notlike '*--no-tools*' } | "
             "Measure-Object | Select-Object -ExpandProperty Count"],
            capture_output=True, text=True, timeout=60,
        )
        return int((out.stdout or "0").strip() or 0) > 0
    except Exception:
        return False


def completed_rows() -> int:
    try:
        with open(MAIN_RESULTS, encoding="utf-8") as handle:
            return sum(1 for line in handle if line.strip())
    except OSError:
        return 0


def main() -> None:
    print(f"waiting for the main Phase 2 run ({completed_rows()}/{EXPECTED_ALERTS} rows so far)")
    idle_polls = 0
    while True:
        if main_run_active():
            idle_polls = 0
        else:
            idle_polls += 1
            # Two consecutive quiet polls, so a momentary gap between a process
            # exiting and a resume starting is not mistaken for completion.
            if idle_polls >= 2:
                break
        time.sleep(POLL_SECONDS)

    rows = completed_rows()
    print(f"main run finished with {rows}/{EXPECTED_ALERTS} rows; starting no-tools ablation\n")
    sys.stdout.flush()

    subprocess.run(
        [sys.executable, "phase2_agent.py",
         "--provider", "groq", "--fallback", "gemini",
         "--role", "both", "--no-tools", "--out", "ablation_notools"],
        cwd=HERE,
    )

    print("\nablation complete; running analysis")
    subprocess.run([sys.executable, "phase2_analyze.py"], cwd=HERE)


if __name__ == "__main__":
    main()
