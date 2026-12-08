"""Compile each Juliet pilot translation unit for CodeQL tracing."""
import json
import subprocess
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "source"
BUILD = ROOT / "build"
GCC = Path(r"C:\msys64\ucrt64\bin\gcc.exe")
GXX = Path(r"C:\msys64\ucrt64\bin\g++.exe")
BUILD.mkdir(exist_ok=True)
counts = Counter()
failures = []

for source in sorted(SOURCE.rglob("*")):
    if source.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx"}:
        continue
    relative = source.relative_to(SOURCE)
    # Every Juliet case contains an identical testcasesupport/io.c copy.
    # Headers are needed, but compiling this support source once per testcase
    # creates thousands of redundant CodeQL compiler invocations.
    if "testcasesupport" in relative.parts:
        counts["skipped_support_sources"] += 1
        continue
    testcase_root = relative.parts[0]
    support = SOURCE / testcase_root / "src" / "testcasesupport"
    compiler = GCC if source.suffix.lower() == ".c" else GXX
    obj = BUILD / testcase_root / ("_".join(relative.parts[1:]) + ".o")
    obj.parent.mkdir(parents=True, exist_ok=True)
    command = [
        str(compiler), "-w", "-DINCLUDEMAIN", "-I", str(support),
        "-c", str(source), "-o", str(obj),
    ]
    completed = subprocess.run(command, capture_output=True, text=True)
    counts["attempted"] += 1
    if completed.returncode == 0:
        counts["compiled"] += 1
    else:
        counts["failed"] += 1
        failures.append({
            "source": str(source), "returncode": completed.returncode,
            "stderr": completed.stderr[-2000:],
        })

(ROOT / "build_stats.json").write_text(json.dumps({
    **dict(counts), "failures": failures,
}, indent=2), encoding="utf-8")
print(json.dumps(dict(counts), indent=2))
# Extraction is still useful when individual platform-specific files fail.
raise SystemExit(0)
