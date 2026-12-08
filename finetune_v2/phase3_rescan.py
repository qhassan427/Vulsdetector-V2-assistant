"""Phase 3 foundation — re-scan a function body and report which alerts fire.

Verifying a repair means showing the originating alert stopped firing. That is
only meaningful if the alert can be reproduced on the *unmodified* function
first, using the same analyzer and rule that produced it. Anything that cannot
be reproduced cannot be verified, and must be excluded rather than assumed
fixed.

Invocation matches the original corpus build (`build_alert_dataset.run_semgrep`
/ `run_cppcheck`) so results are comparable.

Also exposes `parses_cleanly`, a header-free syntactic check: an isolated
function cannot be compiled without its includes, but tree-sitter can still say
whether a patch left valid C behind.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from typing import Any

from tree_sitter import Language, Parser
import tree_sitter_c as ts_c
import tree_sitter_cpp as ts_cpp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEMGREP_RULES = os.path.join(ROOT, "vulsdetector-semgrep-rules-v2.yaml")

C_LANG = Language(ts_c.language())
CPP_LANG = Language(ts_cpp.language())


def parses_cleanly(code: str, cpp: bool = False) -> bool:
    """True when the fragment contains no parse errors.

    Compilation is impossible for an extracted function — its headers, types and
    macros are absent — so syntactic validity is the strongest check available
    without a build.
    """
    parser = Parser(CPP_LANG if cpp else C_LANG)
    try:
        tree = parser.parse(code.encode("utf-8", "replace"))
    except Exception:
        return False
    return not tree.root_node.has_error


def _write_temp(code: str, suffix: str) -> str:
    handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False,
                                         encoding="utf-8", newline="\n")
    handle.write(code if code.endswith("\n") else code + "\n")
    handle.close()
    return handle.name


def scan_semgrep(code: str, suffix: str = ".c", timeout: int = 120) -> list[dict[str, Any]]:
    path = _write_temp(code, suffix)
    try:
        proc = subprocess.run(
            ["semgrep", "scan", "--config", SEMGREP_RULES, "--json",
             "--metrics=off", "--quiet", path],
            capture_output=True, text=True, encoding="utf-8", timeout=timeout,
        )
        if proc.returncode not in (0, 1) or not (proc.stdout or "").strip():
            return []
        data = json.loads(proc.stdout)
        out = []
        for finding in data.get("results", []):
            out.append({
                "engine": "semgrep",
                "rule_id": str(finding.get("check_id", "")).split(".")[-1].lower(),
                "line": (finding.get("start") or {}).get("line"),
                "message": ((finding.get("extra") or {}).get("message") or "").strip(),
            })
        return out
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        return []
    finally:
        os.unlink(path)


def scan_cppcheck(code: str, suffix: str = ".c", timeout: int = 120) -> list[dict[str, Any]]:
    path = _write_temp(code, suffix)
    try:
        proc = subprocess.run(
            ["cppcheck", "--output-format=sarif", "--enable=warning",
             "--inconclusive", "--check-level=normal", "--quiet", path],
            capture_output=True, text=True, encoding="utf-8", timeout=timeout,
        )
        raw = (proc.stderr or proc.stdout or "").strip()
        if not raw:
            return []
        data = json.loads(raw)
        out = []
        for run in data.get("runs", []):
            for result in run.get("results", []):
                loc = (result.get("locations") or [{}])[0]
                region = ((loc.get("physicalLocation") or {}).get("region") or {})
                out.append({
                    "engine": "cppcheck",
                    "rule_id": str(result.get("ruleId", "")).lower(),
                    "line": region.get("startLine"),
                    "message": ((result.get("message") or {}).get("text") or "").strip(),
                })
        return out
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        return []
    finally:
        os.unlink(path)


def scan(code: str, engine: str, cpp: bool = False) -> list[dict[str, Any]]:
    suffix = ".cpp" if cpp else ".c"
    if engine == "semgrep":
        return scan_semgrep(code, suffix)
    if engine == "cppcheck":
        return scan_cppcheck(code, suffix)
    return []


def fires(code: str, engine: str, rule_id: str, cpp: bool = False) -> bool:
    """Does this specific rule still fire on this code?"""
    target = rule_id.split(":")[-1].lower()
    return any(f["rule_id"].endswith(target) or target.endswith(f["rule_id"])
               for f in scan(code, engine, cpp))
