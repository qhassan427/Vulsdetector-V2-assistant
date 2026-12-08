"""Extract a small, traceable good-only workspace from the official Juliet archive."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

source = Path(r"D:\FYP\Test\nist-juliet-1.3\C")
target = Path(r"D:\FYP\Test\nist-juliet-good-small")
evidence = Path(r"D:\FYP\task-evidence\juliet-good-small")
groups = {
    121: ["char_type_overrun_memcpy", "char_type_overrun_memmove", "CWE131_loop", "CWE131_memcpy"],
    122: ["char_type_overrun_memcpy", "char_type_overrun_memmove", "CWE131_loop", "CWE131_memcpy"],
    134: ["char_environment_printf", "char_environment_fprintf", "char_file_printf", "char_file_fprintf"],
    401: ["char_calloc", "char_malloc", "int64_t_calloc", "int64_t_malloc"],
    415: ["malloc_free_char", "malloc_free_int64_t", "malloc_free_int", "malloc_free_long"],
    476: ["char", "int64_t", "int", "long"],
}
known = {"OMITBAD": True, "OMITGOOD": False, "INCLUDEMAIN": True}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def extract(text):
    """Resolve only Juliet's three harness guards, preserving platform guards."""
    stack = []
    output, lines = [], []
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        match = re.match(r"\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b(.*)", line)
        active = all(value for _, value in stack)
        if match:
            command, argument = match.groups()
            argument = re.sub(r"/\*.*?\*/", "", argument).strip()
            if command in ("ifdef", "ifndef", "if"):
                controlled = command != "if" and argument in known
                enabled = known[argument] if controlled else True
                if controlled and command == "ifndef":
                    enabled = not enabled
                if not controlled and active:
                    output.append(line)
                    lines.append(number)
                stack.append((controlled, enabled))
            elif command in ("else", "elif"):
                if not stack:
                    raise ValueError("Unmatched conditional")
                controlled, enabled = stack[-1]
                if controlled:
                    if command == "elif":
                        raise ValueError("Unexpected elif in Juliet harness guard")
                    stack[-1] = (True, not enabled)
                elif active:
                    output.append(line)
                    lines.append(number)
            else:
                controlled, _ = stack.pop()
                if not controlled and active:
                    output.append(line)
                    lines.append(number)
        elif active:
            output.append(line)
            lines.append(number)
    if stack:
        raise ValueError("Unclosed conditional")
    result = "".join(output)
    if re.search(r"\b\w+_bad\s*\(", result):
        raise ValueError("Bad function survived extraction")
    if not re.search(r"\bint\s+main\s*\(", result):
        raise ValueError("Missing standalone main")
    return result, lines


if target.exists():
    raise SystemExit(f"Refusing to overwrite {target}")
compiler = shutil.which("gcc")
if not compiler:
    raise SystemExit("GCC required for verification")
selected = []
for cwe, variants in groups.items():
    directory, = (source / "testcases").glob(f"CWE{cwe}_*")
    for variant in variants:
        original, = directory.rglob(f"CWE{cwe}_*__{variant}_01.c")
        selected.append((cwe, original))
assert len(selected) == 24
target.mkdir()
(target / "cases").mkdir()
(target / "support").mkdir()
evidence.mkdir(parents=True, exist_ok=True)
support = []
for name in ("std_testcase.h", "std_testcase_io.h", "io.c"):
    original = source / "testcasesupport" / name
    destination = target / "support" / name
    shutil.copyfile(original, destination)
    support.append({"path": destination.relative_to(target).as_posix(), "sha256": digest(destination.read_bytes()), "original": str(original)})
manifest = {
    "source": "https://samate.nist.gov/SARD/test-suites/112",
    "archive_sha256": "ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb",
    "transform": "Resolve OMITBAD=1, OMITGOOD undefined, INCLUDEMAIN=1; retain all other code unchanged.",
    "scope": "Good relative to each named CWE; not a guarantee of absence of all weaknesses. Support code is not a labeled negative case.",
    "support": support,
    "cases": [],
}
commands = []
results = []
environment = os.environ.copy()
environment["PATH"] = str(Path(compiler).parent) + os.pathsep + environment["PATH"]
environment.pop("ADD", None)
environment.pop("ADDVAR", None)
with tempfile.TemporaryDirectory(prefix="juliet-good-validation-") as temporary:
    temporary = Path(temporary)
    for cwe, original in selected:
        raw = original.read_bytes()
        text = raw.decode("utf-8")
        extracted, source_lines = extract(text)
        destination = target / "cases" / original.name
        destination.write_text(extracted, encoding="utf-8", newline="")
        manifest["cases"].append({"cwe": cwe, "path": destination.relative_to(target).as_posix(), "original": str(original), "original_sha256": digest(raw), "generated_sha256": digest(destination.read_bytes()), "original_line_for_each_generated_line": source_lines})
        # Independent GCC preprocessing checks equivalence to the upstream good-only build.
        original_command = [compiler, "-E", "-P", "-DOMITBAD", "-DINCLUDEMAIN", "-I", str(source / "testcasesupport"), str(original)]
        generated_command = [compiler, "-E", "-P", "-I", str(target / "support"), str(destination)]
        before = subprocess.run(original_command, capture_output=True, check=True, env=environment).stdout
        after = subprocess.run(generated_command, capture_output=True, check=True, env=environment).stdout
        if re.sub(rb"\s+", b"", before) != re.sub(rb"\s+", b"", after):
            raise RuntimeError(f"Preprocessor equivalence failed: {original.name}")
        executable = temporary / (original.stem + ".exe")
        command = [compiler, "-std=c11", "-I", str(target / "support"), str(destination), str(target / "support" / "io.c"), "-o", str(executable)]
        build = subprocess.run(command, capture_output=True, env=environment)
        if build.returncode:
            raise RuntimeError(build.stderr.decode(errors="replace"))
        run = subprocess.run([str(executable)], cwd=temporary, input=b"", capture_output=True, timeout=10, env=environment)
        if run.returncode:
            raise RuntimeError(f"Runtime failure: {original.name}: {run.returncode}")
        results.append({"case": original.name, "preprocessed_equivalent": True, "compile_exit": build.returncode, "run_exit": run.returncode, "compiler_stderr": build.stderr.decode(errors="replace")})
        commands.append({"directory": str(target), "file": str(destination), "arguments": [compiler, "-std=c11", "-I", str(target / "support"), "-c", str(destination), "-o", str(evidence / (original.stem + ".o"))]})
(target / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
(target / "compile_commands.json").write_text(json.dumps(commands, indent=2), encoding="utf-8")
(evidence / "verification.json").write_text(json.dumps({"compiler": compiler, "cases": results, "count": len(results), "scanner_or_native_ui_tested": False}, indent=2), encoding="utf-8")
(target / "README.md").write_text("""# Juliet good-only small workspace

Open this folder as its own VS Code workspace and run VulsDetector's repository scan.
Do not open the parent Test folder: it also contains the entire mixed Juliet suite.

Contains 24 baseline C cases: four each for CWE-121, CWE-122, CWE-134,
CWE-401, CWE-415 and CWE-476; plus one original support C file and two headers.
Each case has its own main and is a separate program; do not link all cases together.

Vulnerable `_bad` functions/calls were physically removed by resolving Juliet's
OMITBAD/OMITGOOD/INCLUDEMAIN guards. Other code, names and comments are preserved.
Good paths may still contain functions such as strcpy or printf(data) with safe,
fixed inputs; these are useful negative controls rather than automatic evidence of a bug.

All 24 extracted cases were verified equivalent by GCC preprocessing to the
original good-only builds, compiled individually and ran successfully.
These checks do not prove absence of vulnerabilities or predict zero scanner alerts.
Good means the named test weakness is absent according to Juliet's label.
Alerts in cases require review against that specific weakness; support code is unlabeled.
No scanner alerts are suppressed, hidden or relabeled by this workspace.

manifest.json records original paths, hashes, generated hashes and line mappings.
compile_commands.json records local GCC compile arguments for the 24 cases.
Verification evidence: D:/FYP/task-evidence/juliet-good-small/verification.json.
Upstream: https://samate.nist.gov/SARD/test-suites/112 (Juliet C/C++ 1.3, CC0).
""", encoding="utf-8")
assert len(list(target.rglob("*.c"))) == 25
print(json.dumps({"workspace": str(target), "cases": len(results), "c_files_including_support": 25, "preprocessor_equivalence_passed": len(results), "builds_passed": len(results), "runs_passed": len(results)}))
