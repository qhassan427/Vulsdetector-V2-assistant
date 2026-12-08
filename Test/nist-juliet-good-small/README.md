# Juliet good-only small workspace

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
