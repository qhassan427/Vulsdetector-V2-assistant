VulsDetector Real Repository Scan Evaluation Baseline - v1.1
Target: Damn_Vulnerable_CPP_Program
Date: 2026-07-05

This baseline documents the results of scanning the Damn_Vulnerable_CPP_Program (a real C/C++ repository) using the VulsDetector extension.

Key Enhancements in v1.1:
1. Resolved "CWE-unknown" mappings for CodeQL rules.
   Rules such as:
   - cpp/unused-local-variable -> CWE-563
   - cpp/new-array-delete-mismatch -> CWE-762
   - cpp/path-injection -> CWE-22
   - cpp/incorrect-allocation-error-handling -> CWE-391
   All CodeQL security findings are now properly mapped and accounted for in the summary dashboard counts.

2. Comment-Stripping in Fix Verifier:
   Added stripCommentsAndStrings() to strip comments and double-quoted string literals before evaluating regex-based safety checks. 
   This successfully resolved the false-positive warning on the double-free (CWE-415) and memcpy (CWE-119) fixes where formatting hyphens and comments (e.g. "--- Double Free ---") were incorrectly matched by the subtraction check.

3. Verified Auto-fallback functionality:
   Groq and Gemini operated in "Auto" mode. When Groq hit the rate limits, Gemini (gemini-3.1-flash-lite) took over seamlessly for the remaining scans.
