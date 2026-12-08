# Fix Verification Certificates

VulsDetector offers an applicable C/C++ fix only after the proposed replacement passes both existing gates:

1. the patched translation unit compiles with the configured C or C++ compiler; and
2. the originating scanner rule no longer reports the patched location.

After both gates pass, the extension creates an in-memory verification certificate bound to:

- the complete source file before application;
- the exact replacement code;
- the active Semgrep rules file;
- the originating CWE, rule ID, and scanner engine; and
- the configured compiler command and language standard.

The certificate and its SHA-256 fields are shown in the results UI and included in JSON, CSV, and Markdown exports. They provide an auditable record of what was checked.

## Application gate

VulsDetector validates the certificate when creating a patch candidate and again immediately before editing the document. Application is rejected if:

- the source file changed;
- the suggested replacement changed;
- the scanner rules changed;
- the configured compiler or language standard changed;
- the alert identity does not match; or
- the certificate is missing, incomplete, or has a mismatched integrity digest.

A rejected or stale candidate is not applied. The user must run explanation and verification again. Successful verification still requires explicit user approval before application.

After approval and save, VulsDetector compiles the actual saved translation unit and reruns the originating Semgrep or secret rule over the replacement range. The operation reports success only when both checks pass. If either check fails, VulsDetector attempts to restore and save the original function so an unverified edit is not silently retained.

Patch application exposes four explicit outcomes:

- `applied_reverified`: the edit was saved, compiled, and passed its originating-rule check;
- `rejected`: no edit was accepted because the candidate or certificate was stale or invalid;
- `rolled_back`: application or post-apply verification failed and the exact original text was restored; and
- `rollback_failed`: the complete document changed concurrently or restoration failed, so manual inspection is required.

Rollback compares the complete current document with the exact expected patched document before restoring anything. This prevents VulsDetector from overwriting unrelated concurrent edits. Batch application reports reverified, rolled-back, rollback-failed, and rejected counts separately.

## Security boundary

The certificate is an internal integrity record, not a cryptographic signature or proof produced by a trusted external service. Its digest detects accidental or in-process field changes during the extension workflow, while the source, patch, rules, and configuration freshness checks prevent applying evidence produced for a different state. It does not authenticate exported reports after they leave the extension.

CodeQL-originated fixes remain non-applicable because rebuilding and rescanning a patched CodeQL database is not implemented.

## Regression coverage

`npm run integration:fast` covers:

- certificate issuance only after compilation and originating-rule success;
- rejection of patch and certificate-field tampering;
- rejection after source changes;
- rejection after compiler configuration changes;
- save-failure and post-apply compiler-failure rollback;
- refusal to overwrite a concurrent whole-file change;
- mixed-success batch result accounting;
- successful application after restoring the exact verified source; and
- compilation and originating-rule verification against the saved source after application;
- correct application in CRLF source files.
