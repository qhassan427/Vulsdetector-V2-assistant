# End-to-End Evidence Pipeline Demo

## Automated demonstration

Run:

```powershell
npm run evidence-contract:test
npm run codeql-query:test
npm run integration:fast
npm run package:vsix:smoke
```

These commands demonstrate:

1. A constant copy beyond a fixed capacity produces `violation-supported`.
2. A matching constant extent and a correctly dominating capacity guard produce `bounded-safety-evidenced`.
3. Wrong-capacity, reassigned, preprocessor-controlled, and missing-source cases abstain or report unavailable.
4. An unsafe repair is rejected when it still triggers the originating rule.
5. A repair that introduces another active-rule finding is rejected.
6. A verified repair compiles, clears the originating finding, passes the no-new-findings comparison, replays the property, and receives a version-2 certificate.
7. Changing the patch, source, compiler configuration, rules, or certificate digest invalidates the certificate.
8. Explicit application is followed by compilation and scanner replay; regression causes rollback.
9. A CRLF source patch is applied to the intended function and reverified.
10. The produced VSIX contains the bundle, rules, CodeQL pack, query, and architecture documentation.

## Interactive extension demonstration

1. Open the integration fixture or a C/C++ workspace in VS Code.
2. Run **VulsDetector: Scan Repository**.
3. Approve CodeQL when prompted to demonstrate deep escalation.
4. Open three cards:
   - a supported allocation arithmetic alert;
   - a bounded extent/capacity alert;
   - an unresolved alert with explicit missing evidence.
5. Expand **Vulnerability evidence contract** and **Deep analysis**.
6. Select **Explain and suggest fix** on a Semgrep-originated alert.
7. Confirm the repair section shows compilation, originating scanner, no-new-findings replay, and property replay.
8. Expand the version-2 certificate and inspect source, patch, rules, configuration, evidence and tool-version bindings.
9. Select **Apply Suggested Fix**. This is the explicit approval point.
10. Confirm the post-apply compilation/rescan result. If either fails, the extension rolls the edit back.

Do not demonstrate automatic application for a CodeQL-originated finding; that path is intentionally blocked.

For a project-specific replay demonstration, configure `vulsdetector.repairTestCommand` or `vulsdetector.repairWitnessCommand` with the `{patchedFile}` placeholder. The command must exit zero to permit certification.
