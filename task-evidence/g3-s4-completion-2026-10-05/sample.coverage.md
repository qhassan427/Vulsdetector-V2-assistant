## Analysis coverage

Analysis coverage incomplete: 1 of 1 file analyzed (1 partial).

- Coverage status: incomplete
- Included files: 1; excluded files: 0; analyzed files: 1
- Complete files: 0; partial files: 1; failed files: 0
- Skipped files: 0; cancelled files: 0; unknown files: 0
- File discovery: complete
- Selected checks: semgrep
- Disabled checks: cppcheck, codeql
- Requested configurations: default
- Observed configurations (including supplemental recovery): default, gcc-feature

Coverage describes selected checks and configurations. It does not measure recall or prove that code is safe.

- Discovery roots: single-file scope
- Include patterns: none recorded
- Exclude patterns: none recorded

| File | Check | Configuration | State | Source mode | Mapping | Receipt |
| --- | --- | --- | --- | --- | --- | --- |
| C:\\Users\\sfaiq\\AppData\\Local\\Temp\\vd-recovery-real-9rof9z\\gcc-conditional.c | semgrep | default | partial | raw | exact | c96dfc79-bc72-458e-98a9-0100211e0a32 |
| C:\\Users\\sfaiq\\AppData\\Local\\Temp\\vd-recovery-real-9rof9z\\gcc-conditional.c | semgrep | gcc-feature | complete | preprocessed | exact | d4df37ae-cd86-42e1-ac20-5e9c6d290a9b |

### Coverage limitations

- scanner-partial-parse: Syntax error at line C:\\Users\\sfaiq\\AppData\\Local\\Temp\\vd-recovery-real-9rof9z\\gcc-conditional.c:13:  \`@@@ deliberately invalid inactive development branch\` was unexpected (C:\\Users\\sfaiq\\AppData\\Local\\Temp\\vd-recovery-real-9rof9z\\gcc-conditional.c / semgrep / default / line 13)
- dependency-closure-unknown: Response and declared header hashes are recorded; transitive compiler include dependencies are not yet captured. (C:\\Users\\sfaiq\\AppData\\Local\\Temp\\vd-recovery-real-9rof9z\\gcc-conditional.c / semgrep / gcc-feature)
