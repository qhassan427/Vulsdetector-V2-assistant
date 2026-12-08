const fs = require('fs');
const { execFileSync } = require('child_process');

const testCode = `#include <stdlib.h>
#include <stdio.h>

void case1_safe_write() {
    char* p = (char*)malloc(10);
    free(p);
    p = (char*)malloc(10);
    p[0] = 1; // SHOULD BE CLEAN
}

void case1_safe_read_decl() {
    char* p = (char*)malloc(10);
    free(p);
    p = (char*)malloc(10);
    int x = p[0]; // SHOULD BE CLEAN
}

void case1_safe_read_func() {
    char* p = (char*)malloc(10);
    free(p);
    p = (char*)malloc(10);
    printf("%c", p[0]); // SHOULD BE CLEAN
}

void case2_vuln_write_later_reassign() {
    char* p = (char*)malloc(10);
    free(p);
    p[0] = 1; // SHOULD BE ALERT (Line 28)
    p = (char*)malloc(10);
}

void case2_vuln_read_later_reassign() {
    char* p = (char*)malloc(10);
    free(p);
    printf("%c", p[0]); // SHOULD BE ALERT (Line 35)
    p = (char*)malloc(10);
}

void case2_vuln_no_reassign() {
    char* p = (char*)malloc(10);
    free(p);
    p[0] = 1; // SHOULD BE ALERT (Line 41)
}
`;

fs.writeFileSync('scratch/test_uaf_pattern.cpp', testCode);

function testRule(ruleYaml, name) {
    fs.writeFileSync('scratch/test_uaf_rule.yaml', ruleYaml);
    try {
        const out = execFileSync('python', [
            '-c', 'from semgrep.console_scripts.pysemgrep import main; main()',
            '--config', 'scratch/test_uaf_rule.yaml', '--json', '--quiet', 'scratch/test_uaf_pattern.cpp'
        ], { encoding: 'utf8' });
        const res = JSON.parse(out).results;
        console.log(`=== ${name} ===`);
        res.forEach(r => console.log('Line:', r.start.line, 'Code:', r.extra.lines.trim()));
    } catch (e) {
        console.log(`=== ${name} (ERROR) ===`, e.stdout || e.message);
    }
}

testRule(`rules:
  - id: test-uaf-optE
    languages: [cpp]
    message: UAF
    severity: ERROR
    patterns:
      - pattern-inside: |
          free($PTR);
          ...
      - pattern: $PTR[$IDX]
      - pattern-not-inside: |
          free($PTR);
          ...
          $PTR = $X;
          ...
          $PTR[$IDX] = $Y;
      - pattern-not-inside: |
          free($PTR);
          ...
          $PTR = $X;
          ...
          $PTR[$IDX];
      - pattern-not-inside: |
          free($PTR);
          ...
          $PTR = $X;
          ...
          $Y = $PTR[$IDX];
      - pattern-not-inside: |
          free($PTR);
          ...
          $PTR = $X;
          ...
          $FUNC(..., $PTR[$IDX], ...);
    metadata: { cwe: CWE-416 }
`, "Option E: write, standalone, assign, func call pattern-not-inside");
