import re
with open("rules/vulsdetector-semgrep-rules-v2.yaml", "r") as f:
    content = f.read()

# Replace the broken section from cwe-191-len-decrement-no-check to cwe-22-fopen-non-literal-path
broken_start = content.find("  - id: cwe-191-len-decrement-no-check")
if broken_start == -1:
    print("Cannot find start")
    exit(1)

broken_end = content.find("  - id: cwe-22-fopen-non-literal-path")

correct_content = """  - id: cwe-191-len-decrement-no-check
    languages: [cpp]
    message: |
      CWE-191: Length variable decremented then used in size context --- possible underflow.
    severity: WARNING
    patterns:
      - pattern: |
          $LEN--;
          ...
          $FUNC($LEN);
    metadata:
      cwe: CWE-191
      confidence: LOW
      category: integer-underflow

  # ============================================================
  # CWE-134: Uncontrolled Format String
  # ============================================================

  - id: cwe-134-printf-non-literal-format
    languages: [cpp]
    message: |
      CWE-134: Non-literal format string in printf-family function --- use printf("%s", input) for arbitrary strings.
    severity: ERROR
    pattern-either:
      - patterns:
          - pattern: printf($FMT, ...)
          - pattern-not: printf("...", ...)
      - patterns:
          - pattern: fprintf($FD, $FMT, ...)
          - pattern-not: fprintf($FD, "...", ...)
      - patterns:
          - pattern: sprintf($BUF, $FMT, ...)
          - pattern-not: sprintf($BUF, "...", ...)
      - patterns:
          - pattern: snprintf($BUF, $SIZE, $FMT, ...)
          - pattern-not: snprintf($BUF, $SIZE, "...", ...)
      - patterns:
          - pattern: vprintf($FMT, ...)
          - pattern-not: vprintf("...", ...)
    metadata:
      cwe: CWE-134
      confidence: HIGH
      category: format-string

  - id: cwe-134-syslog-non-literal-format
    languages: [cpp]
    message: |
      CWE-134: Non-literal format string in syslog() --- potential format string attack.
    severity: ERROR
    patterns:
      - pattern: syslog($PRIORITY, $FMT, ...)
      - pattern-not: syslog($PRIORITY, "...", ...)
      - pattern-not: syslog($PRIORITY, "...")
    metadata:
      cwe: CWE-134
      confidence: HIGH
      category: format-string

"""
new_content = content[:broken_start] + correct_content + content[broken_end:]

with open("rules/vulsdetector-semgrep-rules-v2.yaml", "w") as f:
    f.write(new_content)

print("Fixed")
