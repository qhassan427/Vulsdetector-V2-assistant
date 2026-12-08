# VulsDetector Repo - vulsdetector-repo-fixture

- Target: vulsdetector-repo-fixture
- Files scanned: 8
- Flagged locations: 14
- Confirmed: 8
- Filtered: 6
- Explained: 8
- Semgrep raw findings: 16
- CodeQL: 3 raw findings
- Classifier: HuggingFace / graphcodebert-vuln-classifier
- Explainer: Auto / Groq then Gemini

## Dashboard

- Status: confirmed 8, filtered 6
- CWE counts: CWE-119 4, CWE-190 4, CWE-120 2, CWE-415 1, CWE-416 1, CWE-78 1, CWE-787 1
- Engine counts: semgrep 13, codeql 1
- Top files: src\vuln_copy.cpp 3/4 confirmed/total, src\vuln_lifetime.cpp 2/4 confirmed/total, src\vuln_command.cpp 2/2 confirmed/total, src\vuln_parser.cpp 1/1 confirmed/total, src\safe_lifetime.cpp 0/2 confirmed/total
- CodeQL-only findings: CWE-190 src\vuln_copy.cpp:23 filtered

## Findings

### Filtered: CWE-119 - src\safe_copy.cpp:26

- Engine: semgrep
- Rule: cwe-119-memcpy-no-bounds
- Confidence: MEDIUM
- Message: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.


### Filtered: CWE-190 - src\safe_lifetime.cpp:13

- Engine: semgrep
- Rule: cwe-190-malloc-addition
- Confidence: MEDIUM
- Message: CWE-190: Addition in allocation size may overflow --- particularly with attacker-controlled length values.


### Filtered: CWE-119 - src\safe_lifetime.cpp:18

- Engine: semgrep
- Rule: cwe-119-memcpy-no-bounds
- Confidence: MEDIUM
- Message: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.


### Confirmed: CWE-119 - src\vuln_command.cpp:6

- Engine: semgrep
- Rule: cwe-119-sprintf-unsafe
- Confidence: HIGH
- Message: CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.

- Explained by: Groq / openai/gpt-oss-120b

The function copies the untrusted `filename` argument into a fixed-size buffer `cmd` using `sprintf`, which does not enforce a length limit. If `filename` is longer than the remaining space in `cmd` (256 bytes), a stack buffer overflow occurs, enabling memory corruption or code execution.

Taint flow:

- Source: filename (function parameter, untrusted)
- Propagator: sprintf writes the untrusted filename into cmd without bounds checking
- Sink: sprintf(cmd, "type %s", filename)

Suggested fix:

```cpp
void show_file(const char *filename) {
    char cmd[256];
    if (snprintf(cmd, sizeof(cmd), "type %s", filename) >= sizeof(cmd)) {
        return; // avoid overflow if filename is too long
    }
    system(cmd);
}
```

Fix verifier: passed
Syntax check: passed
Syntax message: g++ -fsyntax-only passed.

### Confirmed: CWE-78 - src\vuln_command.cpp:7

- Engine: semgrep
- Rule: cwe-78-system-non-literal
- Confidence: MEDIUM
- Message: CWE-78: system() / exec() called with non-literal argument --- command injection risk.

- Explained by: Groq / openai/gpt-oss-120b

The function takes an external filename, embeds it directly into a command string with sprintf, and passes that string to system(). Because the filename is not validated or sanitized, an attacker can supply a value containing shell metacharacters (e.g., "file.txt && rm -rf /") that will be executed, resulting in command injection.

Taint flow:

- Source: filename (function parameter)
- Propagator: sprintf(cmd, "type %s", filename) - copies untrusted data into cmd without validation
- Sink: system(cmd)

Suggested fix:

```cpp
void show_file(const char *filename) {
    FILE *fp = fopen(filename, "rb");
    if (!fp) {
        perror("fopen");
        return;
    }
    char buffer[4096];
    size_t n;
    while ((n = fread(buffer, 1, sizeof(buffer), fp)) > 0) {
        fwrite(buffer, 1, n, stdout);
    }
    if (ferror(fp)) {
        perror("fread");
    }
    fclose(fp);
}
```

Fix verifier: passed
Syntax check: passed
Syntax message: g++ -fsyntax-only passed.

### Confirmed: CWE-120 - src\vuln_copy.cpp:7

- Engine: semgrep
- Rule: cwe-120-strcpy-unsafe
- Confidence: HIGH
- Message: CWE-120: Unsafe use of strcpy() --- no bounds checking. Use strncpy(), strlcpy(), or std::string instead.

- Explained by: Groq / openai/gpt-oss-120b

The function copies an untrusted string (user_name) into a fixed-size stack buffer (name) using strcpy, which lacks any length check. If user_name is longer than 31 characters the copy overruns the 32-byte buffer, corrupting adjacent memory and causing a stack-based buffer overflow.

Taint flow:

- Source: user_name (function parameter)
- Propagator: strcpy(name, user_name) copies without bounds checking
- Sink: strcpy(name, user_name)

Suggested fix:

```cpp
void unsafe_name_copy(const char *user_name) {
    char name[32];
    strncpy(name, user_name, sizeof(name) - 1);
    name[sizeof(name) - 1] = '\0';
    printf("name=%s\n", name);
}
```

Fix verifier: passed
Syntax check: passed
Syntax message: g++ -fsyntax-only passed.

### Confirmed: CWE-119 - src\vuln_copy.cpp:13

- Engine: semgrep
- Rule: cwe-119-memcpy-no-bounds
- Confidence: MEDIUM
- Message: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

- Explained by: Groq / openai/gpt-oss-120b

The function copies an untrusted length (len) from the external buffer 'data' into a fixed-size stack buffer 'packet[64]' without checking that len fits within the destination. If len > 63, memcpy writes past the end of 'packet', corrupting stack memory and enabling arbitrary code execution. The null-termination written after the copy does not prevent the overflow because the overflow occurs during memcpy.

Taint flow:

- Source: parameter 'data' (and its length 'len') which may be controlled by an attacker
- Propagator: use of 'len' directly as the third argument to memcpy without bounds checking
- Sink: memcpy(packet, data, len)

Suggested fix:

```cpp
void unsafe_packet_copy(const char *data, size_t len) {
    char packet[64];
    size_t copy_len = len;
    if (copy_len > sizeof(packet) - 1) {
        copy_len = sizeof(packet) - 1;
    }
    memcpy(packet, data, copy_len);
    packet[copy_len] = '\0';
    printf("packet=%s\n", packet);
}
```

Fix verifier: passed
Syntax check: passed
Syntax message: g++ -fsyntax-only passed.

### Confirmed: CWE-190 - src\vuln_copy.cpp:19

- Engine: semgrep
- Rule: cwe-190-malloc-multiplication
- Confidence: HIGH
- Message: CWE-190: Multiplication in allocation size may overflow before being passed --- attacker can trigger undersized allocation.

- Explained by: Groq / openai/gpt-oss-120b

The function multiplies the untrusted parameters count and record_size to compute the allocation size. If the product overflows the size_t range, malloc receives a truncated size, producing an undersized buffer that is later memset with the original (larger) count*record_size, causing a heap overflow.

Taint flow:

- Source: count and record_size function parameters
- Propagator: multiplication count * record_size without overflow validation
- Sink: (char *)malloc(count * record_size)

Suggested fix:

```cpp
void unsafe_record_alloc(int count, int record_size) {
    if (count < 0 || record_size < 0) return;
    if (record_size != 0 && (size_t)count > SIZE_MAX / (size_t)record_size) {
        return; // overflow detected
    }
    size_t total = (size_t)count * (size_t)record_size;
    char *records = (char *)malloc(total);
    if (!records) {
        return;
    }
    memset(records, 0, total);
    free(records);
}
```

Fix verifier: passed
Syntax check: passed
Syntax message: g++ -fsyntax-only passed.

### Filtered: CWE-190 - src\vuln_lifetime.cpp:6

- Engine: semgrep
- Rule: cwe-190-malloc-addition
- Confidence: MEDIUM
- Message: CWE-190: Addition in allocation size may overflow --- particularly with attacker-controlled length values.


### Filtered: CWE-120 - src\vuln_lifetime.cpp:11

- Engine: semgrep
- Rule: cwe-120-strcpy-unsafe
- Confidence: HIGH
- Message: CWE-120: Unsafe use of strcpy() --- no bounds checking. Use strncpy(), strlcpy(), or std::string instead.


### Confirmed: CWE-415 - src\vuln_lifetime.cpp:12

- Engine: semgrep
- Rule: cwe-415-double-free
- Confidence: HIGH
- Message: CWE-415: Pointer freed twice without being set to NULL or reassigned in between --- double free.

- Explained by: Gemini / gemini-3.1-flash-lite

The code calls free(tmp) twice on the same memory address without reassigning the pointer to NULL. This results in a double-free vulnerability, which can lead to heap corruption and arbitrary code execution.

Taint flow:

- Source: tmp
- Propagator: none
- Sink: free(tmp)

Suggested fix:

```cpp
void cleanup(void *tmp) {
    if (!tmp) {
        return;
    }
    free(tmp);
    tmp = NULL;
}
```

Fix verifier: warning
Syntax check: passed
Syntax message: g++ -fsyntax-only passed.

Verifier warnings:
- Could not identify the original function name, so the fix cannot be safely applied automatically.

### Confirmed: CWE-416 - src\vuln_lifetime.cpp:30

- Engine: semgrep
- Rule: cwe-416-use-after-release-helper-member
- Confidence: MEDIUM
- Message: CWE-416: Pointer passed to a release/free helper and then dereferenced through a member access.

- Explained by: Gemini / gemini-3.1-flash-lite

The function calls free_item(item), which deallocates the memory pointed to by 'item'. Accessing 'item->name' immediately afterward constitutes a use-after-free vulnerability, as the pointer is now dangling and the memory is no longer valid.

Taint flow:

- Source: item
- Propagator: free_item(item)
- Sink: item->name

Suggested fix:

```cpp
void use_after_release(struct Item *item) {
    if (item != NULL) {
        printf("released item: %s\n", item->name);
        free_item(item);
    }
}
```

Fix verifier: warning
Syntax check: failed
Syntax message: d:\FYP\vulsdetector-repo-fixture\.vulsdetector-tmp\fix-1783175178255-51889804e81d1.cpp:9:43: error: invalid use of incomplete type 'struct Item'

Verifier warnings:
- The suggested fix did not pass compiler syntax check: d:\FYP\vulsdetector-repo-fixture\.vulsdetector-tmp\fix-1783175178255-51889804e81d1.cpp:9:43: error: invalid use of incomplete type 'struct Item'

### Confirmed: CWE-787 - src\vuln_parser.cpp:9

- Engine: semgrep
- Rule: cwe-787-unbounded-indexed-write-increment
- Confidence: MEDIUM
- Message: CWE-787: Indexed write increments the index without an obvious destination bounds check.

- Explained by: Gemini / gemini-3.1-flash-lite

The loop writes characters from the input string 'p' into the 'output' buffer using the 'written' index without verifying if 'written' exceeds the buffer's capacity. This allows an attacker to perform an out-of-bounds write if the input string is longer than the allocated space for 'output'.

Taint flow:

- Source: *p
- Propagator: written++
- Sink: output[written++] = *p

Suggested fix:

```cpp
void copy_string(char *output, size_t output_size, const char *p) {
    size_t written = 0;
    if (output_size == 0) return;
    while (*p && written < output_size - 1) {
        output[written++] = *p;
        p++;
    }
    output[written] = '\0';
}
```

Fix verifier: warning
Syntax check: passed
Syntax message: g++ -fsyntax-only passed.

Verifier warnings:
- Could not identify the original function name, so the fix cannot be safely applied automatically.

### Filtered: CWE-190 - src\vuln_copy.cpp:23

- Engine: codeql
- Rule: cpp/integer-multiplication-cast-to-long
- Message: Multiplication result may overflow 'int' before it is converted to 'size_t'.
