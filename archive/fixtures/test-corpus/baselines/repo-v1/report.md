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

The function receives `filename` from the caller (potentially attacker‑controlled) and passes it directly to `sprintf` which writes into the fixed‑size buffer `cmd[256]` without any length check. If `filename` is longer than the remaining space, `sprintf` overruns `cmd`, corrupting stack memory and enabling arbitrary code execution. The lack of bounds checking is the root cause of the buffer overflow vulnerability.

Suggested fix:

```cpp
void show_file(const char *filename) {
    char cmd[256];
    if (snprintf(cmd, sizeof(cmd), "type %s", filename) >= sizeof(cmd)) {
        return; // buffer would overflow, abort safely
    }
    system(cmd);
}
```

### Confirmed: CWE-78 - src\vuln_command.cpp:7

- Engine: semgrep
- Rule: cwe-78-system-non-literal
- Confidence: MEDIUM
- Message: CWE-78: system() / exec() called with non-literal argument --- command injection risk.

- Explained by: Groq / openai/gpt-oss-120b

The function receives 'filename' from the caller, treats it as untrusted input, copies it into a command string with sprintf and passes that string to system(). Because the command is built from attacker‑controlled data without validation, an attacker can inject additional commands (e.g., "file.txt; rm -rf /") leading to command injection.

Suggested fix:

```cpp
void show_file(const char *filename) {
    FILE *f = fopen(filename, "r");
    if (!f) return;
    char buffer[1024];
    while (fgets(buffer, sizeof(buffer), f)) {
        fputs(buffer, stdout);
    }
    fclose(f);
}
```

### Confirmed: CWE-120 - src\vuln_copy.cpp:7

- Engine: semgrep
- Rule: cwe-120-strcpy-unsafe
- Confidence: HIGH
- Message: CWE-120: Unsafe use of strcpy() --- no bounds checking. Use strncpy(), strlcpy(), or std::string instead.

- Explained by: Groq / openai/gpt-oss-120b

The function copies an external string (user_name) into a fixed-size stack buffer (name) using strcpy, which performs no bounds checking. If user_name exceeds 31 characters, the copy overruns the buffer, leading to a stack buffer overflow (CWE-120).

Suggested fix:

```cpp
void unsafe_name_copy(const char *user_name) {
    char name[32];
    strncpy(name, user_name, sizeof(name)-1);
    name[sizeof(name)-1] = '\0';
    printf("name=%s\n", name);
}
```

### Confirmed: CWE-119 - src\vuln_copy.cpp:13

- Engine: semgrep
- Rule: cwe-119-memcpy-no-bounds
- Confidence: MEDIUM
- Message: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

- Explained by: Groq / openai/gpt-oss-120b

The function copies len bytes from the caller‑controlled pointer data into a 64‑byte stack buffer using memcpy without verifying that len fits within the buffer. If len exceeds 64, memcpy writes past the end of packet, corrupting stack memory and enabling arbitrary code execution. The manual null‑termination after the copy does not prevent the overflow.

Suggested fix:

```cpp
void unsafe_packet_copy(const char *data, size_t len) {
    char packet[64];
    size_t max_copy = sizeof(packet) - 1; // reserve space for null terminator
    size_t copy_len = len < max_copy ? len : max_copy;
    memcpy(packet, data, copy_len);
    packet[copy_len] = '\0';
    printf("packet=%s\n", packet);
}
```

### Confirmed: CWE-190 - src\vuln_copy.cpp:19

- Engine: semgrep
- Rule: cwe-190-malloc-multiplication
- Confidence: HIGH
- Message: CWE-190: Multiplication in allocation size may overflow before being passed --- attacker can trigger undersized allocation.

- Explained by: Groq / openai/gpt-oss-120b

The function multiplies the untrusted parameters count and record_size to compute the allocation size. If the product overflows the size_t range, malloc receives a truncated size, producing an undersized buffer that is later overwritten by memset, leading to a heap overflow.

Suggested fix:

```cpp
void unsafe_record_alloc(int count, int record_size) {
    if (count < 0 || record_size < 0) return;
    size_t total;
    if (record_size != 0 && (size_t)count > SIZE_MAX / (size_t)record_size) {
        // overflow would occur
        return;
    }
    total = (size_t)count * (size_t)record_size;
    char *records = (char *)malloc(total);
    if (!records) {
        return;
    }
    memset(records, 0, total);
    free(records);
}
```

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

The code performs a double-free vulnerability by calling free() on the same pointer 'tmp' twice without resetting it to NULL. The first call deallocates the memory, making the pointer dangling; the second call attempts to free already-released memory, which corrupts the heap allocator's metadata.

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

### Confirmed: CWE-416 - src\vuln_lifetime.cpp:30

- Engine: semgrep
- Rule: cwe-416-use-after-release-helper-member
- Confidence: MEDIUM
- Message: CWE-416: Pointer passed to a release/free helper and then dereferenced through a member access.

- Explained by: Gemini / gemini-3.1-flash-lite

The function performs a use-after-free vulnerability because it dereferences the 'item' pointer to access 'item->name' after the memory has been deallocated by 'free_item(item)'.

Suggested fix:

```cpp
void use_after_release(struct Item *item) {
    if (item != NULL) {
        printf("released item: %s\n", item->name);
        free_item(item);
    }
}
```

### Confirmed: CWE-787 - src\vuln_parser.cpp:9

- Engine: semgrep
- Rule: cwe-787-unbounded-indexed-write-increment
- Confidence: MEDIUM
- Message: CWE-787: Indexed write increments the index without an obvious destination bounds check.

- Explained by: Gemini / gemini-3.1-flash-lite

The loop writes characters from the input pointer 'p' into the 'output' buffer using the 'written' index without verifying that 'written' is less than the buffer's capacity. This allows an attacker to write past the end of the 'output' buffer if the input string is longer than the allocated space.

Suggested fix:

```cpp
void copy_string(char *output, const char *p, size_t output_size) {
    size_t written = 0;
    while (*p && written < output_size - 1) {
        output[written++] = *p;
        p++;
    }
    if (output_size > 0) {
        output[written] = '\0';
    }
}
```

### Filtered: CWE-190 - src\vuln_copy.cpp:23

- Engine: codeql
- Rule: cpp/integer-multiplication-cast-to-long
- Message: Multiplication result may overflow 'int' before it is converted to 'size_t'.
