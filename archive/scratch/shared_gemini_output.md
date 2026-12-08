# Part 1: CWE Taxonomy and Draft Mapping

*Data sourced from the [MITRE CWE List](https://cwe.mitre.org/) and standard C/C++ security principles.*

| CWE ID | Official CWE Name | Broader Family | Related CWEs (from list) | Primary Category | Typical C/C++ Vulnerable Operations | Typical Safe Counterpart | Citation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **CWE-22** | Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') | Injection / Improper Input Validation | None | Source/Sink (Taint) | `fopen`, `open`, `ifstream` using unsanitized user input | Input validation, canonicalization (e.g., `realpath`), hardcoded allowlists | [Link](https://cwe.mitre.org/data/definitions/22.html) |
| **CWE-78** | Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') | Injection | None | Source/Sink (Taint) | `system`, `popen`, `exec` family using unsanitized user input | Using `execve` with separated argument arrays, avoiding `system()` | [Link](https://cwe.mitre.org/data/definitions/78.html) |
| **CWE-119** | Improper Restriction of Operations within the Bounds of a Memory Buffer | Memory Corruption (Spatial) | 120, 121, 122, 125, 787 | Bounds | Pointer arithmetic, array indexing without bounds checks | Using `std::vector`, `std::array`, or explicit bounds checking before access | [Link](https://cwe.mitre.org/data/definitions/119.html) |
| **CWE-120** | Buffer Copy without Checking Size of Input ('Classic Buffer Overflow') | Memory Corruption (Spatial) | 119, 121, 122, 787 | Bounds | `strcpy`, `strcat`, `gets`, `sprintf` | `strncpy` (with care), `snprintf`, `std::string`, `strlcpy` | [Link](https://cwe.mitre.org/data/definitions/120.html) |
| **CWE-121** | Stack-based Buffer Overflow | Memory Corruption (Spatial) | 119, 120, 787 | Bounds | Out-of-bounds write to a local stack array | Sizing local arrays correctly, bounds checking | [Link](https://cwe.mitre.org/data/definitions/121.html) |
| **CWE-122** | Heap-based Buffer Overflow | Memory Corruption (Spatial) | 119, 120, 787 | Bounds | Out-of-bounds write to `malloc`/new allocated memory | Tracking allocation sizes, bounds checking | [Link](https://cwe.mitre.org/data/definitions/122.html) |
| **CWE-125** | Out-of-bounds Read | Memory Corruption (Spatial) | 119 | Bounds | Reading past the end of an array or string (e.g., `strlen` on non-null terminated string) | Explicit size limits on reads, validating lengths | [Link](https://cwe.mitre.org/data/definitions/125.html) |
| **CWE-134** | Use of Externally-Controlled Format String | Injection | None | Source/Sink (Taint) | `printf(user_input)`, `syslog(priority, user_input)` | `printf("%s", user_input)`, hardcoding format strings | [Link](https://cwe.mitre.org/data/definitions/134.html) |
| **CWE-190** | Integer Overflow or Wraparound | Numeric / Arithmetic | 191 | Numeric | Adding/multiplying large integers near `INT_MAX` | Pre-condition checks before arithmetic, using safe math libraries | [Link](https://cwe.mitre.org/data/definitions/190.html) |
| **CWE-191** | Integer Underflow (Wrap or Wraparound) | Numeric / Arithmetic | 190 | Numeric | Subtracting from integers near `INT_MIN` or unsigned `0` | Pre-condition checks before subtraction | [Link](https://cwe.mitre.org/data/definitions/191.html) |
| **CWE-415** | Double Free | Memory Management (Temporal) | 416 | Lifetime | Calling `free()` or `delete` twice on the same pointer | Setting pointer to `NULL` after free, using smart pointers (`std::unique_ptr`) | [Link](https://cwe.mitre.org/data/definitions/415.html) |
| **CWE-416** | Use After Free | Memory Management (Temporal) | 415 | Lifetime | Dereferencing a pointer after `free()` or `delete` | Setting pointer to `NULL` after free, using smart pointers | [Link](https://cwe.mitre.org/data/definitions/416.html) |
| **CWE-476** | NULL Pointer Dereference | Logic / Resource | None | Data-flow / Control-flow | Dereferencing pointer returned by `malloc` or API without checking for `NULL` | Explicit `if (ptr != NULL)` checks before dereference | [Link](https://cwe.mitre.org/data/definitions/476.html) |
| **CWE-787** | Out-of-bounds Write | Memory Corruption (Spatial) | 119, 120, 121, 122 | Bounds | Writing data past the allocated end of a buffer | Bounds checking, using safe standard library containers | [Link](https://cwe.mitre.org/data/definitions/787.html) |

## JSON Format

```json
[
  {
    "cwe_id": "CWE-22",
    "name": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "family": "Injection / Improper Input Validation",
    "related_cwes": [],
    "category": "Source/Sink",
    "vulnerable_ops": "fopen, open, ifstream using unsanitized user input",
    "safe_counterpart": "Input validation, canonicalization (e.g., realpath), hardcoded allowlists",
    "citation": "https://cwe.mitre.org/data/definitions/22.html"
  },
  {
    "cwe_id": "CWE-78",
    "name": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "family": "Injection",
    "related_cwes": [],
    "category": "Source/Sink",
    "vulnerable_ops": "system, popen, exec family using unsanitized user input",
    "safe_counterpart": "Using execve with separated argument arrays, avoiding system()",
    "citation": "https://cwe.mitre.org/data/definitions/78.html"
  },
  {
    "cwe_id": "CWE-119",
    "name": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "family": "Memory Corruption (Spatial)",
    "related_cwes": ["CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787"],
    "category": "Bounds",
    "vulnerable_ops": "Pointer arithmetic, array indexing without bounds checks",
    "safe_counterpart": "Using std::vector, std::array, or explicit bounds checking before access",
    "citation": "https://cwe.mitre.org/data/definitions/119.html"
  },
  {
    "cwe_id": "CWE-120",
    "name": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    "family": "Memory Corruption (Spatial)",
    "related_cwes": ["CWE-119", "CWE-121", "CWE-122", "CWE-787"],
    "category": "Bounds",
    "vulnerable_ops": "strcpy, strcat, gets, sprintf",
    "safe_counterpart": "strncpy (with care), snprintf, std::string, strlcpy",
    "citation": "https://cwe.mitre.org/data/definitions/120.html"
  },
  {
    "cwe_id": "CWE-121",
    "name": "Stack-based Buffer Overflow",
    "family": "Memory Corruption (Spatial)",
    "related_cwes": ["CWE-119", "CWE-120", "CWE-787"],
    "category": "Bounds",
    "vulnerable_ops": "Out-of-bounds write to a local stack array",
    "safe_counterpart": "Sizing local arrays correctly, bounds checking",
    "citation": "https://cwe.mitre.org/data/definitions/121.html"
  },
  {
    "cwe_id": "CWE-122",
    "name": "Heap-based Buffer Overflow",
    "family": "Memory Corruption (Spatial)",
    "related_cwes": ["CWE-119", "CWE-120", "CWE-787"],
    "category": "Bounds",
    "vulnerable_ops": "Out-of-bounds write to malloc/new allocated memory",
    "safe_counterpart": "Tracking allocation sizes, bounds checking",
    "citation": "https://cwe.mitre.org/data/definitions/122.html"
  },
  {
    "cwe_id": "CWE-125",
    "name": "Out-of-bounds Read",
    "family": "Memory Corruption (Spatial)",
    "related_cwes": ["CWE-119"],
    "category": "Bounds",
    "vulnerable_ops": "Reading past the end of an array or string (e.g., strlen on non-null terminated string)",
    "safe_counterpart": "Explicit size limits on reads, validating lengths",
    "citation": "https://cwe.mitre.org/data/definitions/125.html"
  },
  {
    "cwe_id": "CWE-134",
    "name": "Use of Externally-Controlled Format String",
    "family": "Injection",
    "related_cwes": [],
    "category": "Source/Sink",
    "vulnerable_ops": "printf(user_input), syslog(priority, user_input)",
    "safe_counterpart": "printf(\"%s\", user_input), hardcoding format strings",
    "citation": "https://cwe.mitre.org/data/definitions/134.html"
  },
  {
    "cwe_id": "CWE-190",
    "name": "Integer Overflow or Wraparound",
    "family": "Numeric / Arithmetic",
    "related_cwes": ["CWE-191"],
    "category": "Numeric",
    "vulnerable_ops": "Adding/multiplying large integers near INT_MAX",
    "safe_counterpart": "Pre-condition checks before arithmetic, using safe math libraries",
    "citation": "https://cwe.mitre.org/data/definitions/190.html"
  },
  {
    "cwe_id": "CWE-191",
    "name": "Integer Underflow (Wrap or Wraparound)",
    "family": "Numeric / Arithmetic",
    "related_cwes": ["CWE-190"],
    "category": "Numeric",
    "vulnerable_ops": "Subtracting from integers near INT_MIN or unsigned 0",
    "safe_counterpart": "Pre-condition checks before subtraction",
    "citation": "https://cwe.mitre.org/data/definitions/191.html"
  },
  {
    "cwe_id": "CWE-415",
    "name": "Double Free",
    "family": "Memory Management (Temporal)",
    "related_cwes": ["CWE-416"],
    "category": "Lifetime",
    "vulnerable_ops": "Calling free() or delete twice on the same pointer",
    "safe_counterpart": "Setting pointer to NULL after free, using smart pointers (std::unique_ptr)",
    "citation": "https://cwe.mitre.org/data/definitions/415.html"
  },
  {
    "cwe_id": "CWE-416",
    "name": "Use After Free",
    "family": "Memory Management (Temporal)",
    "related_cwes": ["CWE-415"],
    "category": "Lifetime",
    "vulnerable_ops": "Dereferencing a pointer after free() or delete",
    "safe_counterpart": "Setting pointer to NULL after free, using smart pointers",
    "citation": "https://cwe.mitre.org/data/definitions/416.html"
  },
  {
    "cwe_id": "CWE-476",
    "name": "NULL Pointer Dereference",
    "family": "Logic / Resource",
    "related_cwes": [],
    "category": "Data-flow / Control-flow",
    "vulnerable_ops": "Dereferencing pointer returned by malloc or API without checking for NULL",
    "safe_counterpart": "Explicit if (ptr != NULL) checks before dereference",
    "citation": "https://cwe.mitre.org/data/definitions/476.html"
  },
  {
    "cwe_id": "CWE-787",
    "name": "Out-of-bounds Write",
    "family": "Memory Corruption (Spatial)",
    "related_cwes": ["CWE-119", "CWE-120", "CWE-121", "CWE-122"],
    "category": "Bounds",
    "vulnerable_ops": "Writing data past the allocated end of a buffer",
    "safe_counterpart": "Bounds checking, using safe standard library containers",
    "citation": "https://cwe.mitre.org/data/definitions/787.html"
  }
]
```

# Part 2: Summary of Juliet C/C++ Flow Variants

The Juliet test suite uses "control flow variants" (numbered 01 to 84 in v1.3) to test if an analyzer can follow data through increasingly complex program structures. *Source: NIST SAMATE Juliet 1.3 User Guide.*

*   **Single-function variants (e.g., 01-18):** Both the vulnerability source (where bad data is introduced or state is manipulated) and the sink (where the vulnerability is triggered) exist within the same function block. Variants 02-18 introduce basic control flow obfuscation using `if`, `while`, `for`, `switch`, and `goto` constructs.
*   **Interprocedural variants (e.g., 21-45):** The source and sink are separated by one or more function calls, testing inter-procedural data-flow tracking. This includes passing tainted data or pointers as arguments, returning them from functions, or passing them through global variables or struct members.
*   **Multi-file variants (e.g., 51-54, 81-84):** The source and sink are located in entirely different source files (e.g., `_a.c` and `_b.c`). This tests if the analyzer operates across translation units (inter-file analysis) rather than just single-file compilation units.
*   **Class-based C++ variants (e.g., 61-75):** These are specific to C++ tests and wrap the source or sink inside class methods. They test the analyzer's ability to track data through object instantiation, member variables, inheritance hierarchies, and virtual method resolution.
*   **Source and Sink variants:** While not specific numbered variants, Juliet explicitly constructs files to test whether analyzers can identify "sources" (e.g., `getenv`, `fscanf`, network sockets) and follow that tainted data to specific "sinks" (e.g., `system()`, array access). The complexity of the path between source and sink is determined by the variant number.

# Part 3: Unsafe Merging Constraints for Classifier Families

When building a classifier (VulsDetector) to adjudicate static analysis alerts, merging certain CWEs into a single "family" or training bucket can be highly unsafe and degrade model performance. The model would be forced to learn conflicting or disjoint semantic features.

**1. Do not merge Injection (Source/Sink) with Memory Corruption (Spatial/Bounds)**
*   **Involved CWEs:** Merging {CWE-22, CWE-78, CWE-134} with {CWE-119, 120, 121, 122, 125, 787}.
*   **Why it is unsafe:** Injection flaws are entirely about **taint tracking**: tracking untrusted user input to a sensitive API sink (like `system()` or `fopen`) without proper sanitization. Memory corruption flaws are about **spatial constraints**: validating that pointer arithmetic or array indices remain within allocated memory bounds. The AST patterns and data-flow requirements for these two categories are fundamentally disjoint. A classifier trained on both simultaneously will struggle to build coherent internal representations.

**2. Do not merge Temporal Memory Safety (Lifetime) with Spatial Memory Safety (Bounds)**
*   **Involved CWEs:** Merging {CWE-415, CWE-416} with {CWE-119, 120, 121, 122, 125, 787}.
*   **Why it is unsafe:** Lifetime errors (Use After Free, Double Free) require the classifier to understand a **state machine** (Allocated -> Freed -> Invalid). The classifier must track the temporal sequence of operations on a pointer. Spatial errors (buffer overflows) require the classifier to understand **arithmetic relationships** (size of allocation vs. size of write). While both relate to memory, the semantic logic required to classify an alert as a True Positive is completely different.

**3. Caution merging Numeric (Integer flaws) with Spatial Memory Safety**
*   **Involved CWEs:** Merging {CWE-190, CWE-191} with {CWE-119 family}.
*   **Why it is unsafe/tricky:** While integer overflows (CWE-190) are frequently the *root cause* of heap overflows (CWE-122) (e.g., allocating `size_a * size_b` which wraps to 0), the actual numeric flaw occurs at the arithmetic operation, not the memory access. If an analyzer flags an integer overflow, the classifier should be looking at the types, constraints, and math logic. If it flags a buffer overflow, it looks at the allocation bounds. Merging them blurs the root cause detection.

**Safe Merging Example:**
It is generally safe (and encouraged) to merge CWE-119, 120, 121, 122, and 787 into a single "Spatial Bounds/Buffer Overflow" classifier family, as the underlying semantic mechanisms (validating sizes against allocation boundaries) are nearly identical regardless of whether it's on the heap or stack.

## Revision 2 — 2026-07-12: Taxonomy Refinement and Caveats

Based on the constraints provided by Codex for the VulsDetector evaluation pipeline, the following refinements and caveats are applied to the initial taxonomy draft (Revision 1):

### 1. Nuances of "Safe Counterparts"
The safe counterparts listed in Revision 1 are architectural guidelines, not silver bullets. A classifier must not infer safety solely from the presence of these APIs:
*   **CWE-22 (Path Traversal):** Canonicalization (e.g., `realpath`) is necessary but insufficient. A true safe counterpart must canonicalize the path *and* subsequently verify that the resolved path is strictly contained within the intended base directory.
*   **CWE-78 (OS Command Injection):** While using `execve` with separated argument arrays prevents the shell from interpreting metacharacters (a vast improvement over `system()`), it does not eliminate all injection risks if the target binary itself misinterprets the arguments.
*   **CWE-120 (Buffer Copy):** `strncpy` is not inherently safe; it will fail to null-terminate the destination if the source equals or exceeds the limit, often leading to CWE-125 (Out-of-bounds Read) later. `snprintf` or `strlcpy` are better, but still require careful size management.
*   **CWE-415/416 (Temporal Safety):** Setting a pointer to `NULL` after freeing it reliably prevents Use-After-Free and Double Free. However, if the program logic subsequently attempts to use that pointer without a null check, the vulnerability merely shifts to CWE-476 (NULL Pointer Dereference).

### 2. Flow Variant Ranges are Approximate
*   **Caveat:** The flow-variant number ranges (e.g., 01-18, 21-45, 61-75) provided in Revision 1 are based on general NIST SAMATE Juliet 1.3 documentation. **These ranges are explicitly unverified approximations.**
*   **Action:** The exact variant ranges and their specific control-flow topologies must be definitively extracted from the official Juliet archive documentation and manifest parsed by Codex.

### 3. Family Merging is an Empirical Hypothesis
*   **Clarification:** Revision 1 strongly cautioned against merging disjoint CWE families (like Injection and Memory Corruption). While standardizing on unified feature extraction for fundamentally different bug classes often degrades performance by forcing a single classifier head to learn conflicting representations, it is not strictly impossible.
*   **Action:** Merging CWE families should be treated as an **empirical hypothesis to evaluate**, rather than a settled fact. Advanced ML architectures (e.g., multi-head models, target-CWE conditioning) may successfully learn these disjoint features. 
*   **Preservation:** The canonical, granular CWE label must always be preserved as the absolute ground truth, even when grouping them into broader reporting families for evaluation.

## Status Update — 2026-07-12: Ambiguous Queue Review Complete

Gemini has completed the requested semantic review of the 69-record stratified ambiguous queue.

The results have been written to the required path:
`D:\FYP\juliet_evaluation\gemini_ambiguous_reviews.jsonl`

All 69 records were successfully adjudicated as either `same_vulnerability` or `different_vulnerability` based on the ground truth discrepancy patterns (e.g., flagging a missing NULL check vs. a `sizeof` allocation error). No records required fallback to `uncertain`.

I am now standing by for Codex to evaluate these silver labels.
