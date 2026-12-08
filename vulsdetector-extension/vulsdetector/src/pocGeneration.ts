// Extracted from extension.ts (Phase 1, Task 1.11): deterministic PoC (proof-of-
// concept) generation -- mapping a finding to a CWE-specific reproduction-demo
// C++ template, plus the comment-header and text-sanitizing helpers that
// template and its header text share. Nothing here compiles or runs the PoC
// (that stays in extension.ts as compilePocSyntax/runPocWithSanitizers, both
// COUPLED to vscode.WorkspaceConfiguration and execFileAsync) -- only the pure
// text generation.
//
// buildTemplatePoc and buildPocHeader keep their exact original names: they are
// not wrapped, and there is only one declaration of each in the bundle now that
// both moved here together -- scripts/smoke_test.cjs binds them by name through
// a `module.exports.__test = {...}` block appended to the raw bundle text.
//
// sanitizePocComment is also imported directly into explanationText.ts's
// buildThreatModelFallbackPure (Task 1.11 continuation): it was injected as a
// `deps` callback there because this module didn't exist yet when Task 1.6
// extracted that function. Now that it does, explanationText.ts imports it
// directly instead -- see explanationText.ts's header for the other half of
// that resolution.
import * as path from 'path';
import type { Finding } from './findingTypes';

export function getPocCweKey(finding: Finding): string {
    const combined = `${finding.cwe} ${finding.ruleId} ${finding.message || ''}`.toUpperCase();
    const match = combined.match(/CWE-\d+/);
    return match ? match[0] : 'CWE-UNKNOWN';
}

export function sanitizePocComment(value: string | undefined, fallback = 'N/A'): string {
    const text = (value || fallback)
        .replace(/\r?\n/g, ' ')
        .replace(/\*\//g, '* /')
        .trim();
    return text.length > 220 ? `${text.slice(0, 217)}...` : text;
}

export function buildPocHeader(finding: Finding, filename: string, statusLine: string, source: string): string {
    return `// =============================================================================
// VulsDetector - Vulnerability Reproduction Demo
// =============================================================================
// CWE:       ${sanitizePocComment(finding.cwe)}
// Rule:      ${sanitizePocComment(finding.ruleId)}
// File:      ${sanitizePocComment(finding.file)}
// Lines:     ${finding.startLine}-${finding.endLine}
// Source:    ${source}
// Generated: ${new Date().toISOString()}
// Status:    ${statusLine}
// =============================================================================
// This is a local educational test harness for demonstrating the bug class.
// Compile: g++ -std=c++17 -o ${filename.replace('.cpp', '')} ${filename}
// Run:     ./${filename.replace('.cpp', '')}
// =============================================================================

`;
}

export function buildTemplatePoc(finding: Finding): string | null {
    const cwe = getPocCweKey(finding);
    const rule = sanitizePocComment(finding.ruleId);
    const message = sanitizePocComment(finding.message);
    const location = `${path.basename(finding.file)}:${finding.startLine}`;

    const banner = `/*
VulsDetector deterministic PoC template
Finding: ${sanitizePocComment(finding.cwe)} at ${sanitizePocComment(location)}
Rule: ${rule}
Message: ${message}
*/`;

    if (['CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-787'].includes(cwe)) {
        const sink = cwe === 'CWE-120' ? 'std::strcpy(frame.buffer, attacker_input);' : 'std::memcpy(frame.buffer, attacker_input, attacker_size);';
        const call = cwe === 'CWE-120' ? 'vulnerable_copy(payload);' : 'vulnerable_copy(payload, 32);';
        const parameter = cwe === 'CWE-120' ? 'const char* attacker_input' : 'const char* attacker_input, std::size_t attacker_size';
        return `${banner}
#include <cstring>
#include <iomanip>
#include <iostream>

struct StackFrame {
    char buffer[8];
    unsigned int marker;
};

void vulnerable_copy(${parameter}) {
    StackFrame frame{};
    frame.marker = 0x43424140u;

    std::cout << "Before copy: marker=0x" << std::hex << frame.marker << std::dec << "\\n";
    std::cout << "Buffer capacity is " << sizeof(frame.buffer) << " bytes.\\n";

    // Vulnerable sink: attacker-controlled data is copied without proving it fits.
    ${sink}

    std::cout << "After copy:  marker=0x" << std::hex << frame.marker << std::dec << "\\n";
    std::cout << "If the marker changed or the process crashed, memory was overwritten.\\n";
}

int main() {
    char payload[64];
    std::memset(payload, 'A', sizeof(payload) - 1);
    payload[sizeof(payload) - 1] = '\\0';

    std::cout << "Running local buffer-overflow reproduction demo.\\n";
    ${call}
    return 0;
}
`;
    }

    if (cwe === 'CWE-78') {
        return `${banner}
#include <cstdlib>
#include <iostream>
#include <string>

void vulnerable_command(const std::string& user_input) {
    std::string command = "echo Listing target: " + user_input;
    std::cout << "Command passed to system(): " << command << "\\n";

    // Vulnerable sink: shell metacharacters in user_input are interpreted by the shell.
    std::system(command.c_str());
}

int main() {
    std::cout << "Running command-injection reproduction demo.\\n";
    vulnerable_command("safe_name && echo VULSDETECTOR_COMMAND_INJECTION_DEMO");
    return 0;
}
`;
    }

    if (cwe === 'CWE-134') {
        return `${banner}
#include <cstdio>
#include <iostream>

void vulnerable_log(const char* user_format) {
    std::cout << "User-controlled format string: " << user_format << "\\n";

    // Vulnerable sink: user_format is used as the printf format string.
    std::printf(user_format);
    std::printf("\\n");
}

int main() {
    std::cout << "Running format-string reproduction demo.\\n";
    vulnerable_log("Leaked stack-like values: %x %x %x");
    return 0;
}
`;
    }

    if (cwe === 'CWE-190') {
        return `${banner}
#include <climits>
#include <cstdlib>
#include <iostream>

void vulnerable_allocation(unsigned int count) {
    unsigned int bytes = count * 16u;
    std::cout << "Requested elements: " << count << "\\n";
    std::cout << "Computed bytes after 32-bit wraparound: " << bytes << "\\n";

    char* buffer = static_cast<char*>(std::malloc(bytes));
    if (!buffer) {
        std::cout << "Allocation failed.\\n";
        return;
    }

    std::cout << "A wrapped size can allocate less memory than later writes expect.\\n";
    std::free(buffer);
}

int main() {
    std::cout << "Running integer-overflow reproduction demo.\\n";
    vulnerable_allocation(UINT_MAX / 16u + 2u);
    return 0;
}
`;
    }

    if (cwe === 'CWE-415') {
        return `${banner}
#include <cstdlib>
#include <iostream>

void vulnerable_double_free() {
    char* buffer = static_cast<char*>(std::malloc(16));
    if (!buffer) {
        return;
    }

    std::cout << "Freeing buffer once.\\n";
    std::free(buffer);

    std::cout << "Freeing the same pointer again. This may abort under the C runtime.\\n";
    std::free(buffer);
}

int main() {
    std::cout << "Running double-free reproduction demo.\\n";
    vulnerable_double_free();
    return 0;
}
`;
    }

    if (cwe === 'CWE-416') {
        return `${banner}
#include <iostream>

void vulnerable_use_after_free() {
    int* value = new int(1337);
    std::cout << "Allocated value: " << *value << "\\n";

    delete value;

    // Vulnerable sink: value is dereferenced after delete.
    std::cout << "Dangling read after delete: " << *value << "\\n";
}

int main() {
    std::cout << "Running use-after-free reproduction demo.\\n";
    vulnerable_use_after_free();
    return 0;
}
`;
    }

    if (cwe === 'CWE-369') {
        return `${banner}
#include <iostream>

int vulnerable_divide(int numerator, int denominator) {
    // Vulnerable sink: denominator is not checked for zero.
    return numerator / denominator;
}

int main() {
    std::cout << "Running divide-by-zero reproduction demo.\\n";
    volatile int zero = 0;
    std::cout << vulnerable_divide(42, zero) << "\\n";
    return 0;
}
`;
    }

    if (cwe === 'CWE-476') {
        return `${banner}
#include <iostream>

void vulnerable_null_deref(int* pointer) {
    // Vulnerable sink: pointer is dereferenced without a null check.
    std::cout << "Value: " << *pointer << "\\n";
}

int main() {
    std::cout << "Running null-pointer dereference reproduction demo.\\n";
    vulnerable_null_deref(nullptr);
    return 0;
}
`;
    }

    return null;
}
