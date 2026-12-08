// VulsDetector mixed vulnerability test
// Contains multiple intentional C/C++ vulnerabilities for scanner evaluation.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

void unsafe_copy(const char *user_input) {
    char buf[32];

    // CWE-120: unsafe strcpy, no destination bounds check
    strcpy(buf, user_input);

    printf("Copied: %s\n", buf);
}

void packet_copy(const char *data, size_t len) {
    char packet[64];

    // CWE-119/CWE-787: attacker-controlled length may exceed packet size
    memcpy(packet, data, len);

    packet[63] = '\0';
    printf("Packet: %s\n", packet);
}

void allocate_records(int count, int record_size) {
    // CWE-190: multiplication may overflow before malloc
    char *records = (char *)malloc(count * record_size);

    if (!records) {
        return;
    }

    memset(records, 0, count * record_size);
    free(records);
}

void double_free_example(const char *input) {
    char *tmp = (char *)malloc(strlen(input) + 1);

    if (!tmp) {
        return;
    }

    strcpy(tmp, input);
    free(tmp);

    // CWE-415: double free
    free(tmp);
}

void use_after_free_example(void) {
    char *msg = (char *)malloc(32);

    if (!msg) {
        return;
    }

    strcpy(msg, "hello");
    free(msg);

    // CWE-416: use after free
    printf("Message: %s\n", msg);
}

void null_deref_example(int enabled) {
    char *ptr = NULL;

    if (enabled) {
        ptr = (char *)malloc(16);
    }

    // CWE-476: possible null dereference
    strcpy(ptr, "test");

    free(ptr);
}

void format_string_example(char *user_format) {
    // CWE-134: uncontrolled format string
    printf(user_format);
}

void command_injection_example(char *filename) {
    char cmd[256];

    // CWE-78: command injection through unsanitized input
    sprintf(cmd, "cat %s", filename);
    system(cmd);
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        return 1;
    }

    unsafe_copy(argv[1]);
    packet_copy(argv[1], strlen(argv[1]) + 100);
    allocate_records(atoi(argv[1]), atoi(argv[2]));
    double_free_example(argv[1]);
    use_after_free_example();
    null_deref_example(argc > 3);
    format_string_example(argv[1]);
    command_injection_example(argv[2]);

    return 0;
}