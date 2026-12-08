#include <stdio.h>

void print_message_vulnerable(const char *message) {
    printf(message); /* User-controlled format specifiers are interpreted. */
}

void print_message_safe(const char *message) {
    printf("%s", message);
}
