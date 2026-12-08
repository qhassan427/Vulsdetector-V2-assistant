#include <stdio.h>
#include <string.h>

void copy_name_vulnerable(const char *name) {
    char destination[8];
    /* Safely copy, guaranteeing null‑termination */
    snprintf(destination, sizeof(destination), "%s", name);
}

int copy_name_safe(const char *name) {
    char destination[8];
    int written = snprintf(destination, sizeof(destination), "%s", name);
    if (written < 0 || (size_t)written >= sizeof(destination)) {
        return 0;
    }
    return 1;
}

