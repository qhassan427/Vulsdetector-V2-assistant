#include "safe_api.h"

#include <stdio.h>

int main(int argc, char **argv) {
    char label[64];

    if (argc > 1) {
        copy_label(label, sizeof(label), argv[1]);
        printf("%s\n", label);
    }

    return 0;
}

