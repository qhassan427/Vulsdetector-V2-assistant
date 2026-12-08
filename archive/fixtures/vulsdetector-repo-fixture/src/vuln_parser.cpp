#include <stdio.h>
#include <stdlib.h>

void expand_text(const char *input, char *output, int output_size) {
    int written = 0;
    const char *p = input;

    while (*p) {
        output[written++] = *p;
        p++;
    }
    output[written] = '\0';
}

void stack_array_from_user(int array_size) {
    int values[array_size];
    values[0] = 1;
    printf("%d\n", values[0]);
}

