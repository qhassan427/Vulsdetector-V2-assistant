#include <stdlib.h>

void release_twice_vulnerable(void) {
    int *items = (int *)malloc(4 * sizeof(int));
    if (!items) return;
    free(items);
}

void release_once_safe(void) {
    int *items = (int *)malloc(4 * sizeof(int));
    free(items);
    items = NULL;
}
