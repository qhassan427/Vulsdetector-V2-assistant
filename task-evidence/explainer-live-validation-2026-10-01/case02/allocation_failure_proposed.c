#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int fail_alloc;
static void *trial_malloc(size_t n) { return fail_alloc ? NULL : malloc(n); }
#define malloc trial_malloc
int read_packet(void) {
    int *p = malloc(sizeof(int));
    if (p == NULL) {
        return -1; // error handling for allocation failure
    }
    *p = 17;
    int v = *p;
    free(p);
    return v;
}
int main(void) { fail_alloc = 1; printf("%d", read_packet()); return 0; }
