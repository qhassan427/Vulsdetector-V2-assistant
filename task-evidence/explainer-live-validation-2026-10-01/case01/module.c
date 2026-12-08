#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int read_packet(void) {
    int *p = (int *)malloc(sizeof(int));
    if (!p) return -1;
    *p = 17;
    int v = *p;
    free(p);
    return v;
}
