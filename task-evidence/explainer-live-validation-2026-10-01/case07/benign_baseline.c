#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int read_record(int mode) {
    int *p = (int *)malloc(sizeof(int));
    if (!p) return -1;
    *p = 17;
    if (mode) free(p);
    int v = *p;
    if (!mode) free(p);
    return v;
}
int main(void) { printf("%d",read_record(0)); return 0; }
