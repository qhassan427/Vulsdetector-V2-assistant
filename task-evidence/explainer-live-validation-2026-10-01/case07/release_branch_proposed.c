#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int read_record(int mode) {
    int *p = malloc(sizeof(int));
    if (!p) return -1;
    *p = 17;
    int v = *p; // read before any free
    free(p);   // always free after use
    return v;
}
int main(void) { printf("%d",read_record(1)); return 0; }
