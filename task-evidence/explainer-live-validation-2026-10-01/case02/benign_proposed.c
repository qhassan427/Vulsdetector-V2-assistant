#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
int main(void) { printf("%d", read_packet()); return 0; }
