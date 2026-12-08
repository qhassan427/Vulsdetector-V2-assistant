#include <stdlib.h>
int bad(void) { int *p = malloc(sizeof(int)); free(p); return *p; }
