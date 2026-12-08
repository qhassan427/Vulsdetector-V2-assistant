#include <stdlib.h>
void work() { void* p = malloc(10); if (!p) return; free(p); }