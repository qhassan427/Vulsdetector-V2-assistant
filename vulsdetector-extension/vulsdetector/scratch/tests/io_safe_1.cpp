#include <stdlib.h>
#include <stdint.h>
void alloc(size_t n) { if (n > SIZE_MAX / 4) return; void* p = malloc(n * 4); }