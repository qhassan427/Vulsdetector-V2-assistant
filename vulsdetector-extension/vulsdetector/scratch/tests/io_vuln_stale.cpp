#include <stdlib.h>
#include <stdint.h>
size_t read_untrusted_size();
void alloc(size_t n) { if (n <= SIZE_MAX / 4) { n = read_untrusted_size(); void* p = malloc(n * 4); } }