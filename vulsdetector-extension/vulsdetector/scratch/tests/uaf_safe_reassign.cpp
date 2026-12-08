#include <stdlib.h>
void work() { char* p = (char*)malloc(10); free(p); p = (char*)malloc(10); p[0] = 1; free(p); }