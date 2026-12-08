#include <stdlib.h>
void work() { char* p = (char*)malloc(10); free(p); p[0] = 1; p = (char*)malloc(10); free(p); }