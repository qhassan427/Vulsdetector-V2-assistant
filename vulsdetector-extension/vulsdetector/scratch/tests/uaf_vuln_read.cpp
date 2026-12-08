#include <stdlib.h>
#include <stdio.h>
void work() { char* p = (char*)malloc(10); free(p); printf("%c", p[0]); }