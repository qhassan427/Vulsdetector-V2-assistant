#include <stdlib.h>
static void renew(int **p){*p=malloc(sizeof(int));}
void indirect_reassignment_safe(void){int*p=malloc(sizeof(int));free(p);renew(&p);*p=1;free(p);}
