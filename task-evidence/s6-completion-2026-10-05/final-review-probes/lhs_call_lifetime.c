#include <stdlib.h>
static int release_index(int*p){free(p);return 0;}
void lhs_call_lifetime(void){int a[1];int*p=malloc(sizeof(int));a[release_index(p)]=1;*p=1;}
