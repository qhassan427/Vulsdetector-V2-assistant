#include <stdlib.h>
void negated_constant_safe(void){int*p=malloc(sizeof(int));if(!1)free(p);*p=1;free(p);}
