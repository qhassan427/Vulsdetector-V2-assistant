#include <stdlib.h>
#define FLAG 1


void macro_guard(void){int*p=malloc(sizeof(int));if(FLAG)free(p);*p=1;}
