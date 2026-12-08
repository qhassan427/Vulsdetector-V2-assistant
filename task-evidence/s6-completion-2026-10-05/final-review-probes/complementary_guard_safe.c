#include <stdlib.h>
void complementary_guard_safe(int flag){int*p=malloc(sizeof(int));if(flag)free(p);if(!flag){*p=1;free(p);}}
