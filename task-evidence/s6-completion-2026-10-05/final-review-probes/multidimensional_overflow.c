#include <string.h>
void multidimensional_overflow(void){int d[2][3],s[2][3]={{0}};memcpy(d+1,s,13);}
