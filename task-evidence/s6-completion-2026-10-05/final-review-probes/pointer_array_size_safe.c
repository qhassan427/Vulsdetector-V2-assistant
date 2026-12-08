#include <string.h>
void pointer_array_size_safe(void){void*d[1],*s[3]={0};memcpy(d,s,sizeof(int (*)[3]));}
