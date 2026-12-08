#include <string.h>
void safe_octal(void){char src[10]={0};char dst[1]={0};memcpy(dst,src+010,sizeof(dst));}
void bad_octal(void){char src[10]={0};char dst[3]={0};memcpy(dst,src+010,sizeof(dst));}
void safe_hex(void){char src[10]={0};char dst[1]={0};memcpy(dst,src+0x8,sizeof(dst));}
