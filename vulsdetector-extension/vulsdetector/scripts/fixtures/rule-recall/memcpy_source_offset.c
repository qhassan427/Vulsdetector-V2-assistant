#include <string.h>
void offset_source_overread(void) { char src[8]={0}; char dst[8]={0}; memcpy(dst,src+4,sizeof(dst)); }
void offset_source_end_overread(void) { char src[8]={0}; char dst[1]={0}; memcpy(dst,src+8,sizeof(dst)); }
void offset_source_safe(void) { char src[8]={0}; char dst[4]={0}; memcpy(dst,src+4,sizeof(dst)); }
void offset_source_room_safe(void) { char src[8]={0}; char dst[2]={0}; memcpy(dst,src+3,sizeof(dst)); }
void offset_zero_safe(void) { char src[8]={0}; char dst[8]={0}; memcpy(dst,src+0,sizeof(dst)); }
void offset_octal_safe(void) { char src[12]={0}; char dst[3]={0}; memcpy(dst,src+010,sizeof(dst)); }
void offset_parameter_unknown(char *src) { char dst[8]={0}; memcpy(dst,src+4,sizeof(dst)); }
void offset_nonliteral_unknown(int n) { char src[8]={0}; char dst[8]={0}; memcpy(dst,src+n,sizeof(dst)); }
void offset_shadow_safe(void) { char src[2]={0}; char dst[4]={0}; { char src[16]={0}; memcpy(dst,src+4,sizeof(dst)); } }
