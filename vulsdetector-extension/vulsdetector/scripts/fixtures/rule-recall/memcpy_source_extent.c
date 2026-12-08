#include <string.h>
void direct_source_overread(void) { char dst[8]={0}; char src[4]={0}; memcpy(dst,src,sizeof(dst)); }
void direct_source_safe(void) { char dst[4]={0}; char src[8]={0}; memcpy(dst,src,sizeof(dst)); }
void equal_source_safe(void) { char dst[4]={0}; char src[4]={0}; memcpy(dst,src,sizeof(dst)); }
void source_size_safe(void) { char dst[8]={0}; char src[4]={0}; memcpy(dst,src,sizeof(src)); }
void reverse_declaration_overread(void) { char src[4]={0}; char dst[8]={0}; memcpy(dst,src,sizeof(dst)); }
void source_parameter_unknown(char src[4]) { char dst[8]={0}; memcpy(dst,src,sizeof(dst)); }
void destination_parameter_unknown(char dst[8]) { char src[4]={0}; memcpy(dst,src,sizeof(dst)); }
void integer_element_unknown(void) { char dst[8]={0}; int src[4]={0}; memcpy(dst,src,sizeof(dst)); }
void shadow_safe(void) { char src[2]={0}; char dst[8]={0}; { char src[16]={0}; memcpy(dst,src,sizeof(dst)); } }
void offset_unknown(void) { char src[8]={0}; char dst[8]={0}; memcpy(dst,src+4,sizeof(dst)); }
