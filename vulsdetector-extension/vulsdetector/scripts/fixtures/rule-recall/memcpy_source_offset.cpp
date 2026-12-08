#include <cstring>
void qualified_offset_overread(void) { char src[8]={0}; char dst[8]={0}; ::memcpy(dst,src+4,sizeof(dst)); }
void qualified_offset_safe(void) { char src[8]={0}; char dst[4]={0}; ::memcpy(dst,src+4,sizeof(dst)); }
