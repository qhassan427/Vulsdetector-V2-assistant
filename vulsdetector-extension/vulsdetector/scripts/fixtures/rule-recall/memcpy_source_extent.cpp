#include <cstring>
void qualified_source_overread() { char dst[8]={0}; char src[4]={0}; ::memcpy(dst,src,sizeof(dst)); }
void qualified_source_safe() { char dst[4]={0}; char src[8]={0}; ::memcpy(dst,src,sizeof(dst)); }
