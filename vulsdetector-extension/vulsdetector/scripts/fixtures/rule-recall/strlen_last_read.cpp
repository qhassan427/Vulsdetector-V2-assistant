#include <cstring>
int qualified_cast(const char *text) { auto length=static_cast<int>(std::strlen(text)); return text[length-1]; }
int qualified_guard(const char *text) { auto length=std::strlen(text); if(length>0) return text[length-1]; return 0; }
int alternate_length_source(const char *text) { int length=1; return text[length-1]; }
