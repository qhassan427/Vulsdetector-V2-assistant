#include <string.h>
int baseline(const char *text) { size_t length=strlen(text); return text[length-1]; }
int rhs_read(char *text) { size_t length=strlen(text); text[length-1]=text[length-1]; return 0; }
int before_rebinding(const char *text) { size_t length=strlen(text); int value=text[length-1]; length=1; return value; }
int before_shadow(const char *text) { size_t length=strlen(text); int value=text[length-1]; { size_t length=1; return value; } }
int before_buffer_rebinding(const char *text) { size_t length=strlen(text); int value=text[length-1]; text="safe"; return value; }
int sibling_shadow(const char *text,int enabled) { size_t length=strlen(text); if(enabled) { size_t length=1; } return text[length-1]; }
int safe_trimming_loop(const char *text) { size_t length=strlen(text); while(length>0 && text[length-1]==47) { length--; } return 0; }
