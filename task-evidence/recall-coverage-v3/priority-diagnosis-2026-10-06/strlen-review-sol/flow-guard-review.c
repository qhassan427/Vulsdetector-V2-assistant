#include <string.h>
int baseline_flow(const char *text) { size_t length=strlen(text); return text[length-1]; }
int stale_if_guard(const char *text) { size_t length=strlen(text); if(length>0) { length--; return text[length-1]; } return 0; }
int stale_while_guard(const char *text) { size_t length=strlen(text); while(length>0) { --length; return text[length-1]; } return 0; }
int safe_loop_flow(const char *text) { size_t length=strlen(text); while(length>0 && text[length-1]==47) { length--; } return 0; }
