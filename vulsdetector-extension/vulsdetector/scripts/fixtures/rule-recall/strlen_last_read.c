#include <stdint.h>
#include <string.h>
int unguarded_length(const char *text) { size_t length=strlen(text); return text[length-1]; }
int unguarded_cast(const char *text) { int32_t length=(int32_t)strlen(text); return text[length-1]; }
int unguarded_condition(const char *text) { int length=(int)strlen(text); if(text[length-1]!='/' && text[length-1]!='\\') return 0; return 1; }
int guarded_block(const char *text) { size_t length=strlen(text); if(length>0) { return text[length-1]; } return 0; }
int guarded_return(const char *text) { size_t length=strlen(text); if(length==0) return 0; return text[length-1]; }
int guarded_signed(const char *text) { int length=(int)strlen(text); if(length<=0) return 0; return text[length-1]; }
int guarded_and(const char *text) { size_t length=strlen(text); return length>0 && text[length-1]=='/'; }
int guarded_or(const char *text) { size_t length=strlen(text); return length==0 || text[length-1]=='/'; }
int reassigned_length(const char *text) { size_t length=strlen(text); length=1; return text[length-1]; }
int reassigned_buffer(const char *text) { size_t length=strlen(text); text="sufficient"; return text[length-1]; }
int different_buffer(const char *text,const char *other) { size_t length=strlen(text); return other[length-1]; }
int scoped_shadow(const char *text) { size_t length=strlen(text); { size_t length=1; return text[length-1]; } }
int local_nonempty(void) { const char text[]="known"; size_t length=strlen(text); return text[length-1]; }
int incremented_length(const char *text) { size_t length=strlen(text); length++; return text[length-1]; }
int increased_length(const char *text) { size_t length=strlen(text); length+=1; return text[length-1]; }
int guarded_braces(const char *text) { size_t length=strlen(text); if(length==0) { return 0; } return text[length-1]; }
int wrong_guard(const char *text,int other) { size_t length=strlen(text); if(other==0) return 0; return text[length-1]; }
int late_guard(const char *text) { size_t length=strlen(text); int value=text[length-1]; if(length==0) return 0; return value; }
int conditional_guard(const char *text,int enabled) { size_t length=strlen(text); if(enabled) { if(length==0) return 0; } return text[length-1]; }
int unevaluated_size(const char *text) { size_t length=strlen(text); return sizeof(text[length-1]); }
int address_only(const char *text) { size_t length=strlen(text); return (int)(uintptr_t)&text[length-1]; }
int write_only(char *text) { size_t length=strlen(text); text[length-1]='!'; return 0; }
int guarded_while(const char *text) { size_t length=strlen(text); while(length>0) { return text[length-1]; } return 0; }
int guarded_for(const char *text) { size_t length=strlen(text); for(;length>0;) { return text[length-1]; } return 0; }
int read_then_length_rebind(const char *text) { size_t length=strlen(text); int value=text[length-1]; length=1; return value; }
int read_then_buffer_rebind(const char *text) { size_t length=strlen(text); int value=text[length-1]; text="safe"; return value; }
int read_as_assignment_rhs(char *text) { size_t length=strlen(text); text[length-1]=text[length-1]; return 0; }
int read_then_increment(const char *text) { size_t length=strlen(text); int value=text[length-1]; length++; return value; }
int direct_strlen_read(const char *text) { return text[strlen(text)-1]; }
int declared_only(const char *text);
