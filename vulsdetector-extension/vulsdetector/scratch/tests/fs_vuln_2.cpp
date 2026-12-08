#include <stdio.h>
#include <stdarg.h>
void log(const char* msg, ...) { va_list args; va_start(args, msg); vprintf(msg, args); va_end(args); }