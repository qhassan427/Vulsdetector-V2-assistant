#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int emit_record(const char *text) {
    const char *fmt = "%s";
    return printf(fmt, text);
}
