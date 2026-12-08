#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int emit_record(const char *text) {
    return printf("%s", text);
}
int main(void) { int r=emit_record("%s%n"); printf(":%d",r); return 0; }
