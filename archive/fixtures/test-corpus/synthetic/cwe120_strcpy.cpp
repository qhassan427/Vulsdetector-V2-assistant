// CWE-120: Buffer overflow via strcpy
#include <stdio.h>
#include <string.h>

void copy_user_input(const char *src) {
    char dest[32];
    strcpy(dest, src);  // VULN: no length check
    printf("Copied: %s\n", dest);
}

int main(int argc, char *argv[]) {
    if (argc > 1) copy_user_input(argv[1]);
    return 0;
}
