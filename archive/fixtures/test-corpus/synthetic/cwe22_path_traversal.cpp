// CWE-22: Path traversal via fopen with user-controlled path
// Rule: cwe-22-fopen-non-literal-path
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void read_config(const char *filename) {
    FILE *f = fopen(filename, "r");  // VULN: filename from user, may be ../../../etc/passwd
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) printf("%s", line);
    fclose(f);
}

void save_log(const char *logname, const char *msg) {
    char path[512];
    snprintf(path, sizeof(path), "/var/log/%s", logname);
    FILE *f = fopen(path, "a");  // VULN: logname still unvalidated against ../
    if (!f) return;
    fprintf(f, "%s\n", msg);
    fclose(f);
}

int main(int argc, char *argv[]) {
    if (argc > 1) read_config(argv[1]);
    if (argc > 3) save_log(argv[2], argv[3]);
    return 0;
}
