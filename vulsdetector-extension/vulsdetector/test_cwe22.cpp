#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void read_config(const char* filename) {
    // Line 6
    // Line 7
    FILE *f = fopen(filename, "r"); // Line 8: Semgrep finds sink here. CodeQL path ends here.
    if (!f) return;
    char buffer[256];
    fread(buffer, 1, 256, f);
    fclose(f);
}

void save_log(const char* logname) {
    char path[512];
    snprintf(path, sizeof(path), "/var/log/%s", logname); // Line 17
    FILE *f = fopen(path, "a"); // Line 18: Another CWE-22
    if (!f) return;
    fprintf(f, "Log started\n");
    fclose(f);
}

int main(int argc, char** argv) {
    if (argc < 3) return 1;
    read_config(argv[1]); // Line 25: CodeQL flags call-site here
    save_log(argv[2]);
    return 0;
}
