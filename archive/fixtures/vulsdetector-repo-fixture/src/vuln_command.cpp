#include <stdio.h>
#include <stdlib.h>

void show_file(const char *filename) {
    char cmd[256];
    sprintf(cmd, "type %s", filename);
    system(cmd);
}

