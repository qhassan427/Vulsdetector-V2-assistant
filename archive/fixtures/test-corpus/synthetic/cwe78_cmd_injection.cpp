// CWE-78: OS command injection
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ping_host(const char *hostname) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", hostname);
    system(cmd);  // VULN: hostname not sanitized; "; rm -rf /" injects commands
}

void list_dir(const char *path) {
    char cmd[512];
    sprintf(cmd, "ls -la %s", path);
    system(cmd);  // VULN: same injection issue, plus sprintf overflow risk
}

int main(int argc, char *argv[]) {
    if (argc > 1) ping_host(argv[1]);
    if (argc > 2) list_dir(argv[2]);
    return 0;
}
