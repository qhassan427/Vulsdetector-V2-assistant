// CLEAN: Command execution without shell parsing
// Should NOT trigger CWE-78
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#include <sys/wait.h>
#endif

int run_ping(const char *hostname) {
    if (!hostname || strlen(hostname) > 253) return -1;
    // Validate hostname charset (alphanumeric, dot, hyphen only)
    for (const char *p = hostname; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '.' || *p == '-')) {
            return -1;
        }
    }

#ifdef _WIN32
    // _spawnvp passes arguments directly to the program, no shell involved.
    const char *args[] = { "ping", "-n", "1", hostname, NULL };
    return _spawnvp(_P_WAIT, "ping", args);
#else
    pid_t pid = fork();
    if (pid == 0) {
        // execvp passes arguments directly to the program, no shell involved.
        char *args[] = { (char *)"ping", (char *)"-c", (char *)"1", (char *)hostname, NULL };
        execvp("ping", args);
        _exit(127);
    }
    if (pid < 0) return -1;
    int status;
    return waitpid(pid, &status, 0) < 0 ? -1 : status;
#endif
}

int main(int argc, char *argv[]) {
    if (argc > 1) run_ping(argv[1]);
    return 0;
}
