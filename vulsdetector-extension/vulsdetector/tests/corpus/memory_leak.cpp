#include <cstdlib>

void vulnerable(int condition) {
    char* buf = (char*)malloc(100);
    if (condition) return;  // leak
    free(buf);
}

void safe(int condition) {
    char* buf = (char*)malloc(100);
    if (condition) {
        free(buf);
        return;
    }
    free(buf);
}

char* ownership_transfer(int condition) {
    char* buf = (char*)malloc(100);
    if (condition) return buf; // valid return
    return buf;
}
