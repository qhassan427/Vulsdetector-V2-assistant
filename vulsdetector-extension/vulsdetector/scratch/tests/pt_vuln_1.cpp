#include <stdio.h>
void open_file(const char* user_path) { FILE* f = fopen(user_path, "r"); }