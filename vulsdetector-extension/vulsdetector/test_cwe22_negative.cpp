#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void read_config(const char* filename) {
    // Sink 1: Triggered by read_config
    FILE *f = fopen(filename, "r");
    if (!f) return;
    fclose(f);
}

void load_plugin(const char* plugin_path) {
    // Sink 2: Completely separate vulnerability in a different function
    FILE *f = fopen(plugin_path, "r");
    if (!f) return;
    fclose(f);
}

int main(int argc, char** argv) {
    if (argc < 3) return 1;
    
    // Taint path 1
    read_config(argv[1]);
    
    // Taint path 2
    load_plugin(argv[2]);
    
    return 0;
}
