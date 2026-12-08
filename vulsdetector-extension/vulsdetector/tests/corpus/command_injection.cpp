#include <cstdlib>

void vulnerable_command(char* command) {
    system(command);
}

void safe_literal_command() {
    system("date");
}

void deceptive_fixed_local_command() {
    const char* command = "date";
    system(command);
}
