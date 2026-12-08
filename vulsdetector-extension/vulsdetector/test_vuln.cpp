#include <cstring>
#include <iostream>

void unsafeCopy(const char* input) {
    char buffer[8];
    std::strcpy(buffer, input);
    std::cout << buffer << std::endl;
}

int main() {
    unsafeCopy("this input is longer than eight bytes");
    return 0;
}
