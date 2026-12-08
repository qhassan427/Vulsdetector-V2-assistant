#include <stdlib.h>
void func1(int a, int b) {
    int size = a * b;
    void* ptr = malloc(size);
}

void func2(int a, int b) {
    auto size = a * b;
    void* ptr = std::malloc(size);
}
