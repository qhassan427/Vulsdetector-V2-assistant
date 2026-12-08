// CLEAN: Validated array access
// Should NOT trigger CWE-125/CWE-787
#include <stdio.h>
#include <stdlib.h>

int safe_read(const int *array, int size, int offset) {
    if (offset < 0 || offset >= size) return -1;  // bounds-checked
    return array[offset];
}

void safe_fill(int *array, int size, int value) {
    for (int i = 0; i < size; i++) {
        array[i] = value;  // i strictly less than size
    }
}

int main(int argc, char *argv[]) {
    int data[10];
    safe_fill(data, 10, 0);
    int idx = argc > 1 ? atoi(argv[1]) : 0;
    int val = safe_read(data, 10, idx);
    printf("Value: %d\n", val);
    return 0;
}
