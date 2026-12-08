
typedef unsigned long size_t;
void* malloc(size_t size);
void free(void* ptr);

void* malloc(size_t size);
void free(void* ptr);

void test_underflow(size_t count) {
    if (count - 1 < 0) return; // Wrong underflow check for unsigned
    void* p = malloc(count * 8);
}
