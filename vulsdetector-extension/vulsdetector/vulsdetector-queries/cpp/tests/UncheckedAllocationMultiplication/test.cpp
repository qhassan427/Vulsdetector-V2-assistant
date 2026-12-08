
typedef unsigned long size_t;
void* malloc(size_t size);
void free(void* ptr);

void* malloc(size_t size);

void test_multiplication(size_t count, size_t size) {
    void* p = malloc(count * size); // Unchecked multiplication
}
