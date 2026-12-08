
typedef unsigned long size_t;
void* malloc(size_t size);
void free(void* ptr);

void free(void* ptr);

void test_interior(char* buffer) {
    free(buffer + 16); // Interior pointer deallocation
}
