
typedef unsigned long size_t;
void* malloc(size_t size);
void free(void* ptr);

void* malloc(size_t size);

struct Metadata {
    int flags;
};

void test_uninitialized() {
    Metadata* m = (Metadata*)malloc(sizeof(Metadata));
    if (m->flags == 1) { // Uninitialized read
    }
}
