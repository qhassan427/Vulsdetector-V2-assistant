
typedef unsigned long size_t;
void* malloc(size_t size);
void free(void* ptr);

void* RegionStore_alloc(unsigned long size);
void test_region_store() {
    void* p = RegionStore_alloc(100);
}
