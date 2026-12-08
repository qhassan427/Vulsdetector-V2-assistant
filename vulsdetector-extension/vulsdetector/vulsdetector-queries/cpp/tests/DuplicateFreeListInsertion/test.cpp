
typedef unsigned long size_t;
void* malloc(size_t size);
void free(void* ptr);

void free(void* ptr);
struct FreeNode {
    FreeNode* next;
};
FreeNode* free_list = nullptr;

void test_duplicate_free(void* p) {
    free(p);
    
    // duplicate free list insertion
    FreeNode* node = (FreeNode*)p;
    node->next = free_list;
    free_list = node;
}
