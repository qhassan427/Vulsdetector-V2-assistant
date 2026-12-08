import os
import shutil

TESTS_DIR = 'd:/FYP/vulsdetector-extension/vulsdetector/vulsdetector-queries/cpp/tests'

queries = [
    'AllocationCounterUnderflow',
    'DuplicateFreeListInsertion',
    'InteriorPointerDeallocation',
    'UncheckedAllocationMultiplication',
    'UninitializedAllocatorMetadata'
]

cpp_codes = {
    'AllocationCounterUnderflow': """
#include <stdint.h>

void* custom_alloc(size_t size);
void custom_free(void* ptr);

void test_underflow(size_t count) {
    if (count - 1 < 0) return; // Wrong underflow check for unsigned
    void* p = custom_alloc(count * 8);
}
""",
    'DuplicateFreeListInsertion': """
void custom_free(void* ptr);
struct FreeNode {
    FreeNode* next;
};
FreeNode* free_list = nullptr;

void test_duplicate_free(void* p) {
    custom_free(p);
    
    // duplicate free list insertion
    FreeNode* node = (FreeNode*)p;
    node->next = free_list;
    free_list = node;
}
""",
    'InteriorPointerDeallocation': """
void custom_free(void* ptr);

void test_interior(char* buffer) {
    custom_free(buffer + 16); // Interior pointer deallocation
}
""",
    'UncheckedAllocationMultiplication': """
#include <stdint.h>
void* custom_alloc(size_t size);

void test_multiplication(size_t count, size_t size) {
    void* p = custom_alloc(count * size); // Unchecked multiplication
}
""",
    'UninitializedAllocatorMetadata': """
#include <stdint.h>
void* custom_alloc(size_t size);

struct Metadata {
    int flags;
};

void test_uninitialized() {
    Metadata* m = (Metadata*)custom_alloc(sizeof(Metadata));
    if (m->flags == 1) { // Uninitialized read
    }
}
"""
}

# Add RegionStore test
queries.append('RegionStore')
cpp_codes['RegionStore'] = """
void* RegionStore_alloc(unsigned long size);
void test_region_store() {
    void* p = RegionStore_alloc(100);
}
"""

os.makedirs(TESTS_DIR, exist_ok=True)

for query in queries:
    qdir = os.path.join(TESTS_DIR, query)
    os.makedirs(qdir, exist_ok=True)
    
    # Write .qlref (if it's not RegionStore, which doesn't have a query)
    if query != 'RegionStore':
        with open(os.path.join(qdir, f"{query}.qlref"), "w") as f:
            f.write(f"../../queries/{query}.ql")
        
        # Write .expected
        with open(os.path.join(qdir, f"{query}.expected"), "w") as f:
            f.write("") # Empty expected for now
            
    # Write test.cpp
    with open(os.path.join(qdir, "test.cpp"), "w") as f:
        f.write(cpp_codes[query])

print("Test fixtures generated!")
