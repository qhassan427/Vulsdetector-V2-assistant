#include <cstdint>
#include <cstdlib>

std::size_t read_count();

void* vulnerable_allocation(std::size_t count, std::size_t element_size) {
    return malloc(count * element_size);
}

void* safe_guarded_allocation(std::size_t count, std::size_t element_size) {
    if (element_size != 0 && count > SIZE_MAX / element_size) {
        return nullptr;
    }
    return malloc(count * element_size);
}

void* deceptive_stale_allocation(std::size_t count, std::size_t element_size) {
    if (element_size != 0 && count <= SIZE_MAX / element_size) {
        count = read_count();
        return malloc(count * element_size);
    }
    return nullptr;
}

#include <stdint.h>
size_t read_untrusted_size();
void io_vuln_stale(size_t n) { if (n <= SIZE_MAX / 4) { n = read_untrusted_size(); void* p = malloc(n * 4); } }

struct MemorySuite {
    void* (*malloc_fcn)(std::size_t);
};

void* vulnerable_wrapper_allocation(MemorySuite* suite, std::size_t count) {
    return suite->malloc_fcn(count * sizeof(int));
}

void* safe_wrapper_allocation(MemorySuite* suite, std::size_t count) {
    if (count > SIZE_MAX / sizeof(int)) {
        return nullptr;
    }
    return suite->malloc_fcn(count * sizeof(int));
}

void* deceptive_wrapper_allocation(MemorySuite* suite, std::size_t count) {
    if (count <= SIZE_MAX / sizeof(int)) {
        count = read_untrusted_size();
        return suite->malloc_fcn(count * sizeof(int));
    }
    return nullptr;
}

void* safe_wrapper_cast_max(MemorySuite* suite, std::size_t count) {
    if (count > (size_t)(-1) / sizeof(int)) {
        return nullptr;
    }
    return suite->malloc_fcn(count * sizeof(int));
}
