#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Static-analysis fixtures only.
void destination_length_copy(bool takeBranch) {
    char source[6] = "";
    char *view = nullptr;
    if (takeBranch) {
        view = source;
    }
    {
        char destination[24] = "";
        std::size_t count;
        std::size_t i;
        count = strlen(destination);
        for (i = 0; i < count; i++) {
            // expect: cwe-126-destination-length-indexed-read
            destination[i] = view[i];
        }
    }
}

void equal_capacity(bool takeBranch) {
    char source[24] = "";
    char *view = nullptr;
    if (takeBranch) {
        view = source;
    }
    {
        char destination[24] = "";
        std::size_t count;
        std::size_t i;
        count = strlen(destination);
        for (i = 0; i < count; i++) {
            destination[i] = view[i];
        }
    }
}

void lower_bound_malloc(std::size_t count) {
    scanf("%zu", &count);
    if (count > sizeof("fixture")) {
        // expect: cwe-789-lower-bound-only-allocation
        char *result = (char *)malloc(count * sizeof(char));
        free(result);
    }
}

void lower_bound_new(std::size_t count) {
    scanf("%zu", &count);
    if (count > sizeof("fixture")) {
        // expect: cwe-789-lower-bound-only-allocation
        char *result = new char[count];
        delete[] result;
    }
}

void bounded_allocation(std::size_t count) {
    scanf("%zu", &count);
    if (count > sizeof("fixture") && count < 128) {
        char *result = new char[count];
        delete[] result;
    }
}

void rejected_above_limit(std::size_t count) {
    scanf("%zu", &count);
    if (count > 128) return;
    if (count > sizeof("fixture")) {
        char *result = (char *)malloc(count * sizeof(char));
        free(result);
    }
}

void different_size(std::size_t count) {
    scanf("%zu", &count);
    if (count > 6) {
        char *result = (char *)malloc(24 * sizeof(char));
        free(result);
    }
}

void fixed_count_after_input(std::size_t count) {
    scanf("%zu", &count);
    count = 24;
    if (count > sizeof("fixture")) {
        char *result = new char[count];
        delete[] result;
    }
}

void unknown_caller_count(std::size_t count) {
    if (count > sizeof("fixture")) {
        char *result = new char[count];
        delete[] result;
    }
}
