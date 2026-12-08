#include <cstddef>

// Safe loop: the index is strictly below the array extent on every iteration.
int sum_values(const int *values, std::size_t count) {
    int sum = 0;
    for (std::size_t i = 0; i < count; ++i) {
        sum += values[i];
    }
    return sum;
}

int main() {
    const int values[] = {2, 4, 6, 8};
    return sum_values(values, sizeof(values) / sizeof(values[0]));
}
