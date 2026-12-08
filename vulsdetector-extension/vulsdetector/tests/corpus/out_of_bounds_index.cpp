#include <cstddef>

int read_index();

void vulnerable_indexed_write(std::size_t index) {
    int values[8] = {};
    values[index++] = 1;
}

void safe_bounded_indexed_write(std::size_t index) {
    int values[8] = {};
    if (index < 8) {
        values[index++] = 1;
    }
}

void deceptive_stale_bounds_write(std::size_t index) {
    int values[8] = {};
    if (index < 8) {
        index = static_cast<std::size_t>(read_index());
        values[index++] = 1;
    }
}

void vulnerable_indexed_write_direct(std::size_t index) {
    int values[8] = {};
    values[index] = 1;
}

void safe_bounded_indexed_write_direct(std::size_t index) {
    int values[8] = {};
    if (index < 8) {
        values[index] = 1;
    }
}

void deceptive_stale_bounds_write_direct(std::size_t index) {
    int values[8] = {};
    if (index < 8) {
        index = static_cast<std::size_t>(read_index());
        values[index] = 1;
    }
}
void safe_const_index() {
    int values[8] = {};
    values[3] = 1;
}

void safe_unsigned_guard(std::size_t index) {
    int values[8] = {};
    if (index < 8) {
        values[index] = 1;
    }
}

void safe_signed_lower_upper_guard(int index) {
    int values[8] = {};
    if (index >= 0 && index < 8) {
        values[index] = 1;
    }
}

void deceptive_wrong_capacity(std::size_t index) {
    int values[8] = {};
    if (index < 16) {
        values[index] = 1;
    }
}

void deceptive_wrong_index_var(std::size_t idx1, std::size_t idx2) {
    int values[8] = {};
    if (idx1 < 8) {
        values[idx2] = 1;
    }
}

void deceptive_guard_after_sink(std::size_t index) {
    int values[8] = {};
    values[index] = 1;
    if (index < 8) {
        return;
    }
}

void vulnerable_write_before_reassign(std::size_t index) {
    int values[8] = {};
    values[index] = 1;
    index = 0;
}

void safe_nested_shadowed_index() {
    int index = 10;
    int values[8] = {};
    {
        int index = 2;
        values[index] = 1;
    }
}

void multiple_safe_and_unsafe_writes(std::size_t i1, std::size_t i2) {
    int values[8] = {};
    if (i1 < 8) {
        values[i1] = 1;
    }
    values[i2] = 1;
}

