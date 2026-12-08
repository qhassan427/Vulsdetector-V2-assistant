#pragma once

#include <cstddef>
#include <cstdint>

namespace mempool {

/// Arena (bump) allocator for fast, sequential allocations.
/// Memory is released all at once when the arena is destroyed or reset.
/// Ideal for request-scoped or frame-scoped allocations.
class Arena {
public:
    /// @param capacity  Total size of the arena in bytes.
    explicit Arena(std::size_t capacity);
    ~Arena();

    Arena(const Arena&) = delete;
    Arena& operator=(const Arena&) = delete;

    /// Allocate `size` bytes with the given alignment.
    /// Returns nullptr if the arena is exhausted.
    void* allocate(std::size_t size, std::size_t alignment = 8);

    /// Reset the arena, making all previously allocated memory reusable.
    /// Does NOT call destructors.
    void reset();

    /// Bytes currently consumed (including alignment padding).
    std::size_t used() const { return offset_; }

    /// Total arena capacity.
    std::size_t capacity() const { return capacity_; }

    /// Remaining bytes.
    std::size_t remaining() const { return capacity_ - offset_; }

    /// Raw base pointer (for diagnostics).
    const void* base() const { return buffer_; }

private:
    uint8_t*    buffer_;
    std::size_t capacity_;
    std::size_t offset_;
};

} // namespace mempool
