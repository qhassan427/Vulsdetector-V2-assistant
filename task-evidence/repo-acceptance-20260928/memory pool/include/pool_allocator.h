#pragma once

#include <cstddef>
#include <cstdint>

namespace mempool {

/// Fixed-size block allocator using an embedded intrusive free-list.
/// Provides O(1) allocation and deallocation for uniform-size objects.
class PoolAllocator {
public:
    /// @param block_size  Size of each block in bytes (minimum 8).
    /// @param num_blocks  Number of blocks to pre-allocate.
    PoolAllocator(std::size_t block_size, std::size_t num_blocks);
    ~PoolAllocator();

    // Non-copyable, non-movable
    PoolAllocator(const PoolAllocator&) = delete;
    PoolAllocator& operator=(const PoolAllocator&) = delete;

    /// Allocate a single block. Returns nullptr if pool is exhausted.
    void* allocate();

    /// Return a block to the pool.
    /// @param ptr  Must be a pointer previously returned by allocate().
    void free(void* ptr);

    /// Number of blocks currently available.
    std::size_t available() const { return free_count_; }

    /// Total capacity in blocks.
    std::size_t capacity() const { return num_blocks_; }

    /// Size of each block.
    std::size_t block_size() const { return block_size_; }

    /// Raw pointer to the backing buffer (for diagnostics).
    const void* base() const { return pool_; }

private:
    struct FreeNode {
        FreeNode* next;
    };

    uint8_t*    pool_;
    FreeNode*   free_list_;
    std::size_t block_size_;
    std::size_t num_blocks_;
    std::size_t free_count_;
};

} // namespace mempool
