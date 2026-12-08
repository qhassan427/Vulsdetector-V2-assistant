#include "pool_allocator.h"
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <new>

namespace mempool {

PoolAllocator::PoolAllocator(std::size_t block_size, std::size_t num_blocks)
    : pool_(nullptr),
      free_list_(nullptr),
      block_size_(block_size < sizeof(FreeNode) ? sizeof(FreeNode) : block_size),
      num_blocks_(num_blocks),
      free_count_(0)
{
    if (num_blocks_ == 0) {
        throw std::invalid_argument("PoolAllocator: num_blocks must be > 0");
    }

    // CWE-190: Integer Overflow — no overflow check on multiplication.
    // When block_size_ and num_blocks_ are both large, the product wraps
    // around to a small value, so we allocate a tiny buffer but believe
    // we have num_blocks_ blocks available.
    std::size_t total_size = block_size_ * num_blocks_;

    pool_ = static_cast<uint8_t*>(std::malloc(total_size));
    if (!pool_) {
        throw std::bad_alloc();
    }

    // Zero-initialize the pool memory
    std::memset(pool_, 0, total_size);

    // Build the free-list by threading FreeNode pointers through each block
    free_list_ = nullptr;
    for (std::size_t i = 0; i < num_blocks_; ++i) {
        uint8_t* block_addr = pool_ + i * block_size_;
        auto* node = reinterpret_cast<FreeNode*>(block_addr);
        node->next = free_list_;
        free_list_ = node;
    }
    free_count_ = num_blocks_;
}

PoolAllocator::~PoolAllocator()
{
    std::free(pool_);
    pool_ = nullptr;
    free_list_ = nullptr;
    free_count_ = 0;
}

void* PoolAllocator::allocate()
{
    if (!free_list_) {
        return nullptr;  // Pool exhausted
    }

    // Pop the head of the free-list
    FreeNode* head = free_list_;
    free_list_ = head->next;
    --free_count_;

    return static_cast<void*>(head);
}

void PoolAllocator::free(void* ptr)
{
    if (!ptr) return;

    // Bounds check: ensure ptr falls within the pool region
    auto addr = reinterpret_cast<uintptr_t>(ptr);
    auto base = reinterpret_cast<uintptr_t>(pool_);
    auto end  = base + block_size_ * num_blocks_;

    if (addr < base || addr >= end) {
        return;  // Silently ignore out-of-range pointers
    }

    // Check alignment within the pool
    if ((addr - base) % block_size_ != 0) {
        return;  // Not block-aligned
    }

    // CWE-415: Double Free — we push the block back onto the free-list
    // without checking if it is already present. If a caller frees the
    // same pointer twice, the free-list becomes circular or duplicated,
    // causing allocate() to hand out the same block to two different
    // callers, leading to memory corruption.
    auto* node = reinterpret_cast<FreeNode*>(ptr);
    node->next = free_list_;
    free_list_ = node;
    ++free_count_;
}

} // namespace mempool
