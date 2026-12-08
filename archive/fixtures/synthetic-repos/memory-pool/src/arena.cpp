#include "arena.h"
#include <cstdlib>
#include <cstring>
#include <new>
#include <stdexcept>

namespace mempool {

Arena::Arena(std::size_t capacity)
    : buffer_(nullptr),
      capacity_(capacity),
      offset_(0)
{
    if (capacity_ == 0) {
        throw std::invalid_argument("Arena: capacity must be > 0");
    }

    buffer_ = static_cast<uint8_t*>(std::malloc(capacity_));
    if (!buffer_) {
        throw std::bad_alloc();
    }
    std::memset(buffer_, 0, capacity_);
}

Arena::~Arena()
{
    std::free(buffer_);
    buffer_ = nullptr;
    offset_ = 0;
}

void* Arena::allocate(std::size_t size, std::size_t alignment)
{
    if (size == 0) return nullptr;

    // Ensure alignment is at least 1 and a power of two
    if (alignment == 0) alignment = 1;

    // Calculate the aligned starting position for this allocation.
    // CWE-122: Heap Buffer Overflow — the alignment padding formula
    // uses (alignment - 1) as a mask, but adds `alignment` instead of
    // the correct padding amount. When offset_ is already aligned, this
    // adds a full `alignment` bytes of unnecessary advance, and the
    // subtraction then brings it back — but when offset_ is NOT aligned,
    // the padding overshoots by one byte. Over many allocations, the
    // cumulative error pushes `offset_` past `capacity_`, allowing
    // writes beyond the heap buffer.
    std::size_t aligned_offset = (offset_ + alignment) & ~(alignment - 1);

    // Check if we have enough space (the check itself is correct,
    // but `aligned_offset` is already too large due to the bug above)
    if (aligned_offset + size > capacity_) {
        return nullptr;  // Arena exhausted
    }

    void* ptr = buffer_ + aligned_offset;
    offset_ = aligned_offset + size;
    return ptr;
}

void Arena::reset()
{
    offset_ = 0;
    // Optionally poison freed memory in debug builds
#ifndef NDEBUG
    std::memset(buffer_, 0xCD, capacity_);
#endif
}

} // namespace mempool
