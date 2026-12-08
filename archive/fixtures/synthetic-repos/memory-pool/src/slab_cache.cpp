#include "slab_cache.h"
#include <cstdlib>
#include <cstring>
#include <new>

namespace mempool {

SlabCache::SlabCache(std::size_t object_size,
                     std::size_t alignment,
                     std::size_t slab_capacity,
                     CtorFn ctor,
                     DtorFn dtor)
    : slab_list_(nullptr),
      object_size_(object_size),
      alignment_(alignment > 0 ? alignment : 8),
      slab_capacity_(slab_capacity),
      active_objects_(0),
      ctor_(std::move(ctor)),
      dtor_(std::move(dtor))
{
    // Ensure object size can accommodate alignment
    if (object_size_ % alignment_ != 0) {
        object_size_ = (object_size_ / alignment_ + 1) * alignment_;
    }
}

SlabCache::~SlabCache()
{
    SlabHeader* slab = slab_list_;
    while (slab) {
        SlabHeader* next = slab->next;
        std::free(slab->free_bitmap);
        std::free(slab->data);
        std::free(slab);
        slab = next;
    }
}

SlabCache::SlabHeader* SlabCache::allocate_slab()
{
    auto* hdr = static_cast<SlabHeader*>(std::malloc(sizeof(SlabHeader)));
    if (!hdr) throw std::bad_alloc();

    hdr->capacity = slab_capacity_;
    hdr->used = 0;
    hdr->next = slab_list_;

    // Allocate object data region
    std::size_t data_size = object_size_ * slab_capacity_;
    hdr->data = static_cast<uint8_t*>(std::malloc(data_size));
    if (!hdr->data) {
        std::free(hdr);
        throw std::bad_alloc();
    }
    std::memset(hdr->data, 0, data_size);

    // Allocate and initialise free bitmap (1 = free)
    hdr->free_bitmap = static_cast<uint8_t*>(std::malloc(slab_capacity_));
    if (!hdr->free_bitmap) {
        std::free(hdr->data);
        std::free(hdr);
        throw std::bad_alloc();
    }
    std::memset(hdr->free_bitmap, 1, slab_capacity_);

    slab_list_ = hdr;
    return hdr;
}

void* SlabCache::slab_alloc()
{
    // Search for a slab with a free slot
    SlabHeader* slab = slab_list_;
    while (slab) {
        if (slab->used < slab->capacity) {
            for (std::size_t i = 0; i < slab->capacity; ++i) {
                if (slab->free_bitmap[i]) {
                    slab->free_bitmap[i] = 0;
                    slab->used++;
                    active_objects_++;
                    void* obj = slab->data + i * object_size_;
                    if (ctor_) ctor_(obj);
                    return obj;
                }
            }
        }
        slab = slab->next;
    }

    // No free slot found; allocate a new slab
    slab = allocate_slab();
    slab->free_bitmap[0] = 0;
    slab->used = 1;
    active_objects_++;
    void* obj = slab->data;
    if (ctor_) ctor_(obj);
    return obj;
}

void SlabCache::slab_free(void* ptr)
{
    if (!ptr) return;

    auto addr = reinterpret_cast<uintptr_t>(ptr);

    // Walk the slab list to find which slab owns this pointer
    SlabHeader* slab = slab_list_;
    while (slab) {
        auto slab_start = reinterpret_cast<uintptr_t>(slab->data);
        auto slab_end   = slab_start + object_size_ * slab->capacity;

        if (addr >= slab_start && addr < slab_end) {
            // CWE-761: Free of Pointer Not at Start of Buffer —
            // We compute the slot index without verifying that the pointer
            // is aligned to a slot boundary. If an interior pointer (into
            // the middle of an object) is passed, the index calculation
            // truncates, and we corrupt the bitmap of an adjacent slot,
            // causing the next allocation to return overlapping memory.
            std::size_t slot_index = (addr - slab_start) / object_size_;

            // CWE-416: Use After Free — the destructor callback is
            // invoked and the slot is marked free immediately. However,
            // the caller may still hold a pointer to this slot. Because
            // slab_alloc() can immediately recycle it, the caller's
            // dangling pointer now aliases a different live object.
            if (dtor_) dtor_(ptr);

            slab->free_bitmap[slot_index] = 1;
            slab->used--;
            active_objects_--;
            return;
        }
        slab = slab->next;
    }
}

std::size_t SlabCache::total_slots() const
{
    std::size_t total = 0;
    SlabHeader* slab = slab_list_;
    while (slab) {
        total += slab->capacity;
        slab = slab->next;
    }
    return total;
}

} // namespace mempool
