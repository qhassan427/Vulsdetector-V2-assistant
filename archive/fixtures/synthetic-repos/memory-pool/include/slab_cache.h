#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>

namespace mempool {

/// Slab allocator for fixed-type object caching.
/// Organises memory into slabs, each containing a fixed number of object slots.
/// Supports constructor/destructor callbacks for cached objects.
class SlabCache {
public:
    using CtorFn = std::function<void(void*)>;
    using DtorFn = std::function<void(void*)>;

    /// @param object_size  Size of each cached object in bytes.
    /// @param alignment    Required alignment for each object slot.
    /// @param slab_capacity Number of objects per slab.
    /// @param ctor         Optional constructor callback, invoked on allocate.
    /// @param dtor         Optional destructor callback, invoked on free.
    SlabCache(std::size_t object_size,
              std::size_t alignment,
              std::size_t slab_capacity,
              CtorFn ctor = nullptr,
              DtorFn dtor = nullptr);

    ~SlabCache();

    SlabCache(const SlabCache&) = delete;
    SlabCache& operator=(const SlabCache&) = delete;

    /// Allocate an object slot from the cache.
    void* slab_alloc();

    /// Free an object slot back to the cache.
    /// @param ptr  Must be a pointer previously returned by slab_alloc().
    void slab_free(void* ptr);

    /// Number of active (allocated) objects across all slabs.
    std::size_t active_count() const { return active_objects_; }

    /// Total number of object slots across all slabs.
    std::size_t total_slots() const;

private:
    struct SlabHeader {
        SlabHeader* next;
        uint8_t*    data;        // Start of the object array
        uint8_t*    free_bitmap; // 1 = free, 0 = allocated
        std::size_t capacity;
        std::size_t used;
    };

    SlabHeader* allocate_slab();

    SlabHeader*   slab_list_;
    std::size_t   object_size_;
    std::size_t   alignment_;
    std::size_t   slab_capacity_;
    std::size_t   active_objects_;
    CtorFn        ctor_;
    DtorFn        dtor_;
};

} // namespace mempool
