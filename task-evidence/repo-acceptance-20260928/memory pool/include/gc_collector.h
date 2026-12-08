#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mempool {

/// Simple mark-and-sweep garbage collector for a managed heap region.
/// Objects are fixed-size and allocated linearly within the managed region.
/// The collector uses a bitmap for mark bits and sweeps unmarked objects.
class GCCollector {
public:
    /// @param object_size  Size of each managed object (must be >= 8).
    /// @param max_objects   Maximum number of managed objects.
    GCCollector(std::size_t object_size, std::size_t max_objects);
    ~GCCollector();

    GCCollector(const GCCollector&) = delete;
    GCCollector& operator=(const GCCollector&) = delete;

    /// Allocate a managed object. Returns nullptr if heap is full.
    void* gc_alloc();

    /// Add a root reference for the mark phase.
    void add_root(void* ptr);

    /// Remove a root reference.
    void remove_root(void* ptr);

    /// Run a full mark-and-sweep collection cycle.
    /// Returns the number of objects reclaimed.
    std::size_t collect();

    /// Number of live (allocated) objects.
    std::size_t live_count() const { return live_count_; }

    /// Maximum objects this collector can manage.
    std::size_t max_objects() const { return max_objects_; }

private:
    void mark_phase();
    void sweep_phase();

    std::size_t object_index(void* ptr) const;

    uint8_t*    heap_;           // Managed heap region
    uint8_t*    mark_bitmap_;    // 1 byte per object: 1=marked, 0=unmarked
    uint8_t*    alloc_bitmap_;   // 1 byte per object: 1=allocated, 0=free
    std::size_t object_size_;
    std::size_t max_objects_;
    std::size_t live_count_;
    std::size_t next_free_;      // Hint for next allocation scan

    std::vector<void*> roots_;   // Root set for mark phase
};

} // namespace mempool
