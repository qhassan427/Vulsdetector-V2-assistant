#pragma once

#include <cstddef>
#include <cstdint>

namespace mempool {

/// Allocation tracking and memory diagnostics.
/// Records every allocation and free to detect leaks, double-frees,
/// and use-after-free at runtime.
class Diagnostics {
public:
    Diagnostics();
    ~Diagnostics();

    Diagnostics(const Diagnostics&) = delete;
    Diagnostics& operator=(const Diagnostics&) = delete;

    /// Record an allocation event.
    /// @param ptr   Pointer returned by the allocator.
    /// @param size  Size of the allocation in bytes.
    /// @param tag   Optional human-readable label (e.g., file:line).
    void record_alloc(void* ptr, std::size_t size, const char* tag = nullptr);

    /// Record a deallocation event.
    void record_free(void* ptr);

    /// Print a summary of current allocation state to stderr.
    void dump_stats() const;

    /// Check for leaked allocations (allocated but never freed).
    /// Returns the number of leaked entries.
    std::size_t check_leaks() const;

    /// Total number of allocations recorded.
    std::size_t total_allocs() const { return total_allocs_; }

    /// Total number of frees recorded.
    std::size_t total_frees() const { return total_frees_; }

    /// Peak memory usage in bytes.
    std::size_t peak_usage() const { return peak_usage_; }

    /// Current memory usage in bytes.
    std::size_t current_usage() const { return current_usage_; }

private:
    struct TrackEntry {
        void*       ptr;
        std::size_t size;
        const char* tag;
        bool        freed;
        TrackEntry* next;
    };

    TrackEntry* head_;
    std::size_t total_allocs_;
    std::size_t total_frees_;
    std::size_t current_usage_;
    std::size_t peak_usage_;
};

} // namespace mempool
