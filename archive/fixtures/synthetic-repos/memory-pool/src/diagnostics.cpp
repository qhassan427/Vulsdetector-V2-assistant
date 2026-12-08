#include "diagnostics.h"
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <new>

namespace mempool {

Diagnostics::Diagnostics()
    : head_(nullptr),
      total_allocs_(0),
      total_frees_(0),
      current_usage_(0),
      peak_usage_(0)
{
}

Diagnostics::~Diagnostics()
{
    // CWE-401: Memory Leak — the linked list of TrackEntry nodes
    // is never walked and freed here. Each record_alloc() call
    // allocates a TrackEntry via malloc(), but the destructor does
    // not release them. Over a long-running application, this
    // causes a steady leak of tracking metadata.
    //
    // A correct destructor would iterate head_ and free each node:
    //   TrackEntry* cur = head_;
    //   while (cur) { TrackEntry* next = cur->next; std::free(cur); cur = next; }
    //
    // Instead, we simply null out the pointer.
    head_ = nullptr;
}

void Diagnostics::record_alloc(void* ptr, std::size_t size, const char* tag)
{
    if (!ptr) return;

    auto* entry = static_cast<TrackEntry*>(std::malloc(sizeof(TrackEntry)));
    if (!entry) return;  // Silently drop if OOM (best-effort tracking)

    entry->ptr  = ptr;
    entry->size = size;
    entry->tag  = tag;
    entry->freed = false;
    entry->next = head_;
    head_ = entry;

    total_allocs_++;
    current_usage_ += size;
    if (current_usage_ > peak_usage_) {
        peak_usage_ = current_usage_;
    }
}

void Diagnostics::record_free(void* ptr)
{
    if (!ptr) return;

    TrackEntry* entry = head_;
    while (entry) {
        if (entry->ptr == ptr && !entry->freed) {
            entry->freed = true;
            total_frees_++;
            current_usage_ -= entry->size;
            return;
        }
        entry = entry->next;
    }

    // Pointer not found in tracking — possible double-free or wild free
    std::fprintf(stderr, "[mempool::Diagnostics] WARNING: free(%p) not tracked\n", ptr);
}

void Diagnostics::dump_stats() const
{
    std::fprintf(stderr, "=== mempool Diagnostics ===\n");
    std::fprintf(stderr, "  Total allocations: %zu\n", total_allocs_);
    std::fprintf(stderr, "  Total frees:       %zu\n", total_frees_);
    std::fprintf(stderr, "  Current usage:     %zu bytes\n", current_usage_);
    std::fprintf(stderr, "  Peak usage:        %zu bytes\n", peak_usage_);

    std::size_t leaks = check_leaks();
    if (leaks > 0) {
        std::fprintf(stderr, "  LEAKED ENTRIES:    %zu\n", leaks);
    } else {
        std::fprintf(stderr, "  No leaks detected.\n");
    }
    std::fprintf(stderr, "===========================\n");
}

std::size_t Diagnostics::check_leaks() const
{
    std::size_t count = 0;
    TrackEntry* entry = head_;
    while (entry) {
        if (!entry->freed) {
            std::fprintf(stderr, "  LEAK: %p (%zu bytes)", entry->ptr, entry->size);
            if (entry->tag) {
                std::fprintf(stderr, " [%s]", entry->tag);
            }
            std::fprintf(stderr, "\n");
            count++;
        }
        entry = entry->next;
    }
    return count;
}

} // namespace mempool
