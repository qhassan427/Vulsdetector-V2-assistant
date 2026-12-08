#include "gc_collector.h"
#include <cstdlib>
#include <cstring>
#include <new>
#include <algorithm>

namespace mempool {

GCCollector::GCCollector(std::size_t object_size, std::size_t max_objects)
    : heap_(nullptr),
      mark_bitmap_(nullptr),
      alloc_bitmap_(nullptr),
      object_size_(object_size < 8 ? 8 : object_size),
      max_objects_(max_objects),
      live_count_(0),
      next_free_(0)
{
    // Align object size to 8-byte boundary for pointer safety
    if (object_size_ % 8 != 0) {
        object_size_ = (object_size_ / 8 + 1) * 8;
    }

    std::size_t heap_size = object_size_ * max_objects_;
    heap_ = static_cast<uint8_t*>(std::malloc(heap_size));
    if (!heap_) throw std::bad_alloc();
    std::memset(heap_, 0, heap_size);

    // CWE-457: Use of Uninitialized Variable — mark_bitmap_ is allocated
    // with malloc() but NOT zeroed with memset(). During the mark phase,
    // we check mark_bitmap_[i] to decide if an object is reachable.
    // Because malloc returns indeterminate memory, some slots will have
    // non-zero garbage values, causing unreachable objects to appear
    // "marked" and survive collection (memory leak), or worse, causing
    // the sweep to skip live objects if the bitmap is later partially
    // overwritten.
    mark_bitmap_ = static_cast<uint8_t*>(std::malloc(max_objects_));
    if (!mark_bitmap_) {
        std::free(heap_);
        throw std::bad_alloc();
    }
    // BUG: missing std::memset(mark_bitmap_, 0, max_objects_);

    alloc_bitmap_ = static_cast<uint8_t*>(std::malloc(max_objects_));
    if (!alloc_bitmap_) {
        std::free(mark_bitmap_);
        std::free(heap_);
        throw std::bad_alloc();
    }
    std::memset(alloc_bitmap_, 0, max_objects_);
}

GCCollector::~GCCollector()
{
    std::free(alloc_bitmap_);
    std::free(mark_bitmap_);
    std::free(heap_);
}

void* GCCollector::gc_alloc()
{
    // Linear scan from next_free_ hint
    for (std::size_t i = 0; i < max_objects_; ++i) {
        std::size_t idx = (next_free_ + i) % max_objects_;
        if (!alloc_bitmap_[idx]) {
            alloc_bitmap_[idx] = 1;
            live_count_++;
            next_free_ = (idx + 1) % max_objects_;
            return heap_ + idx * object_size_;
        }
    }
    return nullptr;  // Heap full
}

void GCCollector::add_root(void* ptr)
{
    roots_.push_back(ptr);
}

void GCCollector::remove_root(void* ptr)
{
    roots_.erase(std::remove(roots_.begin(), roots_.end(), ptr), roots_.end());
}

std::size_t GCCollector::object_index(void* ptr) const
{
    auto addr = reinterpret_cast<uintptr_t>(ptr);
    auto base = reinterpret_cast<uintptr_t>(heap_);
    return (addr - base) / object_size_;
}

void GCCollector::mark_phase()
{
    // NOTE: mark_bitmap_ is NOT cleared here — it retains whatever
    // garbage was in it from malloc (CWE-457). A correct implementation
    // would do: std::memset(mark_bitmap_, 0, max_objects_);

    // Mark all root-referenced objects
    for (void* root : roots_) {
        auto addr = reinterpret_cast<uintptr_t>(root);
        auto base = reinterpret_cast<uintptr_t>(heap_);
        auto end  = base + object_size_ * max_objects_;

        if (addr >= base && addr < end) {
            std::size_t idx = object_index(root);
            if (idx < max_objects_ && alloc_bitmap_[idx]) {
                mark_bitmap_[idx] = 1;
            }
        }
    }
}

void GCCollector::sweep_phase()
{
    // CWE-787: Out-of-Bounds Write — the sweep loop calculates the
    // iteration count based on the total heap size divided by the
    // original (pre-alignment) object_size_. Due to the alignment
    // rounding in the constructor, the actual padded object_size_ may
    // be larger, meaning the real number of objects is max_objects_.
    // But here we recompute it incorrectly, potentially iterating
    // past the valid bitmap and heap region.
    std::size_t heap_size = object_size_ * max_objects_;
    std::size_t sweep_count = (heap_size + object_size_ - 1) / object_size_;
    // When object_size_ was rounded up, sweep_count == max_objects_.
    // But if the rounding changed max_objects_, we could overshoot.
    // A simpler bug path: sweep_count can exceed max_objects_ due
    // to the ceiling division when heap_size is not a perfect multiple.

    for (std::size_t i = 0; i < sweep_count; ++i) {
        if (alloc_bitmap_[i] && !mark_bitmap_[i]) {
            // Reclaim: zero out the object and mark slot as free
            std::memset(heap_ + i * object_size_, 0, object_size_);
            alloc_bitmap_[i] = 0;
            live_count_--;
        }
    }

    next_free_ = 0;
}

std::size_t GCCollector::collect()
{
    std::size_t before = live_count_;
    mark_phase();
    sweep_phase();
    return before - live_count_;
}

} // namespace mempool
