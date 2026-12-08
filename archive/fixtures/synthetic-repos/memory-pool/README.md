# mempool — High-Performance Memory Pool Allocator Library

A lightweight, header-friendly C++17 memory management library providing multiple allocation strategies for latency-sensitive and throughput-critical applications.

## Components

| Module | Description |
|---|---|
| **PoolAllocator** | Fixed-size block allocator with O(1) alloc/free via embedded free-list |
| **SlabCache** | Object-caching slab allocator inspired by the Solaris kernel slab design |
| **Arena** | Bump/arena allocator for short-lived, bulk allocations |
| **GCCollector** | Simple mark-and-sweep garbage collector for managed object graphs |
| **Diagnostics** | Runtime allocation tracking, memory usage statistics, and leak detection |

## Building

```bash
mkdir build && cd build
cmake ..
cmake --build .
```

## Usage

```cpp
#include "pool_allocator.h"
#include "arena.h"

mempool::PoolAllocator pool(64, 1024); // 1024 blocks of 64 bytes
void* p = pool.allocate();
pool.free(p);

mempool::Arena arena(4096);
int* arr = static_cast<int*>(arena.allocate(sizeof(int) * 10, alignof(int)));
```

## Architecture

```
┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│ PoolAllocator│   │  SlabCache   │   │    Arena     │
│  (fixed-size)│   │  (obj cache) │   │ (bump alloc) │
└──────┬───────┘   └──────┬───────┘   └──────┬───────┘
       │                  │                  │
       └──────────┬───────┴──────────────────┘
                  │
          ┌───────▼───────┐
          │  Diagnostics  │
          │ (leak detect) │
          └───────┬───────┘
                  │
          ┌───────▼───────┐
          │  GCCollector  │
          │ (mark+sweep)  │
          └───────────────┘
```

## License

MIT
