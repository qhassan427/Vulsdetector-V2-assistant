#include "pool_allocator.h"
#include "slab_cache.h"
#include "arena.h"
#include "gc_collector.h"
#include "diagnostics.h"

#include <cstdio>
#include <cstring>
#include <cstdint>

struct Particle {
    float x, y, z;
    float vx, vy, vz;
    uint32_t id;
    uint32_t flags;
};

struct SceneNode {
    uint64_t entity_id;
    float    transform[16];
    uint32_t child_count;
    uint32_t padding;
};

int main()
{
    std::printf("=== mempool Demo Application ===\n\n");

    mempool::Diagnostics diag;

    // ---- PoolAllocator Demo ----
    std::printf("[1] PoolAllocator — Fixed-size block allocator\n");
    {
        mempool::PoolAllocator pool(sizeof(Particle), 256);
        std::printf("    Block size: %zu, Capacity: %zu\n",
                    pool.block_size(), pool.capacity());

        void* blocks[64];
        for (int i = 0; i < 64; ++i) {
            blocks[i] = pool.allocate();
            diag.record_alloc(blocks[i], sizeof(Particle), "particle");
            auto* p = static_cast<Particle*>(blocks[i]);
            p->x = static_cast<float>(i);
            p->y = static_cast<float>(i) * 0.5f;
            p->z = 0.0f;
            p->id = static_cast<uint32_t>(i);
        }
        std::printf("    Allocated 64 particles, available: %zu\n", pool.available());

        for (int i = 0; i < 64; ++i) {
            pool.free(blocks[i]);
            diag.record_free(blocks[i]);
        }
        std::printf("    Freed all, available: %zu\n\n", pool.available());
    }

    // ---- SlabCache Demo ----
    std::printf("[2] SlabCache — Object caching allocator\n");
    {
        mempool::SlabCache cache(
            sizeof(SceneNode), alignof(SceneNode), 32,
            [](void* p) {
                std::memset(p, 0, sizeof(SceneNode));
            },
            [](void* p) {
                auto* node = static_cast<SceneNode*>(p);
                node->entity_id = 0xDEAD;
            }
        );

        void* nodes[16];
        for (int i = 0; i < 16; ++i) {
            nodes[i] = cache.slab_alloc();
            diag.record_alloc(nodes[i], sizeof(SceneNode), "scene_node");
            auto* sn = static_cast<SceneNode*>(nodes[i]);
            sn->entity_id = static_cast<uint64_t>(100 + i);
            sn->child_count = static_cast<uint32_t>(i % 4);
        }
        std::printf("    Active objects: %zu, Total slots: %zu\n",
                    cache.active_count(), cache.total_slots());

        for (int i = 0; i < 16; ++i) {
            cache.slab_free(nodes[i]);
            diag.record_free(nodes[i]);
        }
        std::printf("    After free — active: %zu\n\n", cache.active_count());
    }

    // ---- Arena Demo ----
    std::printf("[3] Arena — Bump allocator\n");
    {
        mempool::Arena arena(4096);

        int* arr = static_cast<int*>(arena.allocate(sizeof(int) * 10, alignof(int)));
        diag.record_alloc(arr, sizeof(int) * 10, "int_array");
        for (int i = 0; i < 10; ++i) arr[i] = i * i;

        double* dbuf = static_cast<double*>(arena.allocate(sizeof(double) * 8, alignof(double)));
        diag.record_alloc(dbuf, sizeof(double) * 8, "double_buf");
        for (int i = 0; i < 8; ++i) dbuf[i] = static_cast<double>(i) * 3.14;

        char* str = static_cast<char*>(arena.allocate(128, 1));
        diag.record_alloc(str, 128, "string_buf");
        std::snprintf(str, 128, "Hello from arena allocator!");

        std::printf("    Used: %zu / %zu bytes\n", arena.used(), arena.capacity());
        std::printf("    String: \"%s\"\n\n", str);

        arena.reset();
        std::printf("    After reset — used: %zu\n\n", arena.used());
    }

    // ---- GCCollector Demo ----
    std::printf("[4] GCCollector — Mark-and-sweep GC\n");
    {
        mempool::GCCollector gc(64, 128);

        void* objs[20];
        for (int i = 0; i < 20; ++i) {
            objs[i] = gc.gc_alloc();
            diag.record_alloc(objs[i], 64, "gc_object");
            std::memset(objs[i], static_cast<int>(i), 64);
        }
        std::printf("    Allocated 20 objects, live: %zu\n", gc.live_count());

        // Only keep roots for the first 5 objects
        for (int i = 0; i < 5; ++i) {
            gc.add_root(objs[i]);
        }

        std::size_t reclaimed = gc.collect();
        std::printf("    After GC: reclaimed %zu, live: %zu\n\n", reclaimed, gc.live_count());
    }

    // ---- Diagnostics Dump ----
    std::printf("[5] Diagnostics Summary\n");
    diag.dump_stats();

    std::printf("\nDone.\n");
    return 0;
}
