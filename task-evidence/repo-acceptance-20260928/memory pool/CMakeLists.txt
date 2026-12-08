cmake_minimum_required(VERSION 3.14)
project(mempool VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Library sources
set(LIB_SOURCES
    src/pool_allocator.cpp
    src/slab_cache.cpp
    src/arena.cpp
    src/gc_collector.cpp
    src/diagnostics.cpp
)

# Static library
add_library(mempool_lib STATIC ${LIB_SOURCES})
target_include_directories(mempool_lib PUBLIC ${CMAKE_SOURCE_DIR}/include)

# Demo executable
add_executable(mempool_demo src/main.cpp)
target_link_libraries(mempool_demo PRIVATE mempool_lib)
