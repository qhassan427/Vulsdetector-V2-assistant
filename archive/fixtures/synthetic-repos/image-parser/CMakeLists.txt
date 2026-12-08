cmake_minimum_required(VERSION 3.15)
project(image-parser VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include_directories(${CMAKE_SOURCE_DIR}/include)

add_executable(image-parser
    src/main.cpp
    src/image_loader.cpp
    src/bmp_decoder.cpp
    src/pixel_ops.cpp
    src/export.cpp
)

target_include_directories(image-parser PRIVATE ${CMAKE_SOURCE_DIR}/include)
