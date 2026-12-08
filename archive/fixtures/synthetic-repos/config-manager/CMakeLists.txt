cmake_minimum_required(VERSION 3.14)
project(config-manager VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Source files
set(SOURCES
    src/main.cpp
    src/file_reader.cpp
    src/ini_parser.cpp
    src/json_parser.cpp
    src/config_store.cpp
    src/config_validator.cpp
)

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)

# Main executable
add_executable(cfgmanager ${SOURCES})

# Compiler warnings
if(MSVC)
    target_compile_options(cfgmanager PRIVATE /W3)
else()
    target_compile_options(cfgmanager PRIVATE -Wall -Wextra)
endif()

# Install target
install(TARGETS cfgmanager DESTINATION bin)
