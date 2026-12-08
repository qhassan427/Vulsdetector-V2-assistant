cmake_minimum_required(VERSION 3.14)
project(LogAnalyzer VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Source files
set(SOURCES
    src/main.cpp
    src/log_reader.cpp
    src/log_entry.cpp
    src/filter_engine.cpp
    src/report_generator.cpp
    src/string_utils.cpp
)

add_executable(log_analyzer ${SOURCES})

target_include_directories(log_analyzer PRIVATE ${CMAKE_SOURCE_DIR}/include)

# Platform-specific libraries
if(WIN32)
    target_link_libraries(log_analyzer PRIVATE shlwapi)
endif()

# Compiler warnings
if(MSVC)
    target_compile_options(log_analyzer PRIVATE /W3)
else()
    target_compile_options(log_analyzer PRIVATE -Wall -Wextra -pedantic)
endif()

install(TARGETS log_analyzer DESTINATION bin)
