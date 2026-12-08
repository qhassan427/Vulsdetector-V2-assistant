cmake_minimum_required(VERSION 3.15)
project(network-chat VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Source files
set(SOURCES
    src/main.cpp
    src/server.cpp
    src/client_handler.cpp
    src/message_parser.cpp
    src/command_executor.cpp
    src/user_db.cpp
)

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)

# Create executable
add_executable(netchat ${SOURCES})

# Link Winsock2 on Windows
if(WIN32)
    target_link_libraries(netchat ws2_32)
endif()

# Compiler warnings (intentionally relaxed for demonstration)
if(MSVC)
    target_compile_options(netchat PRIVATE /W3)
else()
    target_compile_options(netchat PRIVATE -Wall -Wno-format-security -Wno-deprecated-declarations)
endif()
