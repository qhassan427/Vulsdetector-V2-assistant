cmake_minimum_required(VERSION 3.16)
project(vulsdetector_supervisor_demo LANGUAGES C CXX)

add_library(supervisor_demo OBJECT
    src/01_buffer_overflow.c
    src/02_format_string.c
    src/03_use_after_free.cpp
    src/04_double_free.c
    src/05_null_dereference.cpp
)

set_target_properties(supervisor_demo PROPERTIES
    C_STANDARD 11
    CXX_STANDARD 17
)
