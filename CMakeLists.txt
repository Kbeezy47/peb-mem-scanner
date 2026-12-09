cmake_minimum_required(VERSION 3.20)
project(peb_mem_scanner VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "peb-mem-scanner targets Windows x64 (Win32 / Native API).")
endif()

add_executable(peb-mem-scanner
    src/main.cpp
    src/peb_inspector.cpp
    src/mem_scanner.cpp
    src/reporter.cpp
)

target_include_directories(peb-mem-scanner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_definitions(peb-mem-scanner PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)

if(MSVC)
    target_compile_options(peb-mem-scanner PRIVATE /W4 /permissive-)
else()
    target_compile_options(peb-mem-scanner PRIVATE -Wall -Wextra -Wpedantic)
    target_link_options(peb-mem-scanner PRIVATE -static-libgcc -static-libstdc++)
endif()

target_link_libraries(peb-mem-scanner PRIVATE
    psapi
    advapi32
    ntdll
)
