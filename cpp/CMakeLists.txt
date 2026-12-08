cmake_minimum_required(VERSION 3.16)
project(iot_hybrid_guard LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(iot_hybrid_guard
    src/main.cpp
)

target_include_directories(iot_hybrid_guard PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(iot_hybrid_guard PRIVATE /O2 /W4)
else()
    target_compile_options(iot_hybrid_guard PRIVATE -O3 -Wall -Wextra)
endif()

if(WIN32)
    target_link_libraries(iot_hybrid_guard PRIVATE psapi)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(iot_hybrid_guard PRIVATE Threads::Threads)
endif()
