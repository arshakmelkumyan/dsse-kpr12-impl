cmake_minimum_required(VERSION 3.16)

project(DynamicSSEKPR12Capstone LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)

add_library(sse_core
        src/Crypto.cpp
        src/Index.cpp
)

target_include_directories(sse_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(sse_core PUBLIC
        OpenSSL::SSL
        OpenSSL::Crypto
)

add_executable(sse_main
        src/main.cpp
)

target_link_libraries(sse_main PRIVATE sse_core)

add_executable(basic_demo
        examples/basic_demo.cpp
)

target_link_libraries(basic_demo PRIVATE sse_core)