cmake_minimum_required(VERSION 3.16)
project(mcp1_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Warnings
if(MSVC)
    add_compile_options(/W4 /permissive-)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Wconversion)
endif()

add_executable(mcp1
    src/main.cpp
    src/mcp1_validate.cpp
    src/mcp1_elevation.cpp
    src/mcp1_pipeline.cpp
)

target_include_directories(mcp1 PRIVATE include)

# Install
install(TARGETS mcp1 RUNTIME DESTINATION bin)
