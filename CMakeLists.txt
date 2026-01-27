cmake_minimum_required(VERSION 4.1)
project(create_fself_cpp)

set(CMAKE_CXX_STANDARD 26)

include_directories(${PROJECT_SOURCE_DIR}/deps)

add_executable(create_fself_cpp main.cpp
        ElfInfo.cpp
        ElfInfo.h
        ModuleLibraryMapping.h)
