cmake_minimum_required(VERSION 3.25)

project(create_fself_cpp)

include(ExternalProject)
include(FetchContent)

option(BUILD_SAMPLE "Build PS4 stub sample (needs ELF toolchain)" OFF)

set(CMAKE_CXX_STANDARD 26)

include_directories(${PROJECT_SOURCE_DIR}/deps)

if (MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_compile_definitions($<$<CONFIG:Debug>:CDEBUG=1>)

#add_compile_options(-fsanitize=address)
#add_link_options(-fsanitize=address)

if (WIN32)
    set(OPENSSL_USE_STATIC_LIBS TRUE)
    set(OPENSSL_MSVC_STATIC_RT TRUE)
endif()
find_package(OpenSSL REQUIRED)

# Disable a bunch of crap we don't need from LIEF to speed up the build
set(LIEF_EXAMPLES OFF CACHE BOOL "" FORCE)
set(LIEF_PE OFF CACHE BOOL "" FORCE)
set(LIEF_COFF OFF CACHE BOOL "" FORCE)
set(LIEF_MACHO OFF CACHE BOOL "" FORCE)
set(LIEF_DEX OFF CACHE BOOL "" FORCE)
set(LIEF_ART OFF CACHE BOOL "" FORCE)
set(LIEF_OAT OFF CACHE BOOL "" FORCE)
set(LIEF_VDEX OFF CACHE BOOL "" FORCE)
set(LIEF_C_API OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
        LIEF
        GIT_REPOSITORY https://github.com/lief-project/LIEF.git
        GIT_TAG 1.0.0
        GIT_SHALLOW 1
        SOURCE_DIR ${PROJECT_SOURCE_DIR}/deps/LIEF
)
FetchContent_MakeAvailable(LIEF)

# Used to parse the -r/--overrides-path file
FetchContent_Declare(
        json
        GIT_REPOSITORY https://github.com/nlohmann/json.git
        GIT_TAG v3.11.3
        GIT_SHALLOW 1
        SOURCE_DIR ${PROJECT_SOURCE_DIR}/deps/json
)
FetchContent_MakeAvailable(json)

add_executable(create_fself_cpp
        Utils.cpp
        ElfInfo.cpp
        Layout.cpp
        main.cpp
)

target_link_libraries(create_fself_cpp OpenSSL::Crypto LIEF::LIEF nlohmann_json::nlohmann_json)

if (MSVC)
    target_compile_options(create_fself_cpp PRIVATE /bigobj /utf-8 /permissive- /Zc:__cplusplus)
    target_compile_definitions(create_fself_cpp PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
endif()

if (BUILD_SAMPLE AND NOT WIN32)
    add_subdirectory(stub_sample)
endif()