cmake_minimum_required(VERSION 3.10)

project(create_fself_cpp)

include(ExternalProject)
include(FetchContent)

set(BUILD_SAMPLE OFF)

set(CMAKE_CXX_STANDARD 26)

include_directories(${PROJECT_SOURCE_DIR}/deps)

add_compile_definitions($<$<CONFIG:Debug>:CDEBUG=1>)

#add_compile_options(-fsanitize=address)
#add_link_options(-fsanitize=address)

#set(OPENSSL_USE_STATIC_LIBS TRUE)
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
        main.cpp
)

target_link_libraries(create_fself_cpp OpenSSL::Crypto LIEF::LIEF nlohmann_json::nlohmann_json)

if (BUILD_SAMPLE)
        add_subdirectory(stub_sample)
endif()