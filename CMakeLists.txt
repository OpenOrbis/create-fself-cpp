cmake_minimum_required(VERSION 4.1)
project(create_fself_cpp)

set(CMAKE_CXX_STANDARD 26)

include_directories(${PROJECT_SOURCE_DIR}/deps)

add_compile_definitions($<$<CONFIG:Debug>:DEBUG=1>)

#add_compile_options(-fsanitize=address)
#add_link_options(-fsanitize=address)

set(OPENSSL_USE_STATIC_LIBS TRUE)
find_package(OpenSSL REQUIRED)

add_executable(create_fself_cpp main.cpp
        ElfInfo.cpp
        ElfInfo.h
        ModuleLibraryMapping.h)

target_link_libraries(create_fself_cpp OpenSSL::Crypto)