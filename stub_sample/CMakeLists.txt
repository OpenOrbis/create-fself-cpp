project(stub_sample)

set(STUB_TOOL_GEN_DIR /media/data/Other/Development/PS4/stool/stubtool/bin/Debug/net10.0/orbis455)
set(STUB_TOOL_HEADER_DIR /media/data/Other/Development/PS4/stool/stubtool/bin/gen)

include_directories(${STUB_TOOL_GEN_DIR} ${STUB_TOOL_HEADER_DIR})
link_directories(${STUB_TOOL_GEN_DIR})

link_libraries(libkernel_stub.a libc_stub.a libScePad_stub.a)

set(CMAKE_C_STANDARD_LIBRARIES "")
set(CMAKE_CXX_STANDARD_LIBRARIES "")

add_executable(stub_sample main.cpp object_test.c)

target_link_options(stub_sample PRIVATE -nodefaultlibs -nostdlib)