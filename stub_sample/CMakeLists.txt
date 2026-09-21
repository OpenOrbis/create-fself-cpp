project(stub_sample)

set(STUB_TOOL_GEN_DIR /media/data/Other/Development/PS4/stool/stubtool/bin/Debug/net10.0/orbis455)
set(STUB_TOOL_HEADER_DIR /media/data/Other/Development/PS4/stool/stubtool/bin/gen)

include_directories(${STUB_TOOL_GEN_DIR} ${STUB_TOOL_HEADER_DIR})

# SLOP: stool now links each library's stubs into a real ET_DYN shared object
# (<library>_stub.so, one per exported library, nested under its module's own output directory)
# instead of archiving relocatable .o's into a static <module>_stub.a - so these are linked as
# real dynamic dependencies by full path rather than via link_directories/link_libraries against
# an archive name. This is what makes the standard linker emit real call/plt and GOT-indirect
# object references on its own, instead of create-fself-cpp2 having to reverse it after the fact.
link_libraries(
    ${STUB_TOOL_GEN_DIR}/libkernel/libkernel_stub.so
    ${STUB_TOOL_GEN_DIR}/libc/libc_stub.so
    ${STUB_TOOL_GEN_DIR}/libScePad/libScePad_stub.so
)

set(CMAKE_C_STANDARD_LIBRARIES "")
set(CMAKE_CXX_STANDARD_LIBRARIES "")

add_executable(stub_sample main.cpp object_test.c)

target_link_options(stub_sample PRIVATE -nodefaultlibs -nostdlib)

# SLOP: exports one function/object for PRX export-support testing (IMPLEMENT_PRX.md work item D).
add_library(stub_sample_prx SHARED prx_export_test.c)
target_link_libraries(stub_sample_prx ${STUB_TOOL_GEN_DIR}/libkernel/libkernel_stub.so)
target_link_options(stub_sample_prx PRIVATE -nodefaultlibs -nostdlib)