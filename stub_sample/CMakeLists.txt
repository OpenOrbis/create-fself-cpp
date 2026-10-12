project(stub_sample C CXX)

set(STUB_TOOL_GEN_DIR /media/data/Other/Development/PS4/stool/stubtool/bin/Debug/net10.0/orbis455)
set(STUB_TOOL_HEADER_DIR /media/data/Other/Development/PS4/stool/stubtool/bin/gen)

include_directories(${STUB_TOOL_GEN_DIR} ${STUB_TOOL_HEADER_DIR})

# stool links each exported library's stubs into a real ET_DYN shared object, so these are linked
# as dynamic dependencies by full path.
set(STUB_EBOOT_LIBS
    ${STUB_TOOL_GEN_DIR}/libkernel/libkernel_stub.so
    ${STUB_TOOL_GEN_DIR}/libc/libc_stub.so
    ${STUB_TOOL_GEN_DIR}/libScePad/libScePad_stub.so
)
set(STUB_PRX_LIBS
    ${STUB_TOOL_GEN_DIR}/libkernel/libkernel_stub.so
)

# ---------------------------------------------------------------------------------------------
# PS4 build: compiled with the PS4 triple, linked by ld.lld with ps4_eboot.ld / ps4_prx.ld.
# The clang PS4 driver always links with orbis-ld (ignoring -fuse-ld), so ld.lld is invoked
# directly instead of through add_executable/add_library.
# ---------------------------------------------------------------------------------------------
if (NOT CMAKE_C_COMPILER_ID MATCHES "Clang" OR NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "stub_sample needs clang for --target=x86_64-scei-ps4")
endif()
find_program(LD_LLD ld.lld REQUIRED)

set(PS4_TARGET_TRIPLE x86_64-scei-ps4)
set(PS4_LINK_FLAGS -z max-page-size=0x4000 -z now --eh-frame-hdr)
set(PS4_EBOOT_LINKER_SCRIPT ${create_fself_cpp_SOURCE_DIR}/ps4_eboot.ld)
set(PS4_PRX_LINKER_SCRIPT ${create_fself_cpp_SOURCE_DIR}/ps4_prx.ld)

add_library(stub_sample_objs OBJECT main.cpp object_test.c param_eboot.c)
target_compile_options(stub_sample_objs PRIVATE --target=${PS4_TARGET_TRIPLE})

add_library(stub_sample_prx_objs OBJECT prx_export_test.c param_prx.c)
target_compile_options(stub_sample_prx_objs PRIVATE --target=${PS4_TARGET_TRIPLE})

# -e main: this fixture links no crt, so there is no _start.
add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/stub_sample.elf
    COMMAND ${LD_LLD} -pie ${PS4_LINK_FLAGS} --dynamic-linker=/libexec/ld-elf.so.1 -e main
            -T ${PS4_EBOOT_LINKER_SCRIPT}
            $<TARGET_OBJECTS:stub_sample_objs> ${STUB_EBOOT_LIBS}
            -o ${CMAKE_CURRENT_BINARY_DIR}/stub_sample.elf
    DEPENDS stub_sample_objs $<TARGET_OBJECTS:stub_sample_objs> ${PS4_EBOOT_LINKER_SCRIPT} ${STUB_EBOOT_LIBS}
    COMMAND_EXPAND_LISTS
    VERBATIM
)
add_custom_target(stub_sample ALL DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/stub_sample.elf)

# Exports one function/object for PRX export-support testing (IMPLEMENT_PRX.md work item D).
add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/libstub_sample_prx.so
    COMMAND ${LD_LLD} -shared ${PS4_LINK_FLAGS}
            -T ${PS4_PRX_LINKER_SCRIPT}
            $<TARGET_OBJECTS:stub_sample_prx_objs> ${STUB_PRX_LIBS}
            -o ${CMAKE_CURRENT_BINARY_DIR}/libstub_sample_prx.so
    DEPENDS stub_sample_prx_objs $<TARGET_OBJECTS:stub_sample_prx_objs> ${PS4_PRX_LINKER_SCRIPT} ${STUB_PRX_LIBS}
    COMMAND_EXPAND_LISTS
    VERBATIM
)
add_custom_target(stub_sample_prx ALL DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/libstub_sample_prx.so)

# ---------------------------------------------------------------------------------------------
# Legacy build: host triple, default linker layout, no param section. Negative test for
# create_fself_cpp's layout warnings (PLAN_MERGE.md work item B).
# ---------------------------------------------------------------------------------------------
add_executable(stub_sample_legacy main.cpp object_test.c)
target_link_libraries(stub_sample_legacy PRIVATE ${STUB_EBOOT_LIBS})
target_link_options(stub_sample_legacy PRIVATE -nodefaultlibs -nostdlib)

add_library(stub_sample_prx_legacy SHARED prx_export_test.c)
target_link_libraries(stub_sample_prx_legacy PRIVATE ${STUB_PRX_LIBS})
target_link_options(stub_sample_prx_legacy PRIVATE -nodefaultlibs -nostdlib)
