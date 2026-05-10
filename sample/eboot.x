/*
    There are a few oddities that need to be handled

    red_prig — 2/8/26, 11:47 AM
    PS4 strictly checks and allows only one instance of each segment:
    LOAD      X_R
    SCE_RELRO __R
    LOAD      _WR
*/

OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)

PHDRS {
    /* LOAD X_R */
    ph_text     PT_LOAD     FLAGS(0x5);

    /* SCE_RELRO __R */
    ph_rodata   PT_LOAD     FLAGS (0x4);

    /* LOAD _WR */
    ph_data     PT_LOAD     FLAGS (0x6);

    ph_dyn      PT_DYNAMIC  FLAGS (0x6);

    ph_tls      PT_TLS      FLAGS(0x4); /* R only, TLS segment */
}

SECTIONS {
    PROVIDE_HIDDEN(__image_start = .);

    /* --- R+X -------------------------------------------------- */

    .text : ALIGN(CONSTANT(MAXPAGESIZE)) {
        PROVIDE_HIDDEN(__text_start = .);
        *(.text .text.*)
        PROVIDE_HIDDEN(__text_end = .);
    } : ph_text

    /* --- R only ----------------------------------------------- */

    .rodata : ALIGN(CONSTANT(MAXPAGESIZE)) {
        *(.rodata .rodata.* .gnu.linkonce.r.*)
    } : ph_rodata

    .eh_frame_hdr : {
        PROVIDE_HIDDEN(__eh_frame_hdr_start = .);
        *(.eh_frame_hdr)
        PROVIDE_HIDDEN(__eh_frame_hdr_end = .);
    } : ph_rodata

    .eh_frame : {
        PROVIDE_HIDDEN(__eh_frame_start = .);
        KEEP(*(.eh_frame))
        PROVIDE_HIDDEN(__eh_frame_end = .);
    } :ph_rodata

    .gcc_except_table : {
        *(.gcc_except_table .gcc_except_table.*)
    } :ph_rodata

    .dynamic : ALIGN(CONSTANT(MAXPAGESIZE)) {
        *(.dynamic)
    } : ph_data : ph_dyn

    .got : {
        *(.got)
    } : ph_data

    /* --- R+W -------------------------------------------------- */
    
    .got.plt : {
        *(.got.plt)
    } : ph_data

    .plt : {
        *(.plt)
        *(.plt.*)
    } : ph_data

    .init_array : {
        PROVIDE_HIDDEN(__init_array_start = .);
        KEEP(*(.init_array))
        KEEP(*(.ctors))
        PROVIDE_HIDDEN(__init_array_end = .);
    } : ph_data

    .fini_array : {
        PROVIDE_HIDDEN(__fini_array_start = .);
        KEEP(*(.fini_array))
        KEEP(*(.dtors))
        PROVIDE_HIDDEN(__fini_array_end = .);
    } : ph_data

    .data : {
        *(.data)
        *(.data.*)
    } : ph_data

    .bss : {
        *(.bss)
        *(.bss.*)
        *(COMMON)
    } : ph_data

    /* --- TLS (R only, special PT_TLS segment) ------------------ */
    .tdata : {
        PROVIDE_HIDDEN(__tdata_start = .);
        *(.tdata .tdata.*)
        PROVIDE_HIDDEN(__tdata_end = .);
    } : ph_data : ph_tls

    .tbss : {
        PROVIDE_HIDDEN(__tbss_start = .);
        *(.tbss .tbss.*)
        PROVIDE_HIDDEN(__tbss_end = .);
    } : ph_data : ph_tls

    PROVIDE_HIDDEN(__image_end = .);
}

