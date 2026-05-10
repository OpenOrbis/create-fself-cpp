OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)

PHDRS {
    ph_text   PT_LOAD    FLAGS(0x5);
    ph_rodata PT_LOAD    FLAGS(0x4);
    ph_data   PT_LOAD    FLAGS(0x6);
    ph_dyn    PT_DYNAMIC FLAGS(0x6);
    ph_tls    PT_TLS     FLAGS(0x4);
}

SECTIONS {
    . = SIZEOF_HEADERS;
    PROVIDE_HIDDEN(__image_start = .);

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    .text : {
        PROVIDE_HIDDEN(__text_start = .);
        *(.text .text.*)
        *(.plt)
        *(.plt.*)
        PROVIDE_HIDDEN(__text_end = .);
    } : ph_text

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    .rodata : {
        PROVIDE_HIDDEN(__rodata_start = .);
        *(.rodata .rodata.*)
        *(.gnu.linkonce.r.*)
        PROVIDE_HIDDEN(__rodata_end = .);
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

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    .dynamic : {
        *(.dynamic)
    } : ph_data : ph_dyn

    .got : {
        *(.got)
    } : ph_data

    .got.plt : {
        *(.got.plt)
    } : ph_data

    .data : {
        PROVIDE_HIDDEN(__data_start = .);
        *(.data)
        *(.data.*)
        PROVIDE_HIDDEN(__data_end = .);
    } :ph_data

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

    .tdata : {
        PROVIDE_HIDDEN(__tdata_start = .);
        *(.tdata .tdata.*)
        PROVIDE_HIDDEN(__tdata_end = .);
    } :ph_data : ph_tls

    .tbss (NOLOAD) : {
        PROVIDE_HIDDEN(__tbss_start = .);
        *(.tbss .tbss.*)
        PROVIDE_HIDDEN(__tbss_end = .);
    } :ph_data :ph_tls

    .bss (NOLOAD) : {
        PROVIDE_HIDDEN(__bss_start = .);
        *(.bss)
        *(.bss.*)
        *(COMMON)
        PROVIDE_HIDDEN(__bss_end = .);
    } :ph_data

    PROVIDE_HIDDEN(__image_end = .);
}

