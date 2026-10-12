/* PS4 layout: R E | PT_SCE_RELRO | RW, 16 KiB pages, headers not loaded. */
PHDRS
{
  text     PT_LOAD FLAGS(5);
  relro    PT_LOAD FLAGS(4);
  data     PT_LOAD FLAGS(6);
  gnurelro PT_GNU_RELRO FLAGS(4);
  param    0x61000001 FLAGS(4);
  dynamic  PT_DYNAMIC FLAGS(6);
  interp   PT_INTERP FLAGS(4);
  tls      PT_TLS FLAGS(4);
  eh       PT_GNU_EH_FRAME FLAGS(4);
}
SECTIONS
{
  . = 0;
  .interp       : { *(.interp) } :text :interp
  .dynsym       : { *(.dynsym) } :text
  .gnu.hash     : { *(.gnu.hash) } :text
  .hash         : { *(.hash) } :text
  .dynstr       : { *(.dynstr) } :text
  .rela.dyn     : { *(.rela.dyn) } :text
  .rela.plt     : { *(.rela.plt) } :text
  .init         : { KEEP(*(.init)) } :text
  .text         : { *(.text .text.*) } :text
  .fini         : { KEEP(*(.fini)) } :text
  .plt          : { *(.plt) } :text
  .rodata       : { *(.rodata .rodata.*) } :text
  .eh_frame_hdr : { *(.eh_frame_hdr) } :text :eh
  .eh_frame     : { KEEP(*(.eh_frame)) } :text

  /* >= 4 KiB unused after R E: room for create_fself_cpp's program header table. */
  . = ALIGN(. + 0x1000, 0x4000);
  .data.rel.ro  : { *(.data.rel.ro .data.rel.ro.*) } :relro :gnurelro
  .got          : { *(.got) } :relro :gnurelro
  .got.plt      : { *(.got.plt) } :relro :gnurelro
  .preinit_array : { KEEP(*(.preinit_array)) } :relro :gnurelro
  .init_array   : { KEEP(*(.init_array .init_array.*)) } :relro :gnurelro
  .fini_array   : { KEEP(*(.fini_array .fini_array.*)) } :relro :gnurelro
  /* Last in RELRO, zero-padded to the next page end: the padding is spare DT_NULL slots, so
     create_fself_cpp can add its DT_SCE_* entries in place instead of moving .dynamic into a
     new PT_LOAD. The +0x200 guarantees at least 32 slots even if the entries end on a page
     boundary. */
  .dynamic      : { *(.dynamic) . = ALIGN(. + 0x200, 0x4000); } :relro :gnurelro :dynamic

  . = ALIGN(0x4000);
  .sce_process_param : { KEEP(*(.sce_process_param)) } :data :param
  .tdata        : { *(.tdata .tdata.*) } :data :tls
  .tbss         : { *(.tbss .tbss.*) } :data :tls
  .data         : { *(.data .data.*) } :data
  .ctors        : { KEEP(*(.ctors)) } :data
  .dtors        : { KEEP(*(.dtors)) } :data
  .bss          : { *(.bss .bss.*) *(COMMON) } :data

  /DISCARD/ : { *(.note.GNU-stack) *(.note.gnu.build-id) *(.comment) }
}
