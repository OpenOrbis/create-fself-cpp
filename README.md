# create_fself_cpp

Converts an ELF linked against stub libraries into a PS4 OELF (EBOOT or PRX), ready for fSELF
signing.

```
create_fself_cpp -i <input elf> -o <output oelf> -l <stub .so directory> -t eboot|prx [-p <project name>] [-r <overrides.json>]
create_fself_cpp --check-layout -i <elf or oelf> [-t eboot|prx]
```

`--check-layout` only checks a file's segment layout and exits (code 1 if anything is reported). A
finished OELF is checked against the PS4 layout; an input ELF is checked for what the conversion
needs (see below).

## Building input ELFs for the PS4

The PS4 loader expects at most three loadable regions, in this order: `R E` (code and read-only
data), `PT_SCE_RELRO` (GOT and other relocated read-only data, optional) and `RW` (data and bss),
all aligned to 16 KiB. A default link doesn't produce that layout, so build your input like this.

### Compile with the PS4 triple

```
clang --target=x86_64-scei-ps4 -c ...
```

This gives FreeBSD OS/ABI, `.ctors`-style constructors and the PS4 CPU (`btver2`), as real PS4
binaries have. It also makes symbols **hidden by default**: anything a PRX exports must be marked
`__declspec(dllexport)`:

```c
__declspec(dllexport) int myExportedFunction(int a, int b);
```

### Link with ld.lld and the provided linker script

Only lld is supported. Don't link through `clang --target=x86_64-scei-ps4`: its PS4 driver always
invokes Sony's `orbis-ld` and ignores `-fuse-ld=lld`. Call `ld.lld` directly:

```
# EBOOT
ld.lld -pie -z max-page-size=0x4000 -z now --eh-frame-hdr \
       --dynamic-linker=/libexec/ld-elf.so.1 -T ps4_eboot.ld <objects> <stub .so files> -o eboot.elf

# PRX
ld.lld -shared -z max-page-size=0x4000 -z now --eh-frame-hdr \
       -T ps4_prx.ld <objects> <stub .so files> -o module.prx.elf
```

The scripts (`ps4_eboot.ld`, `ps4_prx.ld`, in this directory) declare the program headers and
place every section as real PS4 binaries do. They also leave space that `create_fself_cpp` needs
to add its own segments and `DT_SCE_*` entries without moving anything.

What the extra flags are for:
- `-z max-page-size=0x4000`: keeps each segment's file offset in step with its 16 KiB-aligned
  address.
- `-z now`: resolve imports at load time, which puts `.got.plt` in RELRO.
- `--eh-frame-hdr`: emits `.eh_frame_hdr` for `GNU_EH_FRAME`.

### Define the process/module param

The loader reads a param struct from the `RW` segment: `.sce_process_param` for an EBOOT,
`.sce_module_param` for a PRX. The linker scripts place it at the start of `RW`. If your input
doesn't define one, `create_fself_cpp` synthesizes a default, but that default ends up outside
any loaded segment.

```c
// EBOOT
typedef struct {
    unsigned long long Size;
    unsigned int Magic;
    unsigned int EntryCount;
    unsigned long long SdkVersion;
    void* Pointers[7];
} ProcessParam;

__attribute__((section(".sce_process_param"), used))
ProcessParam g_ProcessParam = { .Size = sizeof(ProcessParam), .Magic = 0x4942524F /* "ORBI" */, .SdkVersion = 0x05508001 };
```

```c
// PRX
typedef struct {
    unsigned long long Size;
    unsigned long long Magic;
    unsigned long long SdkVersion;
} ModuleParam;

__attribute__((section(".sce_module_param"), used))
ModuleParam g_ModuleParam = { .Size = sizeof(ModuleParam), .Magic = 0x4942524F /* "ORBI" */, .SdkVersion = 0x05508001 };
```

The variable must be writable (not `const`) so it lands in `RW`.

### Link a crt with `_init` and `_fini`

Every PS4 ELF has `DT_INIT`/`DT_FINI`. lld emits them when the link defines `_init` and `_fini`
(normally in the crt's `.init`/`.fini` sections, which the linker scripts place in the `R E`
segment). `create_fself_cpp` warns if they're missing.

### Example

`stub_sample/` builds both an EBOOT and a PRX this way (configure with `-DBUILD_SAMPLE=ON`). It
also builds `*_legacy` variants with a default host link, which `create_fself_cpp` accepts but
which won't load on a PS4.
