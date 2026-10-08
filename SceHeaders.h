//
// Created by godiwik on 2/8/26.
//

#ifndef CREATE_FSELF_CPP_SCEHEADERS_HPP
#define CREATE_FSELF_CPP_SCEHEADERS_HPP
#include <cstdint>

// Dynamic types
enum {
    DT_SCE_FINGERPRINT      = 0x61000007,
    DT_SCE_FILENAME         = 0x61000009,
    DT_SCE_MODULE_INFO      = 0x6100000D,
    DT_SCE_NEEDED_MODULE    = 0x6100000F,
    DT_SCE_MODULE_ATTR      = 0x61000011,
    DT_SCE_EXPORT_LIB       = 0x61000013,
    DT_SCE_IMPORT_LIB       = 0x61000015,
    DT_SCE_EXPORT_LIB_ATTR  = 0x61000017,
    DT_SCE_IMPORT_LIB_ATTR  = 0x61000019,
    DT_SCE_HASH             = 0x61000025,
    DT_SCE_PLTGOT           = 0x61000027,
    DT_SCE_JMPREL           = 0x61000029,
    DT_SCE_PLTREL           = 0x6100002B,
    DT_SCE_PLTRELSZ         = 0x6100002D,
    DT_SCE_RELA             = 0x6100002F,
    DT_SCE_RELASZ           = 0x61000031,
    DT_SCE_RELAENT          = 0x61000033,
    DT_SCE_STRTAB           = 0x61000035,
    DT_SCE_STRSZ            = 0x61000037,
    DT_SCE_SYMTAB           = 0x61000039,
    DT_SCE_SYMENT           = 0x6100003B,
    DT_SCE_HASHSZ           = 0x6100003D,
    DT_SCE_SYMTABSZ         = 0x6100003F,
};

// Program header types
enum {
    PT_SCE_DYNLIBDATA       = 0x61000000,   // Dynamic Linking Data
    PT_SCE_PROC_PARAM       = 0x61000001,   // Process Parameters
    PT_SCE_MODULE_PARAM     = 0x61000002,   // Module Parameters
    PT_SCE_RELRO            = 0x61000010,    // Read-Only Reallocation Data
    PT_SCE_COMMENT          = 0x6FFFFF00,
    PT_SCE_VERSION          = 0x6FFFFF01
};


// ELF Types
// https://github.com/red-prig/fpPS4/blob/04cefd43e6fddd1ab033e7980cd356d14c964905/sys/sys_types.pas#L35
// https://github.com/toxxic407/Brew/blob/master/make_fself.py
// https://www.psdevwiki.com/ps4/SELF_-_SPRX
enum {
    // EBOOT without ASLR
    ET_SCE_EXEC         = 0xFE00,

    //
    ET_SCE_REPLAY_EXEC  = 0xFE01,

    //
    ET_SCE_RELEXEC      = 0xFE04,

    //
    ET_SCE_STUBLIB      = 0xFE0C,

    // EBOOT with ASLR
    ET_SCE_EXEC_ASLR    = 0xFE10,

    // Dynamic executable/shared library
    ET_SCE_DYNAMIC      = 0xFE18,
};

typedef struct _SceModuleInfo {
    union {
        uint64_t Value;
        struct {
            uint32_t NameOffset;
            uint8_t VersionMinor;
            uint8_t VersionMajor;
            uint16_t Id;
        };
    };

} SceModuleInfo;

typedef struct _SceLibraryInfo {
    union {
        uint64_t Value;
        struct {
            uint32_t NameOffset;
            uint16_t Version;
            uint16_t Id;
        };
    };
} SceLibraryInfo;

// packed: natural alignment would pad Alignment to a 4-byte boundary, pushing Id to
// offset 8 - outside Value's 8 bytes entirely (confirmed empirically: sizeof() was 16,
// not 8, silently dropping Id on both encode and decode).
#pragma pack(push, 1)
typedef struct _SceLibAttribute {
    union {
        uint64_t Value;
        struct {
            uint16_t Attribute;
            uint32_t Alignment;
            uint16_t Id;
        };
    };
} SceLibAttribute;
#pragma pack(pop)
static_assert(sizeof(SceLibAttribute) == 8, "SceLibAttribute must be exactly 8 bytes");

typedef struct _SceComment {
    char Magic[4]; // PATH
    uint32_t Unknown04;
    uint32_t PathLength;
    char Path[0]; // Length: PathLength
} SceComment;

typedef enum _SceProgramType : uint8_t {
    // PS4UPDATEx.PUP (decrypted) where x is a non-null unsigned integer
    PUP = 0x0,

    // NPDRM SELF/fSELF (eboot.bin, .self)
    NPDRM = 0x8,

    // .sprx, .sdll, .sexe
    PLUGIN = 0x9,

    // x64 FreeBSD kernel
    KERNEL = 0xC,

    // SMU Module (PS4's security processor)
    SECURE_MODULE = 0xE,

    // SMU Kernel (PS4's security processor)
    SECURE_KERNEL = 0xF
} SceProgramType;

// https://github.com/OpenOrbis/create-fself/blob/master/pkg/fself/Structures.go#L4
typedef struct _SceSelfHeader {
    uint32_t Magic; // Always 0x4F 0x15 0x3D 0x1D
    uint8_t Version;
    uint8_t Mode;
    uint8_t Endian;
    uint8_t Attributes;
    uint32_t KeyType;
    uint16_t HeaderSize;
    uint16_t MetaSize;
    uint64_t FileSize;
    uint16_t NumEntries;
    uint16_t Flags;
} SceSelfHeader;

// SelfEntry is the SELF entry structure, which contains metadata information. There are usually two per segment.
typedef struct _SceSelfEntry {
    uint64_t Properties;
    uint64_t Offset;
    uint64_t FileSize;
    uint64_t MemorySize;
} SceSelfEntry;

// SelfEntryInfo is similar to SelfEntry, however it contains a Data field to keep track of segment data.
// NOTE: THIS CANNOT BE SERIALIZED AS-IS
typedef struct _SceSelfEntryInfo {
    uint64_t Properties;
    uint64_t Offset;
    uint64_t FileSize;
    uint64_t MemorySize;
    std::vector<uint8_t> Data;
} SceSelfEntryInfo;

// SelfNpdrmControlBlock contains the structure for the NPDRM control blow, which includes the type and content ID
typedef struct _SceSelfNpdrmControlBlock {
    uint16_t Type;
    uint8_t Unknown02[0x0E];
    uint8_t ContentId[0x13];
    uint8_t Padding[0x0D];
} SceSelfNpdrmControlBlock;

// SelfExtendedInfo contains app-specific information about the SELF, including the paid type, app type, app/fw
// version, and the sha256 digest.
typedef struct _SceSelfExtendedInfo {
    uint64_t Paid;
    uint64_t Type;
    uint64_t AppVersion;
    uint64_t FirmwareVersion;
    uint8_t Digest[0x20];
} SceSelfExtendedInfo;

// From: https://github.com/red-prig/fpPS4/blob/04cefd43e6fddd1ab033e7980cd356d14c964905/sys/sys_types.pas#L422
typedef struct _SceModuleParam {
    uint64_t Size;
    uint64_t Magic;
    uint64_t SdkVersion;
} SceModuleParam;

// From: https://github.com/shadps4-emu/shadPS4/blob/4621b6a1f486dc1f982d525a2fcec0f68f01c30b/src/core/linker.h
typedef struct _SceKernelMemoryParameters {
    uint64_t Size;
    uint64_t* ExtendedPageTable;
    uint64_t* FlexibleMemorySize;
    uint8_t* ExtendedMemory0;
    uint64_t* ExtendedGpuPageTable;
    uint8_t* ExtendedMemory1;
    uint64_t* ExtendedCpuPageTable;
} SceKernelMemoryParameters;
static_assert(sizeof(SceKernelMemoryParameters) == 0x38, "SceKernelMemoryParameters size mismatch");

typedef struct _SceProcessParam {
    uint64_t Size;
    uint32_t Magic;
    uint32_t EntryCount;
    uint64_t SdkVersion;
    char* ProcessName;
    char* MainThreadName;
    uint32_t* MainThreadPriority;
    uint32_t* MainThreadStackSize;
    void* LibcParam;
    SceKernelMemoryParameters* KernelMemoryParam;
    void* FsParam;
    // uint32_t* ProcessPreloadEnable; // Unsure
    // uint64_t Unknown0; // Unsure?
} SceProcessParam;

#endif //CREATE_FSELF_CPP_SCEHEADERS_HPP