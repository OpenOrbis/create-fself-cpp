//
// Created by godiwik on 2/8/26.
//

#ifndef CREATE_FSELF_CPP_SCEHEADERS_HPP
#define CREATE_FSELF_CPP_SCEHEADERS_HPP
#include <cstdint>

#define DT_SCE_MODULE_INFO 0x6100000D
#define DT_SCE_IMPORT_LIB_ATTR 0x61000019
#define DT_SCE_IMPORT_LIB 0x61000015
#define DT_SCE_NEEDED_MODULE 0x6100000F
#define DT_SCE_MODULE_ATTR 0x61000011
#define DT_SCE_FILENAME 0x61000009
#define DT_SCE_FINGERPRINT 0x61000007

#define PT_SCE_DYNLIBDATA 0x61000000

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

typedef struct _SceComment {
    char Magic[4]; // PATH
    uint32_t Unknown04;
    uint32_t PathLength;
    char Path[0]; // Length: PathLength
} SceComment;

#endif //CREATE_FSELF_CPP_SCEHEADERS_HPP