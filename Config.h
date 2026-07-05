//
// Created by godiwik on 7/5/26.
//

#ifndef CREATE_FSELF_CPP_CONFIG_H
#define CREATE_FSELF_CPP_CONFIG_H
#include <string>
#include <cstdint>

typedef struct _Config {
    // Enumeration for configuration executable type
    typedef enum _ExecutableType : uint32_t {
        None = 0,
        Eboot = 1,
        Prx = 2,
        // SecureModule = 3,
        COUNT
    } ExecutableType;

    // Input ELF file to convert to OELF
    std::string InputFilePath;

    // Output OELF file
    std::string OutputFilePath;

    // Library path containing .so files for SCE libraries
    std::string InputLibraryPath;

    // JSON override file path
    std::string OverridesFilePath;

    // Project name to set
    std::string ProjectName;

    // Type of executable we are creating
    ExecutableType Type;
} Config;

#endif //CREATE_FSELF_CPP_CONFIG_H
