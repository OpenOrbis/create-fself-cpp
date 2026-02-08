#include <iostream>

#include "ElfInfo.h"
#include <filesystem>
#include <format>
#include <map>
#include <random>

// OpenSSL dependency
#include <openssl/sha.h>

#include "ModuleLibraryMapping.h"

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
};

std::map<std::string, std::string> g_FunctionModuleMap;
std::map<std::string, std::vector<std::string>> g_ModuleLibraryMap;

std::vector<std::shared_ptr<ElfInfo>> LoadLibraries(const std::filesystem::path& p_Path);
std::string GenerateFingerprint();
char EncodeIndex(uint32_t p_Index);
std::string EncodeName(std::string p_Name);
std::string base64_encode(std::span<const uint8_t> in);

template <typename T>
void WriteToBuffer(std::vector<uint8_t>& p_Data, T* p_Value, const std::size_t p_ValueSize = sizeof(*p_Value)) {
    const auto s_DataSize = p_Data.size();
    p_Data.resize(s_DataSize + p_ValueSize);
    std::memcpy(p_Data.data() + s_DataSize, p_Value, p_ValueSize);
}

// TIP To <b>Run</b> code, press <shortcut actionId="Run"/> or click the <icon src="AllIcons.Actions.Execute"/> icon in the gutter.
int main(int p_ArgCount, char* p_Args[])
{
    auto s_InputFilePath = "/media/data/Users/godiwik/Downloads/samples-elf-llvm-18/samples/graphics/graphics/x64/Debug/graphics.elf";
    auto s_OutputFilePath = "output.elf";
    auto s_LibraryPath = "/media/data/Other/Development/PS4/stool/stubtool/bin/Debug/net8.0/orbis455";
    auto s_OverridesPath = "";

    // Load all of our shared libraries
    auto s_SharedObjectFiles= LoadLibraries(std::filesystem::path(s_LibraryPath));
    if (s_SharedObjectFiles.empty()) {
        std::cerr << "WARN: The path '" << s_LibraryPath << "' contains no libraries." << std::endl;
    }
    else {
        for (auto& s_SharedLibraryInfo : s_SharedObjectFiles) {
            auto s_ModuleName = s_SharedLibraryInfo->GetModuleName();
            if (s_ModuleName.empty())
                continue;

            auto s_LibraryName = s_SharedLibraryInfo->GetLibraryName();
            if (s_LibraryName.empty())
                continue;

            // Check to see if the module name already exists
            if (g_ModuleLibraryMap.contains(s_ModuleName)) {
                // Get the list of libraries
                auto& s_Libraries = g_ModuleLibraryMap[s_ModuleName];

                // Check to see if this library is already in this module list
                if (std::ranges::find(s_Libraries, s_LibraryName) != s_Libraries.end())
                    continue;

                // Add to our library list
                s_Libraries.emplace_back(s_LibraryName);
            }
            else {
                // Add a new entry for the module name with the list of this current library
                g_ModuleLibraryMap[s_ModuleName] = { s_LibraryName };
            }
        }
    }

#if defined(DEBUG)
    for (auto& s_ElfInfo : s_SharedObjectFiles) {
        std::cout << s_ElfInfo->GetModuleName() << ":" << s_ElfInfo->GetLibraryName() << std::endl;
    }
#endif

    ElfInfo s_InputElfInfo(s_InputFilePath);
    auto& s_InputElf = s_InputElfInfo.GetElfFile();

    auto s_NeededLibraries = s_InputElfInfo.GetNeededLibraries(); // Gets the list of the library minus the .so extension
    std::vector<std::string> s_FilteredNeededLibraries;

    // Since we only have library names, we have to figure out which modules they are in

    // Restrict our search list
    std::vector<std::shared_ptr<ElfInfo>> s_FilteredSharedLibraries;
    for (const auto& s_SharedObjectInfo : s_SharedObjectFiles) {
        // Get the module name
        const auto s_ModuleName = s_SharedObjectInfo->GetModuleName();
        if (s_ModuleName.empty()) {
            std::cerr << "[ERROR] shared object file: (" << s_SharedObjectInfo->GetFileLocation() << ") does not have a module name." << std::endl;
            continue;
        }

        if (std::ranges::find(s_NeededLibraries, s_ModuleName) != s_NeededLibraries.end())
            s_FilteredSharedLibraries.emplace_back(s_SharedObjectInfo);
    }

    // Create some lambdas for use later
    auto name_and_module_match = [](const std::shared_ptr<ModuleLibraryMapping> &p_Mapping, const std::string &p_SymbolName, const std::string &p_ModuleName) {
        return p_Mapping->GetModule() == p_ModuleName && p_Mapping->GetName() == p_SymbolName;
    };

    // Create a new library mapping
    std::vector<std::shared_ptr<ModuleLibraryMapping>> s_ModuleLibraryMappings;

    // Iterate all functions that are in the input elf
    auto s_InputElfFunctions = s_InputElfInfo.GetFunctions();

    // For each of our functions names in the input elf
    for (auto& s_ImportSymbol : s_InputElfFunctions) {
        // Iterate through each of our filtered shared libraries (.so)
        for (auto& s_SharedElfInfo : s_FilteredSharedLibraries) {

            // Get the functions in the shared library
            auto s_SharedObjectFunctionSymbols = s_SharedElfInfo->GetFunctions();

            // Iterate through all functions in the shared library
            for (auto& s_SharedObjectSymbol : s_SharedObjectFunctionSymbols) {

                // Check to see if the imported function exists in this shared library
                if (s_ImportSymbol != s_SharedObjectSymbol)
                    continue;

                std::cout << std::format("[=] found {} in Module: ({}) Library ({}).", s_ImportSymbol, s_SharedElfInfo->GetModuleName(), s_SharedElfInfo->GetLibraryName()) << std::endl;

                // Attempt to get a mapping (if it exists)
                auto s_MappingIt = std::ranges::find_if(s_ModuleLibraryMappings, [&](const std::shared_ptr<ModuleLibraryMapping> &p_Mapping) {
                    return p_Mapping->GetModule() == s_SharedElfInfo->GetModuleName() && p_Mapping->GetName() == s_SharedObjectSymbol;
                });

                // If no mapping exists, create a new one
                if (s_MappingIt == s_ModuleLibraryMappings.end()) {

                    // Create the new mapping
                    auto s_Mapping = std::make_shared<ModuleLibraryMapping>(s_ImportSymbol, s_SharedElfInfo->GetModuleName());

                    // Add this shared library to the list of options
                    s_Mapping->GetLibraries().emplace_back(s_SharedElfInfo);

                    // Add the mapping to our tracked mappings
                    s_ModuleLibraryMappings.emplace_back(std::move(s_Mapping));
                } else {
                    auto s_Mapping = *s_MappingIt;

                    // If the mapping exists, just add this to the library
                    s_Mapping->GetLibraries().emplace_back(s_SharedElfInfo);
                }
            }


            // For data/objects, we do the same thing
            auto s_SharedObjectObjectSymbols = s_SharedElfInfo->GetObjects();

            for (const auto& s_SharedObjectSymbol : s_SharedObjectObjectSymbols) {
                // Skip anything that isn't the symbol we are looking for
                if (s_ImportSymbol != s_SharedObjectSymbol)
                    continue;

                std::cout << std::format("[=] found ({}) in Module ({}) Library ({})", s_ImportSymbol, s_SharedElfInfo->GetModuleName(), s_SharedElfInfo->GetLibraryName()) << std::endl;

                // Attempt to get a mapping (if it exists)
                auto s_MappingIt = std::ranges::find_if(s_ModuleLibraryMappings, [&](const std::shared_ptr<ModuleLibraryMapping> &p_Mapping) {
                    return p_Mapping->GetModule() == s_SharedElfInfo->GetModuleName() && p_Mapping->GetName() == s_SharedObjectSymbol;
                });

                // If no mapping exists, create a new one
                if (s_MappingIt == s_ModuleLibraryMappings.end()) {

                    // Create the new mapping
                    auto s_Mapping = std::make_shared<ModuleLibraryMapping>(s_ImportSymbol, s_SharedElfInfo->GetModuleName());

                    // Add this shared library to the list of options
                    s_Mapping->GetLibraries().emplace_back(s_SharedElfInfo);

                    // Add the mapping to our tracked mappings
                    s_ModuleLibraryMappings.emplace_back(std::move(s_Mapping));
                } else {
                    auto s_Mapping = *s_MappingIt;

                    // If the mapping exists, just add this to the library
                    s_Mapping->GetLibraries().emplace_back(s_SharedElfInfo);
                }
            }
        }
    }

    // Before we start generating, we want to do some basic sanity checks
    std::shared_ptr<ModuleLibraryMapping> s_FoundLibKernel;
    std::vector<std::string> s_FoundLibKernels;
    auto s_LibKernelCount = 0;
    for (const auto& s_Mapping : s_ModuleLibraryMappings) {
        auto s_ModuleName = s_Mapping->GetModule();

        std::transform(s_ModuleName.begin(), s_ModuleName.end(), s_ModuleName.begin(), [](unsigned char c) {
            return std::tolower(c);
        });

        // Check to see if this specific libkernel string was found before
        if (std::ranges::find(s_FoundLibKernels, s_ModuleName) != s_FoundLibKernels.end())
            continue;

        if (s_ModuleName.starts_with("libkernel"))
            s_LibKernelCount++;

        s_FoundLibKernels.emplace_back(s_ModuleName);
        s_FoundLibKernel = s_Mapping;
    }

    if (s_LibKernelCount > 1) {
        std::cerr << "[ERROR] you cannot link 2 kinds of libkernel into the same project." << std::endl;
        return 0;
    }

    // Check to see if any libkernel was found
    if (s_FoundLibKernel == nullptr) {
        std::cerr << "[WARN]: no libkernel was found." << std::endl;
    }

    // This is cooked, but this is discrete ordering of libkernel*, and libc.
    std::shared_ptr<ModuleLibraryMapping> s_FoundLibc;
    auto s_LibCIt = std::ranges::find_if(s_ModuleLibraryMappings, [&](std::shared_ptr<ModuleLibraryMapping> p_Mapping) {
        auto s_ModuleName = p_Mapping->GetModule();

        // TODO: Ensure this captures all of the libc variants
        return s_ModuleName == "libc";
    });

    if (s_LibCIt == s_ModuleLibraryMappings.end()) {
        std::cerr << "[WARN]: no libc was found." << std::endl;
    } else {
        s_FoundLibc = *s_LibCIt;
    }

    std::vector<std::shared_ptr<ModuleLibraryMapping>> s_RemainingLibraries;

    for (auto& s_Mapping : s_ModuleLibraryMappings) {
        // Skip if it's the found libkernel, or libc
        if ((s_FoundLibc != nullptr && s_Mapping == s_FoundLibc) || (s_FoundLibKernel != nullptr && s_Mapping == s_FoundLibKernel))
            continue;

        s_RemainingLibraries.push_back(s_Mapping);
    }

    std::vector<std::shared_ptr<ModuleLibraryMapping>> s_SortedLibraryMappings;
    // Insert libkernel first, then libc second
    if (s_FoundLibc != nullptr)
        s_SortedLibraryMappings.insert(s_SortedLibraryMappings.begin(), s_FoundLibc);

    if (s_FoundLibKernel != nullptr)
        s_SortedLibraryMappings.insert(s_SortedLibraryMappings.begin(), s_FoundLibKernel);

    // Add all remaining libraries
    for (auto& s_Mapping : s_RemainingLibraries)
        s_SortedLibraryMappings.emplace_back(s_Mapping);

    std::vector<std::string> s_ModuleOrder;
    for (auto& s_Mapping : s_SortedLibraryMappings) {
        auto s_ModuleName = s_Mapping->GetModule();

        if (std::ranges::contains(s_ModuleOrder, s_ModuleName))
            continue;

        s_ModuleOrder.emplace_back(s_ModuleName);
    }

    // GenerateDynamicLibraryTable(ref s_InputElf, s_ModuleOrder, s_SortedLibraryMappings, []);

    // Hold the final data
    std::vector<uint8_t> s_FinalData;

    // Generate a new fingerprint
    auto s_Fingerprint = GenerateFingerprint();

    // Add the fingerprint to our final dynamic library data
    WriteToBuffer(s_FinalData, s_Fingerprint.data(), s_FinalData.size());
    s_FinalData.push_back(0);

    // Hold module list data (each module name + .prx)
    std::vector<uint8_t> s_ModuleListData;
    std::map<std::string, uint64_t> s_ModuleListOffsets; // ModuleName, Offset

    // Hold library list data (library name, no extension)
    std::vector<uint8_t> s_LibraryListData;
    std::map<std::string, uint64_t> s_LibraryListOffsets;

    // Hold NID data <nid>#<library id>#<module id>
    std::vector<uint8_t> s_ImportIdData;

    // List of libraries in order
    std::vector<std::string> s_ParsedLibraryOrder;

    // Track the DT_SCE_IMPORT_LIB and DT_SCE_IMPORT_LIB_ATTR's
    std::vector<ELFIO::Elf64_Dyn> s_SceImportEntries;

    // Track the DT_SCE_NEEDED_MODULE
    std::vector<ELFIO::Elf64_Dyn> s_SceNeededModules;

    // Save the start of the module list
    auto s_ModuleListStartOffset = s_FinalData.size();

    // Iterate each of the modules and create the table
    for (auto& s_ModuleNameWithoutExtension : s_ModuleOrder) {
        auto s_ModuleNameWithExtension = s_ModuleNameWithoutExtension + ".prx";

        // Track this for later for our DT_SCE_IMPORT_LIB
        s_ModuleListOffsets.insert_or_assign(s_ModuleNameWithoutExtension, s_ModuleListData.size());

        // Add the data to our range
        WriteToBuffer(s_ModuleListData, s_ModuleNameWithExtension.data(), s_ModuleNameWithExtension.size());

        // Add null terminator in between entries
        s_ModuleListData.push_back(0);

        // For each library in this module we will do the same thing
        for (auto& s_Mapping : s_SortedLibraryMappings) {
            // Get the current module name
            const auto s_ModuleName = s_Mapping->GetModule();

            // Skip anything that isn't this module name
            if (s_ModuleName != s_ModuleNameWithoutExtension)
                continue;

            // Iterate each library
            for (const auto& s_Library : s_Mapping->GetLibraries()) {
                // Get the library name
                const auto s_LibraryName = s_Library->GetLibraryName();

                // Check if this library has already been added
                if (std::ranges::find(s_ParsedLibraryOrder, s_LibraryName) != s_ParsedLibraryOrder.end())
                    continue;

                // Add our library order for index later
                s_ParsedLibraryOrder.emplace_back(s_LibraryName);

                // Add the library string table
                s_LibraryListOffsets.insert_or_assign(s_LibraryName, s_LibraryListData.size());

                WriteToBuffer(s_LibraryListData, s_LibraryName.data(), s_LibraryName.size());
                s_LibraryListData.push_back(0);
            }
        }
    }

    // Add the module list data
    WriteToBuffer(s_FinalData, s_ModuleListData.data(), s_ModuleListData.size());

    // Add the library list data
    auto s_LibraryListStartOffset = s_FinalData.size();
    WriteToBuffer(s_FinalData, s_LibraryListData.data(), s_LibraryListData.size());

    // Add the file name
    auto s_FileNameStartOffset = s_FinalData.size();
    std::string s_FileName = "/mnt/openorbis/your-app-sux.elf";

    WriteToBuffer(s_FinalData, s_FileName.data(), s_FileName.size());
    s_FinalData.push_back(0);

#if defined(DEBUG)
    std::ofstream("moduletable.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ModuleListData.data()), static_cast<std::streamsize>(s_ModuleListData.size()));
    std::ofstream("librarytable.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_LibraryListData.data()), static_cast<std::streamsize>(s_LibraryListData.size()));
#endif

    // Iterate each of the symbol mappings and handle overrides
    for (const auto& s_Mapping : s_SortedLibraryMappings) {

        // Set the symbol, module, library names
        auto s_SymbolName = s_Mapping->GetName();
        auto s_ModuleName = s_Mapping->GetModule();
        auto s_LibraryName = s_Mapping->GetLibraries()[0]->GetLibraryName();

        // TODO: Check to see if there are any overrides for this symbol

        // Get the module index by name
        auto s_ModuleIndexIt = std::ranges::find(s_ModuleOrder, s_ModuleName);
        auto s_ModuleIndex = (s_ModuleIndexIt == s_ModuleOrder.end()) ? std::string::npos : static_cast<std::size_t>(s_ModuleIndexIt - s_ModuleOrder.begin());
        if (s_ModuleIndex == std::string::npos) {
            std::cerr << std::format("[ERROR]: {} doesn't exist in module order.", s_ModuleName) << std::endl;
            exit(-1);
        }

        // Get the library index by name
        auto s_LibraryIndexIt = std::ranges::find(s_ParsedLibraryOrder, s_LibraryName);
        auto s_LibraryIndex = s_LibraryIndexIt == s_ParsedLibraryOrder.end() ? std::string::npos : static_cast<std::size_t>(s_LibraryIndexIt - s_ParsedLibraryOrder.begin());
        if (s_LibraryIndex == std::string::npos) {
            std::cerr << std::format("[ERROR]: {} initial library does exist in library order.", s_ModuleName) << std::endl;
            exit(-1);
        }

        // The indexes into the library list start at index 0, and the indexes into the module list start at index 1

        // Get the module index encoded (it starts at 1 for some odd reason)
        auto s_ModuleIndexEncoded = EncodeIndex(s_ModuleIndex + 1);

        // Get the library index encoded (starts at 0)
        auto s_LibraryIndexEncoded = EncodeIndex(s_LibraryIndex);

        // Get the import (NID) name
        std::string s_ImportIdName = s_Mapping->GetName();
        auto s_ImportId = EncodeName(s_ImportIdName);

        // Create the final chain
        auto s_FinalOutput = std::format("{}#{}#{}", s_ImportId, s_LibraryIndexEncoded, s_ModuleIndexEncoded);

        // Add to our import id table, with null terminator
        WriteToBuffer(s_ImportIdData, s_FinalOutput.data(), s_FinalOutput.size());
        s_ImportIdData.push_back(0);

        // The upper 32-bits should contain the module index multiplied by 0x10000 with 0x1 added.
        // The lower 32-bits should contain the offset of the module string in the string table that corresponds to the library.
        if (!s_ModuleListOffsets.contains(s_ModuleName))
            throw std::exception();

        auto s_ModuleNameOffset = s_ModuleListOffsets[s_ModuleName];

        if (!s_LibraryListOffsets.contains(s_LibraryName))
            throw std::exception();

        auto s_LibraryNameOffset = s_LibraryListOffsets[s_LibraryName];

        SceModuleInfo s_ModuleInfo =
        {
            .NameOffset = static_cast<uint32_t>(s_ModuleListStartOffset + s_ModuleNameOffset),
            .VersionMinor = 1,
            .VersionMajor = 1,
            .Id = static_cast<uint16_t>(s_ModuleIndex + 1)
        };

        ELFIO::Elf64_Dyn s_SceNeededModule =
        {
            .d_tag = 0x6100000F, // DT_SCE_NEEDED_MODULE
            .d_un.d_val = s_ModuleInfo.Value
        };

        if (std::ranges::find_if(s_SceNeededModules, [&](const ELFIO::Elf64_Dyn p_Dyn) {
            return p_Dyn.d_tag == s_SceNeededModule.d_tag && p_Dyn.d_un.d_val == s_SceNeededModule.d_un.d_val;
        }) == s_SceNeededModules.end())
            s_SceNeededModules.push_back(s_SceNeededModule);

        // Create a new library info (which will fit inside d_ptr)
        SceLibraryInfo s_LibraryInfo =
        {
            .NameOffset = static_cast<uint32_t>(s_LibraryNameOffset),
            .Version = 1,
            .Id = static_cast<uint16_t>(s_LibraryIndex + 1) // TODO: Is this +1???
        };

        // Create a new sce import library
        ELFIO::Elf64_Dyn s_SceImportLib =
            {
            .d_tag = 0x61000015, // DT_SCE_IMPORT_LIB
            .d_un.d_val = s_LibraryInfo.Value
        };

        SceLibAttribute s_SceImportLibAttribute =
            {
            .Attribute = 0x9,
            .Alignment = 0x0,
            .Id = static_cast<uint16_t>(s_LibraryIndex + 1) // +1?
        };

        ELFIO::Elf64_Dyn s_SceImportLibAttr = {
            .d_tag = 0x61000019, // DT_SCE_IMPORT_LIB_ATTR
            .d_un.d_val = s_SceImportLibAttribute.Value
        };

        s_SceImportEntries.push_back(s_SceImportLib);
        s_SceImportEntries.push_back(s_SceImportLibAttr);
    }

    // Add our nid table
    WriteToBuffer(s_FinalData, s_ImportIdData.data(), s_ImportIdData.size());

    // TODO: Handle DT_SCE_MODULE_INFO
    ELFIO::Elf64_Dyn s_SceModuleInfo = {
        .d_tag = 0x6100000D, // DT_SCE_MODULE_INFO
        .d_un = {
            .d_val = 0 // This points to the module name of this executable in the dynlib table
        }
    };
    // TODO: HANDLE DT_SCE_MODULE_ATTR
    ELFIO::Elf64_Dyn s_SceModuleAttr = {
        .d_tag = 61000011, // DT_SCE_MODULE_ATTR
        .d_un = {
            .d_val = 0 // This is zero in PVZ3
        }
    };

    // Handle DT_SCE_FILENAME
    ELFIO::Elf64_Dyn s_SceFileName = {
        .d_tag = 0x61000009, // DT_SCE_FILENAME
        .d_un.d_val = s_FileNameStartOffset
    };

    ELFIO::Elf64_Dyn s_SceFingerprint = {
        .d_tag = 0x61000007, // DT_SCE_FINGERPRINT
        .d_un = {
            .d_val = 0
        }
    };

    // TODO: Foreach DT_NEEDED we need to create a SCE_NEEDED_MODULE
    // TODO: The entire block has to be compiled all at once

#if defined(DEBUG)
    std::ofstream("importiddata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ImportIdData.data()), static_cast<std::streamsize>(s_ImportIdData.size()));
    std::ofstream("dynlibdata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_FinalData.data()), static_cast<std::streamsize>(s_FinalData.size()));
#endif

    // TODO: Add the sce import entries to the ELF
    // Validate we have a dynamic section

    // Get the sections count
    const auto s_InputElfSectionsCount = s_InputElf.sections.size();

    // Iterate all sections
    for (auto s_InputSectionIndex = 0; s_InputSectionIndex < s_InputElfSectionsCount; s_InputSectionIndex++) {
        ELFIO::section* s_InputSection = s_InputElf.sections[s_InputSectionIndex];

        // Filter out anything that is not SHT_DYNAMIC with the name .dynamic
        if (s_InputSection->get_type() != ELFIO::SHT_DYNAMIC ||
            s_InputSection->get_name() != ".dynamic")
            continue;

        // Use ELFIO's accessor
        ELFIO::dynamic_section_accessor s_Dynamic(s_InputElf, s_InputSection);

        // Manually add the FileName
        s_Dynamic.insert_entry(0, s_SceFileName.d_tag, s_SceFileName.d_un.d_val);

        // Manually add fingerprint
        s_Dynamic.insert_entry(0, s_SceFingerprint.d_tag, s_SceFingerprint.d_un.d_val);

        for (auto& s_SceImportEntry : s_SceImportEntries) {
            s_Dynamic.insert_entry(0, s_SceImportEntry.d_tag, s_SceImportEntry.d_un.d_val);
        }
    }

    // Add the dynlib segment and section
    ELFIO::section* s_DynlibSection = s_InputElf.sections.add(".dynlibdata");
    s_DynlibSection->set_type(ELFIO::SHT_PROGBITS);
    s_DynlibSection->set_flags(ELFIO::SHF_ALLOC);
    s_DynlibSection->set_addr_align(0x10);

    s_DynlibSection->set_data(reinterpret_cast<const char *>(s_FinalData.data()), s_FinalData.size());

    ELFIO::segment* s_DynlibSegment = s_InputElf.segments.add();
    s_DynlibSegment->set_type(0x61000000); // PT_SCE_DYNLIBDATA
    s_DynlibSegment->set_virtual_address(0);
    s_DynlibSegment->set_physical_address(0);
    s_DynlibSegment->set_flags(ELFIO::PF_R);
    s_DynlibSegment->set_align(0x10);
    s_DynlibSegment->add_section_index(s_DynlibSection->get_index(), s_DynlibSection->get_addr_align());

    auto s_ = s_InputElf.validate();

    const auto s_OutputPath = std::string("output.elf");
    s_InputElf.save(s_OutputPath);
    return 0;
}

std::vector<std::shared_ptr<ElfInfo>> LoadLibraries(const std::filesystem::path& p_Path)
{
    std::error_code s_Error;
    std::vector<std::shared_ptr<ElfInfo>> s_Libraries;

    // Check if the path exists
    if (!std::filesystem::exists(p_Path)) {
        std::cerr << "ERROR: The path '" << p_Path << "' does not exist." << std::endl;
        return s_Libraries;
    }

    // Check if the path is a directory
    if (!std::filesystem::is_directory(p_Path)) {
        std::cerr << "ERROR: The path '" << p_Path << "' is not a directory." << std::endl;
        return s_Libraries;
    }

    for (std::filesystem::recursive_directory_iterator s_DirIt(p_Path, std::filesystem::directory_options::skip_permission_denied);
        s_DirIt != std::filesystem::recursive_directory_iterator{};
        s_DirIt.increment(s_Error)) {

        // If there was an error iterating skip
        if (s_Error) {
            s_Error.clear();
            continue;
        }

        // Validate that we are getting only regular files
        if (!s_DirIt->is_regular_file())
            continue;

        // Get the file path
        const auto s_FilePath = s_DirIt->path();
        if (!s_FilePath.has_extension())
            continue;

        // Check the extension for .so
        const auto s_Extension = s_FilePath.extension().string();
        if (s_Extension != ".so")
            continue;

        // Create a new ELFInfo
        auto s_Info = std::make_shared<ElfInfo>(s_FilePath);

        // Validate our ELF
        if (!s_Info->ValidateELF())
            continue;

        // Add the ELFInfo to our libraries list
        s_Libraries.push_back(std::move(s_Info));
    }

    return s_Libraries;
}

std::string GenerateFingerprint() {
    static constexpr char kAlphabet[] =
    "0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz";
    static constexpr std::size_t kAlphabetLen = sizeof(kAlphabet) - 1; // exclude '\0'

    std::array<unsigned char, 16> out{};

    // Seed once per thread from OS entropy.
    thread_local std::mt19937_64 rng{ std::random_device{}() };
    std::uniform_int_distribution<std::size_t> dist(0, kAlphabetLen - 1);

    for (auto& c : out)
        c = kAlphabet[dist(rng)];

    return std::string(out.begin(), out.end());
}

char EncodeIndex(const uint32_t p_Index) {
    static std::string c_IndexEncodingTable("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-");

    if (p_Index >= c_IndexEncodingTable.size())
        throw std::exception();

    return c_IndexEncodingTable[p_Index];
}

std::string EncodeName(const std::string p_Name) {
    static std::array<uint8_t, 16> c_ImportKey = { 0x51, 0x8D, 0x64, 0xA6, 0x35, 0xDE, 0xD8, 0xC1, 0xE6, 0xB0, 0x39, 0xB1, 0xC3, 0xE5, 0x52, 0x30 };

    std::vector<uint8_t> s_Data;
    s_Data.resize(p_Name.size() + c_ImportKey.size());

    // Copy the name First
    std::memcpy(s_Data.data(), p_Name.data(), p_Name.size());

    // Copy the import id key suffix
    std::memcpy(s_Data.data() + p_Name.size(), c_ImportKey.data(), c_ImportKey.size());

    // Create a new SHA1 hash of the combined data
    std::array<uint8_t, 20> s_Digest {};
    SHA1(s_Data.data(), s_Data.size(), s_Digest.data());

    // Copy out the first 8 bytes
    std::array<uint8_t, 8> s_FirstBytes {};
    std::memcpy(s_FirstBytes.data(), s_Digest.data(), 8);

    // Validate we are running this on a little endian based computer, otherwise reverse the array
    if (std::endian::native == std::endian::little)
        std::ranges::reverse(s_FirstBytes);

    auto s_EncodedResult = base64_encode(s_FirstBytes);

    // Convert the result to a base64 string, replacing '/' with '-' and removing all the '=' that are usually used for padding in a base64 string
    std::ranges::replace(s_EncodedResult, '/', '-');
    if (!s_EncodedResult.empty() && s_EncodedResult.back() == '=')
        s_EncodedResult.pop_back();

    return s_EncodedResult;
}

std::string base64_encode(std::span<const uint8_t> in) {
    static constexpr char t[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out; out.reserve(((in.size() + 2) / 3) * 4);

    std::size_t i = 0;
    for (; i + 2 < in.size(); i += 3) {
        std::uint32_t v = (std::uint32_t(in[i]) << 16) | (std::uint32_t(in[i+1]) << 8) | in[i+2];
        out.push_back(t[(v >> 18) & 63]); out.push_back(t[(v >> 12) & 63]);
        out.push_back(t[(v >>  6) & 63]); out.push_back(t[(v >>  0) & 63]);
    }

    if (i < in.size()) {
        std::uint32_t v = std::uint32_t(in[i]) << 16;
        out.push_back(t[(v >> 18) & 63]);
        if (i + 1 < in.size()) {
            v |= std::uint32_t(in[i+1]) << 8;
            out.push_back(t[(v >> 12) & 63]);
            out.push_back(t[(v >>  6) & 63]);
            out.push_back('=');
        } else {
            out.push_back(t[(v >> 12) & 63]);
            out.push_back('=');
            out.push_back('=');
        }
    }
    return out;
}