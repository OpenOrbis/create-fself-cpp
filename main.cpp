#include <iostream>
#include <filesystem>
#include <format>
#include <map>
#include <random>
#include <openssl/sha.h>
#include <argh/argh.h>

#include "ElfInfo.h"
#include "ModuleLibraryMapping.h"
#include "SceHeaders.h"


#define KNRM  "\x1B[0m"
#define KRED  "\x1B[31m"
#define KGRN  "\x1B[32m"
#define KYEL  "\x1B[33m"
#define KBLU  "\x1B[34m"
#define KMAG  "\x1B[35m"
#define KCYN  "\x1B[36m"
#define KWHT  "\x1B[37m"
#define KGRY  "\x1b[90m"

#define KINFO KCYN
#define KDEBUG KGRY
#define KWARN KYEL
#define KERROR KRED

typedef enum _ExecutableType : uint8_t {
    None = 0,
    Eboot,
    Prx,
    COUNT
} ExecutableType;

std::map<std::string, std::string> g_FunctionModuleMap;
std::map<std::string, std::vector<std::string>> g_ModuleLibraryMap;
bool g_Verbose = false;

std::vector<std::shared_ptr<ElfInfo>> LoadLibraries(const std::filesystem::path& p_Path);
std::string GenerateFingerprint();
char EncodeIndex(uint32_t p_Index);
std::string EncodeName(std::string p_Name);
std::string base64_encode(std::span<const uint8_t> in);
bool GetSceElfType(const ELFIO::elfio& p_Elf, ELFIO::Elf_Half& p_DeterminedType);

template <typename T>
void WriteToBuffer(std::vector<uint8_t>& p_Data, T* p_Value, const std::size_t p_ValueSize = sizeof(*p_Value)) {
    const auto s_DataSize = p_Data.size();
    p_Data.resize(s_DataSize + p_ValueSize);
    std::memcpy(p_Data.data() + s_DataSize, p_Value, p_ValueSize);
}

inline void Align(std::vector<uint8_t>& vec, size_t alignment) {
    if (alignment == 0 || (alignment & (alignment - 1)) != 0)
        return; // alignment must be a non-zero power of two

    const size_t remainder = vec.size() % alignment;
    if (remainder != 0)
        vec.resize(vec.size() + (alignment - remainder), 0x00);
}

void PrintHelp() {
    std::cout << "create_fself_cpp by OpenOrbis" << std::endl;
    std::cout << "Developed By: kiwidog (https://github.com/kiwidoggie)" << std::endl;
    std::cout << std::endl;
    std::cout << "USAGE:" << std::endl;

    std::cout << "\t-i, --input <input ELF file compiled with SDK>" << std::endl;
    std::cout << "\t-o, --output <output converted OELF file>" << std::endl;
    std::cout << "\t-l, --library-path <path to SDK library file stubs>" << std::endl;
    std::cout << "\t-r, --overrides-path <overrides json file>" << std::endl;
    std::cout << "\t-t, --type <eboot/prx>" << std::endl;
    std::cout << std::endl;

    std::cout << "\t-v, --verbose" << std::endl;
}

// TIP To <b>Run</b> code, press <shortcut actionId="Run"/> or click the <icon src="AllIcons.Actions.Execute"/> icon in the gutter.
int main(int p_ArgCount, char* p_Args[])
{
    // Hold our arguments
    std::string s_InputFilePath;
    std::string s_OutputFilePath;
    std::string s_LibraryPath;
    std::string s_OverridesPath;
    std::string s_ProjectName;

    // Create a new command line parser
    argh::parser cmdl;
    cmdl.add_params({
        "-i", "--input",
        "-o", "--output",
        "-l", "--library-path",
        "-r", "--overrides-path",
        "-t", "--type",
        "-p", "--project-name",
        "-h", "--help"
    });

    cmdl.parse(p_ArgCount, p_Args);

    // Check to see if no arguments were passed
    if (cmdl.params().empty()) {
        PrintHelp();
        return 0;
    }

    // Check for help
    if (cmdl[{"-h", "--help"}]) {
        PrintHelp();
        return 0;
    }

    // Check for verbosity flag
    if (cmdl[{"-v", "--verbose"}])
        g_Verbose = true;

    // Get the input file path
    if (!(cmdl({"-i", "--input"}) >> s_InputFilePath)) {
        std::cerr << std::format("{}err: input file path is required with -i or --input.{}", KERROR, KNRM) << std::endl;
        return -1;
    } else {
        // Validate that the input file exists
        if (!std::filesystem::exists(s_InputFilePath)) {
            std::cerr << std::format("{}err: input file ({}) does not exist.{}", KERROR, s_InputFilePath, KNRM) << std::endl;
            return -1;
        }
    }

    // Get the output file path
    if (!(cmdl({"-o", "--output"}) >> s_OutputFilePath)) {
        std::cerr << std::format("{}err: output file path is required with -o or --output.{}", KERROR, KNRM) << std::endl;
        return -2;
    }

    // Get the library path
    if (!(cmdl({"-l", "--library-path"}) >> s_LibraryPath)) {
        std::cout << std::format("{}warn: no library path is found, are you sure this is intended behavior?{}", KWARN, KNRM) << std::endl;
    } else {
        // Validate that the library path exists
        if (!std::filesystem::is_directory(s_LibraryPath)) {
            std::cerr << std::format("{}err: library path ({}) does not exist.{}", KERROR, s_LibraryPath, KNRM) << std::endl;
            return -3;
        }
    }

    // Get the overrides path
    if (!(cmdl({"-r", "--overrides-path"}) >> s_OverridesPath)) {
        if (g_Verbose)
            std::cout << std::format("{}info: no overrides file provided.{}", KINFO, KNRM) << std::endl;
    } else {
        // Validate that the overrides file exists
        if (!std::filesystem::exists(s_OverridesPath)) {
            std::cerr << std::format("{}err: overrides file ({}) does not exist.{}", KERROR, s_OverridesPath, KNRM) << std::endl;
            return -4;
        }
    }

    // Get the executable type
    std::string s_OutputExecutableType;
    ExecutableType s_ExecutableType = ExecutableType::None;
    if (!(cmdl({"-t", "--type"}) >> s_OutputExecutableType)) {
        std::cerr << std::format("{}err: format type not specified, must be eboot/prx.{}", KERROR, KNRM);
        return -5;
    }

    // Conver to lowercase
    std::ranges::transform(s_OutputExecutableType, s_OutputExecutableType.begin(), ::tolower);

    // Check if we have a prx or eboot and set the value accordingly, this will be required later on
    if (s_OutputExecutableType == "prx")
        s_ExecutableType = ExecutableType::Prx;
    else if (s_OutputExecutableType == "eboot")
        s_ExecutableType = ExecutableType::Eboot;
    else {
        std::cerr << std::format("{}err: format type ({}) is unrecognized.{}", KERROR, s_OutputExecutableType, KNRM);
        return -6;
    }

    // Get the optional project name
    if (!(cmdl({"-p", "--project-name"}) >> s_ProjectName)) {
        std::cerr << std::format("{}info: no project name specified, defaulting to file name.{}", KINFO, KNRM) << std::endl;
        s_ProjectName = std::filesystem::path(s_InputFilePath).stem().string(); // file name default
    }

    // Load all of our shared libraries
    auto s_SharedObjectFiles= LoadLibraries(std::filesystem::path(s_LibraryPath));
    if (s_SharedObjectFiles.empty()) {
        if (!s_LibraryPath.empty())
            std::cout << std::format("{}warn: The path '{}' contains no libraries.{}", KWARN, s_LibraryPath, KNRM) << std::endl;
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
    if (g_Verbose) {
        std::cout << "Module : Library Pairs" << std::endl;
        for (auto& s_ElfInfo : s_SharedObjectFiles) {
            std::cout << std::format("\t{} : {}", s_ElfInfo->GetModuleName(), s_ElfInfo->GetLibraryName()) << std::endl;
        }
    }
#endif

    // Open our input elf for reading
    ElfInfo s_InputElfInfo(s_InputFilePath);
    auto& s_InputElf = s_InputElfInfo.GetElfFile();

    ELFIO::Elf_Half s_ElfType = ELFIO::ET_NONE;
    if (!GetSceElfType(s_InputElf, s_ElfType)) {
        std::cerr << std::format("{}err: could not determine elf type.{}", KERROR, KNRM) << std::endl;
        return -7;
    }

    auto s_NeededLibraries = s_InputElfInfo.GetNeededLibraries(); // Gets the list of the library minus the .so extension
    std::vector<std::string> s_FilteredNeededLibraries;

    // Since we only have library names, we have to figure out which modules they are in

    // Restrict our search list
    std::vector<std::shared_ptr<ElfInfo>> s_FilteredSharedLibraries;
    for (const auto& s_SharedObjectInfo : s_SharedObjectFiles) {
        // Get the module name
        const auto s_ModuleName = s_SharedObjectInfo->GetModuleName();
        if (s_ModuleName.empty()) {
            std::cerr << std::format("{}err: shared object file: ({}) does not have a module name.{}", KERROR, s_SharedObjectInfo->GetFileLocation(), KNRM) << std::endl;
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

                if (g_Verbose)
                    std::cout << std::format("{}info: found {} in Module: ({}) Library ({}).{}", KINFO, s_ImportSymbol, s_SharedElfInfo->GetModuleName(), s_SharedElfInfo->GetLibraryName(), KNRM) << std::endl;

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

                if (g_Verbose)
                    std::cout << std::format("{}info: found ({}) in Module ({}) Library ({}).{}", KINFO, s_ImportSymbol, s_SharedElfInfo->GetModuleName(), s_SharedElfInfo->GetLibraryName(), KNRM) << std::endl;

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
        std::cerr << std::format("{}err: you cannot link 2 kinds of libkernel into the same project.{}", KERROR, KNRM) << std::endl;
        return -5;
    }

    // Check to see if any libkernel was found
    if (s_FoundLibKernel == nullptr) {
        std::cout << std::format("{}warn: no libkernel was found.{}", KWARN, KNRM) << std::endl;
    }

    // This is cooked, but this is discrete ordering of libkernel*, and libc.
    std::shared_ptr<ModuleLibraryMapping> s_FoundLibc;
    auto s_LibCIt = std::ranges::find_if(s_ModuleLibraryMappings, [&](std::shared_ptr<ModuleLibraryMapping> p_Mapping) {
        auto s_ModuleName = p_Mapping->GetModule();

        // TODO: Ensure this captures all of the libc variants
        return s_ModuleName == "libc";
    });

    if (s_LibCIt == s_ModuleLibraryMappings.end()) {
        std::cout << std::format("{}warn: no libc was found.{}", KWARN, KNRM) << std::endl;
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
    auto s_Fingerprint = std::string("OPENORBIS-HOMEBREW-ROCKS"); // GenerateFingerprint();

    /*
     *dynlibdata based on elfs
     * Fingerprint
     * Align 8
     * Dynstr
     * Align 8
     * DynSym
     * Align 8
     * Rela PLT
     * Align 8
     * Rela DYN
     * Align 8
     * Hash
     * Dynamic?
     */

    // NOTE: Fingerprint size should be 0x18 (24)
    // In BF4, this is 20 bytes + 4 zero's, then a null terminator

    // Add the fingerprint to our final dynamic library data
    WriteToBuffer(s_FinalData, s_Fingerprint.data(), s_Fingerprint.size());

    Align(s_FinalData, 8);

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
    const auto s_ModuleListStartOffset = s_FinalData.size();

    // Iterate each of the modules and create the table
    for (auto& s_ModuleNameWithoutExtension : s_ModuleOrder) {
        auto s_ModuleNameWithExtension = s_ModuleNameWithoutExtension ; // is prx necessary ?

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

    // A starting zero
    s_FinalData.push_back(0);

    // Add the module list data
    WriteToBuffer(s_FinalData, s_ModuleListData.data(), s_ModuleListData.size());

    // Add the library list data
    auto s_LibraryListStartOffset = s_FinalData.size();
    WriteToBuffer(s_FinalData, s_LibraryListData.data(), s_LibraryListData.size());

    // Add the file path
    auto s_FilePathStartOffset = s_FinalData.size();
    WriteToBuffer(s_FinalData, s_InputFilePath.data(), s_InputFilePath.size());
    s_FinalData.push_back(0);

    // Add the project name
    WriteToBuffer(s_FinalData, s_ProjectName.data(), s_ProjectName.size());
    s_FinalData.push_back(0);

#if defined(DEBUG)
    std::ofstream("dynlibdata_step1.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_FinalData.data()), static_cast<std::streamsize>(s_FinalData.size()));
    std::ofstream("moduletable.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ModuleListData.data()), static_cast<std::streamsize>(s_ModuleListData.size()));
    std::ofstream("librarytable.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_LibraryListData.data()), static_cast<std::streamsize>(s_LibraryListData.size()));
#endif

    /*
     *  Now we must enter .dynamic entries for all of the SCE stuff
     *  DT_SCE_HASH = Pointer to SCE_HASH, 0xDF8 in my example
     *  DT_SCE_STRTAB = starting zero of the moduletable (0x00 libkernel.prx libc.prx) 0x18 in my example
     *  DT_SCE_STRSZ = Size of the string table, ending at last NID (0x00) | <- points there, 0x318 in my example
     *  DT_SCE_SYMTAB = Start of symbol table (also STRTAB + STRSZ) | 0x318 in my example
     *  DT_SCE_HASHSZ = Size of Hash, 0xD8 in my example
     *  DT_SCE_SYMTABSZ = Size of Symbol table, 0x3F0
     *  DT_SCE_PLTGOT = 0x8340
     *  DT_SCE_JMPREL = 0x708
     *  DT_SCE_PLTRELSZ = 0x238
     *  DT_SCE_PLTREL = 0x7
     *  DT_SCE_RELA = 0x9F0
     *  DT_SCE_RELASZ = 0x408
     *  DT_SCE_RELENT = 0x18
     *  DT_SCE_SYMENT = 0x18
     *  DT_SCE_NEEDED_MODULE  = 0x0001010100000018
     *  DT_SCE_IMPORT_LIB = 0x0001000100000022
     *  DT_SCE_IMPORT_LIB_ATTR = 0x0001000000000009
     *  DT_SCE_FINGERPRINT = 0x0
     *  DT_SCE_FILENAME = 0x27 (offset in the dynlib section)
     *  DT_SCE_MODULE_INFO = 0x0000010100000073
     *  DT_SCE_MODULE_ATTR = 0x0
     */

    // After the end of dynstr align by 8
    Align(s_FinalData, 8);

    // Get the sections count
    const auto s_InputElfSectionsCount = s_InputElf.sections.size();

    std::vector<uint8_t> s_SymbolData;

    // Add the no type entry
    ELFIO::Elf64_Sym s_NoTypeSym = {
        .st_name = 0,
        .st_info = ELFIO::STB_LOCAL | ELFIO::STT_NOTYPE,
        .st_other = 0,
        .st_shndx = 0,
        .st_value = 0,
        .st_size = 0,
    };

    WriteToBuffer(s_SymbolData, &s_NoTypeSym, sizeof(s_NoTypeSym));

    // Add section entry
    ELFIO::Elf64_Sym s_SectionEntrySym = {
        .st_name = 0,
        .st_info = ELFIO::STT_SECTION,
        .st_other = 0,
        .st_shndx = 0,
        .st_value = 0,
        .st_size = 0,
    };
    WriteToBuffer(s_SymbolData, &s_SectionEntrySym, sizeof(s_SectionEntrySym));

    std::map<std::string, ELFIO::Elf_Xword> s_ImportNametoIndexMap; // NID, Index in symbol table (starting at 2)
    ELFIO::Elf_Xword s_CurrentSymbolIndex = 2; // Start at 2 because of the two entries we just added

    // Add external symbol entries
    for (auto s_InputSectionIndex = 0; s_InputSectionIndex < s_InputElfSectionsCount; s_InputSectionIndex++) {
        ELFIO::section* s_InputSection = s_InputElf.sections[s_InputSectionIndex];

        // Filter out anything that is not SHT_DYNAMIC with the name .dynamic
        if (s_InputSection->get_type() != ELFIO::SHT_DYNAMIC ||
            s_InputSection->get_name() != ".dynamic")
            continue;

        // Use ELFIO's accessor
        ELFIO::dynamic_section_accessor s_Dynamic(s_InputElf, s_InputSection);

        const auto s_SymbolCount = s_Dynamic.get_entries_num();
        for (auto s_SymbolIndex = 0; s_SymbolIndex < s_SymbolCount; s_SymbolIndex++) {
            ELFIO::Elf_Xword s_Tag = 0;
            ELFIO::Elf_Xword s_Value = 0;
            std::string s_String;

            if (!s_Dynamic.get_entry(s_SymbolIndex, s_Tag, s_Value, s_String))
                continue;
        }
    }

#if defined(DEBUG)
    std::ofstream("symboldata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_SymbolData.data()), static_cast<std::streamsize>(s_SymbolData.size()));
#endif

    // For symtab, we need the name offsets that we can get from the NIDs, we can calulate the offset by using this as base
    uint32_t s_BaseStrTabOffset = static_cast<uint32_t>(
        s_FinalData.size() - s_ModuleListStartOffset
    );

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
            std::cerr << std::format("{}err: {} doesn't exist in module order.{}", KERROR, s_ModuleName, KNRM) << std::endl;
            return -6;
        }

        // Get the library index by name
        auto s_LibraryIndexIt = std::ranges::find(s_ParsedLibraryOrder, s_LibraryName);
        auto s_LibraryIndex = s_LibraryIndexIt == s_ParsedLibraryOrder.end() ? std::string::npos : static_cast<std::size_t>(s_LibraryIndexIt - s_ParsedLibraryOrder.begin());
        if (s_LibraryIndex == std::string::npos) {
            std::cerr << std::format("{}err: {} initial library does exist in library order.{}", KERROR, s_ModuleName, KNRM) << std::endl;
            return -7;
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

        // Record the offset of this import id in our string table for use in the symbol table
        uint32_t s_ImportIdOffset = s_BaseStrTabOffset + static_cast<uint32_t>(s_ImportIdData.size());

        // Add to our import id table, with null terminator
        WriteToBuffer(s_ImportIdData, s_FinalOutput.data(), s_FinalOutput.size());
        s_ImportIdData.push_back(0);

        // Create the symbol table entry 
        ELFIO::Elf64_Sym s_SymbolInfo =
        {
            .st_name = s_ImportIdOffset,
            .st_info = ELFIO::STB_GLOBAL << 4 | ELFIO::STT_FUNC,  // upper 4 bits are bind, lower 4 bits are type. We need these functions from other libs
            .st_other = 0, // Should check these 0s
            .st_shndx = 0,
            .st_value = 0,
            .st_size = 0,
        
        };

        WriteToBuffer(s_SymbolData, &s_SymbolInfo, sizeof(s_SymbolInfo));

        s_ImportNametoIndexMap.insert_or_assign(s_ImportIdName, s_CurrentSymbolIndex);
        s_CurrentSymbolIndex++;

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
            .NameOffset = static_cast<uint32_t>(s_ModuleNameOffset+1), // from readoelf 
            .VersionMinor = 1,
            .VersionMajor = 1,
            .Id = static_cast<uint16_t>(s_ModuleIndex + 1)
        };

        ELFIO::Elf64_Dyn s_SceNeededModule =
        {
            .d_tag = DT_SCE_NEEDED_MODULE, // DT_SCE_NEEDED_MODULE
            .d_un ={
                .d_val = s_ModuleInfo.Value
            }
        };

        if (std::ranges::find_if(s_SceNeededModules, [&](const ELFIO::Elf64_Dyn p_Dyn) {
            return p_Dyn.d_tag == s_SceNeededModule.d_tag && p_Dyn.d_un.d_val == s_SceNeededModule.d_un.d_val;
        }) == s_SceNeededModules.end())
            s_SceNeededModules.push_back(s_SceNeededModule);

        // Create a new library info (which will fit inside d_ptr)
        SceLibraryInfo s_LibraryInfo =
        {
            .NameOffset = static_cast<uint32_t>(s_ModuleListStartOffset + s_LibraryNameOffset),
            .Version = 1,
            .Id = static_cast<uint16_t>(s_LibraryIndex + 1)
        };

        // Create a new sce import library
        ELFIO::Elf64_Dyn s_SceImportLib =
            {
            .d_tag = DT_SCE_IMPORT_LIB, // DT_SCE_IMPORT_LIB
            .d_un ={
                .d_val = s_LibraryInfo.Value
            }
        };

        SceLibAttribute s_SceImportLibAttribute =
            {
            .Attribute = 0x9,
            .Alignment = 0x0,
            .Id = static_cast<uint16_t>(s_LibraryIndex + 1)
        };

        ELFIO::Elf64_Dyn s_SceImportLibAttr = {
            .d_tag = DT_SCE_IMPORT_LIB_ATTR, // DT_SCE_IMPORT_LIB_ATTR
            .d_un = {
                .d_val = s_SceImportLibAttribute.Value
            }
        };

        // I don't think we should be duplicating?
        if (std::ranges::find_if(s_SceImportEntries, [&](const ELFIO::Elf64_Dyn p_Dyn) {
            return p_Dyn.d_tag == s_SceImportLib.d_tag && p_Dyn.d_un.d_val == s_SceImportLib.d_un.d_val;
        }) == s_SceImportEntries.end()) {
            s_SceImportEntries.push_back(s_SceImportLib);
            s_SceImportEntries.push_back(s_SceImportLibAttr);
        }
    }

    // relocation map (the older one needs to be updated to the new indices)
    std::map<ELFIO::Elf_Xword, ELFIO::Elf_Xword> s_OriginalToNewRelocationOffsetMap;

    ELFIO::section* s_InputSymSection = s_InputElfInfo.GetSectionByName(".dynsym");

    if (s_InputSymSection != nullptr){
        ELFIO::symbol_section_accessor s_Symbols(s_InputElf, s_InputSymSection);
        
        for (ELFIO::Elf_Xword old_index = 0; old_index < s_Symbols.get_symbols_num(); old_index++) {
            std::string s_SymName;
            ELFIO::Elf64_Addr s_SymValue;
            ELFIO::Elf_Xword s_SymSize;
            unsigned char s_SymBind, s_SymType, s_SymOther;
            ELFIO::Elf_Half s_SymShndx;

            if (!s_Symbols.get_symbol(old_index, s_SymName, s_SymValue, s_SymSize, s_SymBind, s_SymType, s_SymShndx, s_SymOther))
                continue;

            if (s_SymType == ELFIO::STT_SECTION){
                s_OriginalToNewRelocationOffsetMap.insert_or_assign(old_index, 1); // Point to the section symbol
                continue;
            }

            // Check to see if this symbol is in our name to index map
            if (!s_ImportNametoIndexMap.contains(s_SymName)){
                std::cout << std::format("{}warn: symbol '{}' is not in index map, pointing it to null symbol.{}", KWARN, s_SymName, KNRM) << std::endl;
                s_OriginalToNewRelocationOffsetMap.insert_or_assign(old_index, 0); // Point to the null symbol
                continue;
            }

            s_OriginalToNewRelocationOffsetMap.insert_or_assign(old_index, s_ImportNametoIndexMap[s_SymName]);
        }
    }

    // Making rela.plt first

    std::vector<uint8_t> s_RelaPltData;

    ELFIO::section* s_InputRelaPltSection = s_InputElfInfo.GetSectionByName(".rela.plt"); // original rela.plt section

    if (s_InputRelaPltSection != nullptr){
        ELFIO::relocation_section_accessor s_RelaPlt(s_InputElf, s_InputRelaPltSection);

        for (ELFIO::Elf_Xword s_index = 0; s_index < s_RelaPlt.get_entries_num(); s_index++) {
            /**
             * Elf_Xword   index,
             * Elf64_Addr& offset,
             * Elf_Word&   symbol,
             * unsigned&   type,
             * Elf_Sxword& addend
             */
            ELFIO::Elf64_Addr s_offset;
            ELFIO::Elf_Word s_symbol;
            unsigned s_type;
            ELFIO::Elf_Sxword s_addend;
            s_RelaPlt.get_entry(s_index, s_offset, s_symbol, s_type, s_addend);
            
            if (s_symbol != 0){
                if (!s_OriginalToNewRelocationOffsetMap.contains(s_symbol)){
                    // std::cerr << std::format("{}err: symbol index '{}' from rela.plt is not in relocation map.{}", KERROR, s_symbol, KNRM) << std::endl;
                    std::cout << std::format("{}warn: symbol index '{}' from rela.plt is not in relocation map, pointing it to null symbol.{}", KWARN, s_symbol, KNRM) << std::endl;
                    s_OriginalToNewRelocationOffsetMap.insert_or_assign(s_symbol, 0);
                } 
                else{
                    std::cout << std::format("{}info: symbol index '{}' from rela.plt is in relocation map.{} and will be updated to {}", KINFO, s_symbol, KNRM, s_OriginalToNewRelocationOffsetMap[s_symbol]) << std::endl;
                }
                s_symbol = s_OriginalToNewRelocationOffsetMap[s_symbol];

            }

            ELFIO::Elf64_Rela s_RelaEntry = {
                .r_offset = s_offset,
                .r_info = (static_cast<ELFIO::Elf_Xword>(s_symbol) << 32) | static_cast<ELFIO::Elf_Xword>(s_type),
                .r_addend = s_addend
            };

            WriteToBuffer(s_RelaPltData, &s_RelaEntry, sizeof(s_RelaEntry));
        }
    }

    // Now we should be able to make rela.dyn

    std::vector<uint8_t> s_RelaDynData;

    ELFIO::section* s_InputRelaDynSection = s_InputElfInfo.GetSectionByName(".rela.dyn"); // original rela.dyn section

    if (s_InputRelaDynSection != nullptr){
        ELFIO::relocation_section_accessor s_RelaDyn(s_InputElf, s_InputRelaDynSection);

        for (ELFIO::Elf_Xword s_index = 0; s_index < s_RelaDyn.get_entries_num(); s_index++) {
            ELFIO::Elf64_Addr s_offset;
            ELFIO::Elf_Word s_symbol;
            unsigned s_type;
            ELFIO::Elf_Sxword s_addend;
            s_RelaDyn.get_entry(s_index, s_offset, s_symbol, s_type, s_addend);
            
            if (s_symbol != 0){
                if (!s_OriginalToNewRelocationOffsetMap.contains(s_symbol)){
                    std::cout << std::format("{}warn: symbol index '{}' from rela.dyn is not in relocation map, pointing it to null symbol.{}", KWARN, s_symbol, KNRM) << std::endl;
                    s_OriginalToNewRelocationOffsetMap.insert_or_assign(s_symbol, 0);
                }
                else {
                    std::cout << std::format("{}info: symbol index '{}' from rela.dyn is in relocation map.{} and will be updated to {}", KINFO, s_symbol, KNRM, s_OriginalToNewRelocationOffsetMap[s_symbol]) << std::endl;
                }

                s_symbol = s_OriginalToNewRelocationOffsetMap[s_symbol]; 
            }

            ELFIO::Elf64_Rela s_RelaEntry = {
                .r_offset = s_offset,
                .r_info = (static_cast<ELFIO::Elf_Xword>(s_symbol) << 32) | static_cast<ELFIO::Elf_Xword>(s_type),
                .r_addend = s_addend
            };

            WriteToBuffer(s_RelaDynData, &s_RelaEntry, sizeof(s_RelaEntry));
        }
    }


    // Add our nid table
    WriteToBuffer(s_FinalData, s_ImportIdData.data(), s_ImportIdData.size());

    Align(s_FinalData, 8);

    const auto s_SymbolTableOffset = s_FinalData.size(); // offset for the DT_SCE_SYMTAB entry

    // Add the Dynamic Symbols
    WriteToBuffer(s_FinalData, s_SymbolData.data(), s_SymbolData.size());

    Align(s_FinalData, 8);

    const auto s_RelaPltOffset = s_FinalData.size(); // offset for the DT_SCE_JMPREL entry

    WriteToBuffer(s_FinalData, s_RelaPltData.data(), s_RelaPltData.size());

    Align(s_FinalData, 8);

    const auto s_RelaDynOffset = s_FinalData.size(); // offset for the DT_SCE_RELA entry

    // Add the rela.dyn data
    WriteToBuffer(s_FinalData, s_RelaDynData.data(), s_RelaDynData.size());



    // For hash, gonna use the same hack as older version (single bucket), could improve later 
    /**
     * The hash table structure is as follows:
     * - Number of buckets n_bucket
     * - Number of chains n_chain
     * - Bucket array (of size n_bucket)
     * - Chain array (of size n_chain)
     */
    
    std::vector<uint8_t> s_HashData;
    uint32_t s_BucketCount = 1;
    uint32_t s_ChainLength = static_cast<uint32_t>(s_SymbolData.size() / sizeof(ELFIO::Elf64_Sym)); 

    WriteToBuffer(s_HashData, &s_BucketCount, sizeof(s_BucketCount));
    WriteToBuffer(s_HashData, &s_ChainLength, sizeof(s_ChainLength)); 

    uint32_t s_bucketValue = 1; // All symbols go in the same bucket
    WriteToBuffer(s_HashData, &s_bucketValue, sizeof(s_bucketValue));

    if (s_ChainLength > 0) {
        uint32_t chainValue = 0;
        WriteToBuffer(s_HashData, &chainValue, sizeof(chainValue)); // chain[0] is UNDEF  

        for (uint32_t i = 1; i < s_ChainLength; i++) {
            uint32_t s_ChainValue = (i < s_ChainLength) ? (i + 1) : 0; // Last symbol points to 0
            WriteToBuffer(s_HashData, &s_ChainValue, sizeof(s_ChainValue));
        }
    }
    
    const auto s_HashOffset = s_FinalData.size(); // offset for the DT_SCE_HASH entry
    
    WriteToBuffer(s_FinalData, s_HashData.data(), s_HashData.size());

    Align(s_FinalData, 8);

    // Handle the DT_SCE_* entries
    ELFIO::Elf64_Dyn s_SceStrTab = {
        .d_tag = DT_SCE_STRTAB,
        .d_un = {
            .d_val = s_ModuleListStartOffset
        }
    };

    ELFIO::Elf64_Dyn s_SceSymTab = {
        .d_tag = DT_SCE_SYMTAB,
        .d_un = {
            .d_val = s_SymbolTableOffset
        }
    };

    ELFIO::Elf64_Dyn s_SceStrSz = {
        .d_tag = DT_SCE_STRSZ,
        .d_un = {
            .d_val = s_BaseStrTabOffset + s_ImportIdData.size() // This is the size from the start of the string table to the end of the NIDs
        }
    };

    ELFIO::Elf64_Dyn s_SceHash = {
        .d_tag = DT_SCE_HASH,
        .d_un = {
            .d_val = s_HashOffset
        }
    };

    ELFIO::Elf64_Dyn s_SceHashSz = {
        .d_tag = DT_SCE_HASHSZ,
        .d_un = {
            .d_val = s_HashData.size()
        }
    };

    ELFIO::Elf64_Dyn s_SceSymTabSz = {
        .d_tag = DT_SCE_SYMTABSZ,
        .d_un = {
            .d_val = s_SymbolData.size()
        }
    };

    ELFIO::Elf64_Dyn s_ScePltGot = {
        .d_tag = DT_SCE_PLTGOT,
        .d_un = {
            .d_val = 0 // TODO: Implement
        }
    };

    ELFIO::Elf64_Dyn s_SceJmpRel = {
        .d_tag = DT_SCE_JMPREL,
        .d_un = {
            .d_val = s_RelaPltOffset
        }
    };

    ELFIO::Elf64_Dyn s_ScePltRelSz = {
        .d_tag = DT_SCE_PLTRELSZ,
        .d_un = {
            .d_val = s_RelaPltData.size()
        }
    };

    ELFIO::Elf64_Dyn s_ScePltRel = {
        .d_tag = DT_SCE_PLTREL,
        .d_un = {
            .d_val = ELFIO::DT_RELA
        }
    };

    ELFIO::Elf64_Dyn s_SceRela = {
        .d_tag = DT_SCE_RELA,
        .d_un = {
            .d_val = s_RelaDynOffset
        }
    };

    ELFIO::Elf64_Dyn s_SceRelaSz = {
        .d_tag = DT_SCE_RELASZ,
        .d_un = {
            .d_val = s_RelaDynData.size()
        }
    };

    ELFIO::Elf64_Dyn s_SceRelaEnt = {
        .d_tag = DT_SCE_RELAENT,
        .d_un = {
            .d_val = sizeof(ELFIO::Elf64_Rela) // It is 0x18
        }
    };

    ELFIO::Elf64_Dyn s_SceSymEnt = {
        .d_tag = DT_SCE_SYMENT,
        .d_un = {
            .d_val = sizeof(ELFIO::Elf64_Sym) // It is 0x18, but this looks cleaner imo
        }
    };

    // Handle DT_SCE_MODULE_INFO
    ELFIO::Elf64_Dyn s_SceModuleInfo = {
        .d_tag = DT_SCE_MODULE_INFO, // DT_SCE_MODULE_INFO
        .d_un = {
            .d_val = 0 // TODO: This points to the module name of this executable in the dynlib table
        }
    };
    // HANDLE DT_SCE_MODULE_ATTR
    ELFIO::Elf64_Dyn s_SceModuleAttr = {
        .d_tag = DT_SCE_MODULE_ATTR, // DT_SCE_MODULE_ATTR
        .d_un = {
            .d_val = 0 // This is zero in PVZ3
        }
    };

    // Handle DT_SCE_FILENAME
    ELFIO::Elf64_Dyn s_SceFileName = {
        .d_tag = DT_SCE_FILENAME, // DT_SCE_FILENAME
        .d_un ={
            .d_val = s_FilePathStartOffset
        }
    };

    ELFIO::Elf64_Dyn s_SceFingerprint = {
        .d_tag = DT_SCE_FINGERPRINT, // DT_SCE_FINGERPRINT
        .d_un = {
            .d_val = 0
        }
    };

#if defined(DEBUG)
    std::ofstream("importiddata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ImportIdData.data()), static_cast<std::streamsize>(s_ImportIdData.size()));
    std::ofstream("dynlibdata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_FinalData.data()), static_cast<std::streamsize>(s_FinalData.size()));
#endif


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

        // Manually add SCE_MODULE_INFO
        s_Dynamic.insert_entry(0, s_SceModuleInfo.d_tag, s_SceModuleInfo.d_un.d_val);
        s_Dynamic.insert_entry(0, s_SceModuleAttr.d_tag, s_SceModuleAttr.d_un.d_val);

        // Add the sce import entries to the ELF
        for (auto& s_SceImportEntry : s_SceImportEntries) {
            s_Dynamic.insert_entry(0, s_SceImportEntry.d_tag, s_SceImportEntry.d_un.d_val);
        }

        // Add the sce needed modules to the ELF
        for (auto& s_SceNeededModule : s_SceNeededModules) {
            s_Dynamic.insert_entry(0, s_SceNeededModule.d_tag, s_SceNeededModule.d_un.d_val);
        }

        // Manually add the SCE strtab, symtab, hash, and their sizes
        s_Dynamic.insert_entry(0, s_SceStrSz.d_tag, s_SceStrSz.d_un.d_val);
        s_Dynamic.insert_entry(0, s_SceSymTab.d_tag, s_SceSymTab.d_un.d_val);
        s_Dynamic.insert_entry(0, s_SceSymTabSz.d_tag, s_SceSymTabSz.d_un.d_val);
        s_Dynamic.insert_entry(0, s_SceSymEnt.d_tag, s_SceSymEnt.d_un.d_val);
        s_Dynamic.insert_entry(0, s_SceHash.d_tag, s_SceHash.d_un.d_val);
        s_Dynamic.insert_entry(0, s_SceHashSz.d_tag, s_SceHashSz.d_un.d_val);

        s_Dynamic.insert_entry(0, s_SceJmpRel.d_tag, s_SceJmpRel.d_un.d_val);
        s_Dynamic.insert_entry(0, s_ScePltRel.d_tag, s_ScePltRel.d_un.d_val);
        s_Dynamic.insert_entry(0, s_ScePltRelSz.d_tag, s_ScePltRelSz.d_un.d_val);
        s_Dynamic.insert_entry(0, s_SceRela.d_tag, s_SceRela.d_un.d_val);
        s_Dynamic.insert_entry(0, s_SceRelaSz.d_tag, s_SceRelaSz.d_un.d_val);
        s_Dynamic.insert_entry(0, s_SceRelaEnt.d_tag, s_SceRelaEnt.d_un.d_val);

        // Readoelf, which I used for my testing, as soon as it sees strsz, assumed strtab was already filled, but 
        // insert_entry seems to insert in front, leading to printing Name of symbol (NID)
        // from the starting byte of the elf, so just had elf magic header, maybe we should make readoelf more robust? 
        // For now inserting at last to be first.
        s_Dynamic.insert_entry(0, s_SceStrTab.d_tag, s_SceStrTab.d_un.d_val);

        // We need to update the DT_FLAGS if we are building a prx
        if (s_ExecutableType == ExecutableType::Prx) {
            const auto s_DynamicEntryCount = s_Dynamic.get_entries_num();

            for (auto s_DynamicIndex = 0; s_DynamicIndex < s_DynamicEntryCount; s_DynamicIndex++) {
                std::string s_DynamicStr;
                ELFIO::Elf_Xword s_DynamicTag = 0;
                ELFIO::Elf_Xword s_DynamicValue = 0;
                if (!s_Dynamic.get_entry(s_DynamicIndex, s_DynamicTag, s_DynamicValue, s_DynamicStr))
                    continue;

                if (s_DynamicTag != ELFIO::DT_FLAGS)
                    continue;

                // TODO: Update the DT_FLAGS entry with
                // ELFIO::DF_TEXTREL
            }
        }
    }

    // Add the dynlib segment and section
    ELFIO::section* s_DynlibSection = s_InputElf.sections.add(".dynlibdata");
    s_DynlibSection->set_type(ELFIO::SHT_PROGBITS);
    s_DynlibSection->set_flags(ELFIO::SHF_STRINGS); // This is 0
    s_DynlibSection->set_addr_align(0x10);

    s_DynlibSection->set_data(reinterpret_cast<const char *>(s_FinalData.data()), s_FinalData.size());

    // Add the new segment (program header)
    ELFIO::segment* s_DynlibSegment = s_InputElf.segments.add();
    s_DynlibSegment->set_type(PT_SCE_DYNLIBDATA); // PT_SCE_DYNLIBDATA
    s_DynlibSegment->set_virtual_address(0);
    s_DynlibSegment->set_physical_address(0);
    s_DynlibSegment->set_flags(ELFIO::PF_R);
    s_DynlibSegment->set_align(0x10);
    s_DynlibSegment->add_section_index(s_DynlibSection->get_index(), s_DynlibSection->get_addr_align());

    // Update the ELF type
    s_InputElf.set_type(s_ElfType);

    // Validate the ELF is somewhat correct
    if (auto s_ValidationLog = s_InputElf.validate(); !s_ValidationLog.empty() && g_Verbose)
        std::cout << std::format("{}info: validation returned ({}).{}", KINFO, s_ValidationLog, KNRM) << std::endl;

    // Save the output elf file
    if (!s_InputElf.save(s_OutputFilePath)) {
        std::cerr << std::format("{}err: could not save output elf.{}", KERROR, KNRM) << std::endl;
        return -8;
    }
    return 0;
}

std::vector<std::shared_ptr<ElfInfo>> LoadLibraries(const std::filesystem::path& p_Path)
{
    std::error_code s_Error;
    std::vector<std::shared_ptr<ElfInfo>> s_Libraries;

    // Handle the case where no Library path was provided
    if (p_Path.empty()) {
        return s_Libraries;
    }

    // Check if the path exists
    if (!std::filesystem::exists(p_Path)) {
        std::cerr << std::format("{}err: The path '{}' does not exist.{}", KERROR, p_Path.string(), KNRM) << std::endl;
        return s_Libraries;
    }

    // Check if the path is a directory
    if (!std::filesystem::is_directory(p_Path)) {
        std::cerr << std::format("{}err: The path '{}' is not a directory.{}", KERROR, p_Path.string(), KNRM) << std::endl;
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

    std::array<unsigned char, 20> out{};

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

bool GetSceElfType(const ELFIO::elfio &p_Elf, ELFIO::Elf_Half& p_DeterminedType) {
    const auto s_InputElfType = p_Elf.get_type();
    const auto s_SegmentCount = p_Elf.segments.size();

    const auto s_EntryPoint = p_Elf.get_entry();

    bool s_InterpFound = false;
    bool s_DynamicFound = false;

    // Check if this is an ET_REL
    if (s_InputElfType == ELFIO::ET_REL && s_SegmentCount == 0) {
        p_DeterminedType = ELFIO::DT_REL;
        std::cout << std::format("{}warn: input elf is of type DT_REL, this is not normal and should be checked.{}", KWARN, KNRM) << std::endl;
        return true;
    }

    for (auto s_SegmentIndex = 0; s_SegmentIndex < s_SegmentCount; ++s_SegmentIndex) {
        const auto& s_Segment = p_Elf.segments[s_SegmentIndex];

        switch (s_Segment->get_type()) {
            case ELFIO::PT_DYNAMIC:
                s_DynamicFound = true;
                break;
            case ELFIO::PT_INTERP:
                s_InterpFound = true;
                break;
            default:
                break;
        }
    }

    // Check for static executable
    if (s_InputElfType == ELFIO::ET_EXEC && !s_InterpFound && !s_DynamicFound) {
        std::cout << std::format("{}info: Input ELF type mapped to ET_SCE_EXEC.{}", KINFO, KNRM) << std::endl;
        p_DeterminedType = ET_SCE_EXEC;
        return true;
    }

    // Check for dynamic executable
    // Dynamic ET_EXEC has a fixed absolute VA at link type
    // This means the kernel *must* load at the exact address
    // The loader maps in/resolves shared libraries, but the executable itself doesn't move
    // ASLR cannot apply to executables own code/data only to the stack, heap, shared librares
    if (s_InputElfType == ELFIO::ET_EXEC && s_InterpFound && s_DynamicFound) {
        std::cout << std::format("{}info: Input ELF type mapped to ET_SCE_EXEC_ASLR.{}", KINFO, KNRM) << std::endl;
        p_DeterminedType = ET_SCE_EXEC_ASLR; // Is this correct?
        return true;
    }

    // Check for PIE/ASLR executable
    if (s_InputElfType == ELFIO::ET_DYN && s_DynamicFound && s_EntryPoint != 0) {
        std::cout << std::format("{}info: Input ELF type mapped to ET_SCE_EXEC_ASLR.{}", KINFO, KNRM) << std::endl;
        p_DeterminedType = ET_SCE_EXEC_ASLR;
        return true;
    }

    // Check for shared library
    if (s_InputElfType == ELFIO::ET_DYN && s_DynamicFound && s_EntryPoint == 0) {
        std::cout << std::format("{}info: Input ELF type mapped to ET_SCE_DYNAMIC.{}", KINFO, KNRM) << std::endl;
        p_DeterminedType = ET_SCE_DYNAMIC;
        return true;
    }

    // We could not automatically determine the elf type
    std::cerr << std::format("{}err: could not auto-determine elf type.{}", KERROR, KNRM) << std::endl;

    return false;
}
