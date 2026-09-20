#include <iostream>
#include <filesystem>
#include <format>
#include <map>
#include <random>
#include <openssl/sha.h>
#include <argh/argh.h>
#include <LIEF/LIEF.hpp> // #include <LIEF/LIEF.hpp> // https://lief.re/doc/latest/formats/elf/index.html


#include "ElfInfo.h"
#include "ModuleLibraryMapping.h"
#include "SceHeaders.h"
#include "Config.h"
#include "Utils.h"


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

void PrintHelp();
bool ParseConfig(const argh::parser &p_ArgParser, Config& p_Config);
void ParseInputLibraries(const Config& p_Config, std::vector<std::shared_ptr<ElfInfo>>& p_SharedObjectFiles);

// SLOP: One entry per unique stub symbol the input ELF actually references (see PLAN.md Phase 2).
struct ReferencedImport {
    std::string Name;
    bool IsFunction;
};

std::map<std::string, std::string> g_FunctionModuleMap;
std::map<std::string, std::vector<std::string>> g_ModuleLibraryMap;
bool g_Verbose = false;

std::vector<std::shared_ptr<ElfInfo>> LoadLibraries(const std::filesystem::path& p_Path);

bool ParseConfig(const argh::parser &p_ArgParser, Config& p_Config) {
    // Hold our arguments
    std::string s_InputFilePath;
    std::string s_OutputFilePath;
    std::string s_LibraryPath;
    std::string s_OverridesPath;
    std::string s_ProjectName;

    // Check to see if no arguments were passed
    if (p_ArgParser.params().empty()) {
        PrintHelp();
        return false;
    }

    // Check for help
    if (p_ArgParser[{"-h", "--help"}]) {
        PrintHelp();
        return false;
    }

    // Check for verbosity flag
    if (p_ArgParser[{"-v", "--verbose"}])
        g_Verbose = true;

    // Get the input file path
    if (!(p_ArgParser({"-i", "--input"}) >> s_InputFilePath)) {
        std::cerr << std::format("{}err: input file path is required with -i or --input.{}", KERROR, KNRM) << std::endl;
        return false;
    } else {
        // Validate that the input file exists
        if (!std::filesystem::exists(s_InputFilePath)) {
            std::cerr << std::format("{}err: input file ({}) does not exist.{}", KERROR, s_InputFilePath, KNRM) << std::endl;
            return false;
        }
    }

    // Get the output file path
    if (!(p_ArgParser({"-o", "--output"}) >> s_OutputFilePath)) {
        std::cerr << std::format("{}err: output file path is required with -o or --output.{}", KERROR, KNRM) << std::endl;
        return false;
    }

    // Get the library path
    if (!(p_ArgParser({"-l", "--library-path"}) >> s_LibraryPath)) {
        std::cout << std::format("{}warn: no library path is found, are you sure this is intended behavior?{}", KWARN, KNRM) << std::endl;
    } else {
        // Validate that the library path exists
        if (!std::filesystem::is_directory(s_LibraryPath)) {
            std::cerr << std::format("{}err: library path ({}) does not exist.{}", KERROR, s_LibraryPath, KNRM) << std::endl;
            return false;
        }
    }

    // Get the overrides path
    if (!(p_ArgParser({"-r", "--overrides-path"}) >> s_OverridesPath)) {
        if (g_Verbose)
            std::cout << std::format("{}info: no overrides file provided.{}", KINFO, KNRM) << std::endl;
    } else {
        // Validate that the overrides file exists
        if (!std::filesystem::exists(s_OverridesPath)) {
            std::cerr << std::format("{}err: overrides file ({}) does not exist.{}", KERROR, s_OverridesPath, KNRM) << std::endl;
            return false;
        }
    }

    // Get the executable type
    std::string s_OutputExecutableType;
    Config::ExecutableType s_ExecutableType = Config::ExecutableType::None;
    if (!(p_ArgParser({"-t", "--type"}) >> s_OutputExecutableType)) {
        std::cerr << std::format("{}err: format type not specified, must be eboot/prx.{}", KERROR, KNRM);
        return false;
    }

    // Conver to lowercase
    std::ranges::transform(s_OutputExecutableType, s_OutputExecutableType.begin(), ::tolower);

    // Check if we have a prx or eboot and set the value accordingly, this will be required later on
    if (s_OutputExecutableType == "prx")
        s_ExecutableType = Config::ExecutableType::Prx;
    else if (s_OutputExecutableType == "eboot")
        s_ExecutableType = Config::ExecutableType::Eboot;
    else {
        std::cerr << std::format("{}err: format type ({}) is unrecognized.{}", KERROR, s_OutputExecutableType, KNRM);
        return false;
    }

    // Get the optional project name
    if (!(p_ArgParser({"-p", "--project-name"}) >> s_ProjectName)) {
        std::cerr << std::format("{}info: no project name specified, defaulting to file name.{}", KINFO, KNRM) << std::endl;
        s_ProjectName = "OpenOrbisProject"; // TODO: Implement
    }

    p_Config.InputFilePath = s_InputFilePath;
    p_Config.InputLibraryPath = s_LibraryPath;
    p_Config.OutputFilePath = s_OutputFilePath;
    p_Config.OverridesFilePath = s_OverridesPath;
    p_Config.ProjectName = s_ProjectName;
    p_Config.Type = s_ExecutableType;

    return true;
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
void ParseInputLibraries(const Config& p_Config, std::vector<std::shared_ptr<ElfInfo>>& p_SharedObjectFiles) {
    // Check to see if the input path is empty
    if (p_Config.InputLibraryPath.empty()) {
        std::cout << std::format("{}warn: The path '{}' contains no libraries.{}", KWARN, p_Config.InputLibraryPath, KNRM) << std::endl;
        return;
    }

    // Load all of our shared libraries
    const auto s_SharedObjectFiles= LoadLibraries(std::filesystem::path(p_Config.InputLibraryPath));

    // Check to see if there were no libraries loaded
    if (s_SharedObjectFiles.empty()) {
        // If the library path is not empty, display a warning
        if (!p_Config.InputLibraryPath.empty())
            std::cout << std::format("{}warn: The path '{}' contains no libraries.{}", KWARN, p_Config.InputLibraryPath, KNRM) << std::endl;
    }
    else {
        // Parse all the shared library files
        for (const auto& s_SharedLibraryInfo : s_SharedObjectFiles) {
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

#if defined(CDEBUG)
    if (g_Verbose) {
        std::cout << "Module : Library Pairs" << std::endl;
        for (const auto& s_ElfInfo : s_SharedObjectFiles) {
            std::cout << std::format("\t{} : {}", s_ElfInfo->GetModuleName(), s_ElfInfo->GetLibraryName()) << std::endl;
        }
    }
#endif

    // Set our output shared object files list
    p_SharedObjectFiles = s_SharedObjectFiles;
}

// TIP To <b>Run</b> code, press <shortcut actionId="Run"/> or click the <icon src="AllIcons.Actions.Execute"/> icon in the gutter.
int main(int p_ArgCount, char* p_Args[])
{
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
    Config s_Config;

    // Parse the configuration file from the command line
    if (!ParseConfig(cmdl, s_Config)) {
        return 0;
    }

    // Parse input libraries
    std::vector<std::shared_ptr<ElfInfo>> s_SharedObjectFiles;
    ParseInputLibraries(s_Config, s_SharedObjectFiles);

    // Open our input elf for reading
    ElfInfo s_InputElfInfo(s_Config.InputFilePath);
    auto& s_InputElf = s_InputElfInfo.GetElfFile();

    auto s_ElfType = static_cast<uint16_t>(LIEF::ELF::Header::FILE_TYPE::NONE);
    if (!Utils::GetSceElfType(s_InputElf, s_ElfType)) {
        std::cerr << std::format("{}err: could not determine elf type.{}", KERROR, KNRM) << std::endl;
        return -7;
    }

    // SLOP: Collect every stub import the input ELF actually references. Since the input ELF is
    // linked against stool's per-symbol archives, a stub symbol only ends up defined here if
    // something actually called/referenced it - no disassembly/call-graph analysis needed (see
    // PLAN.md's "Open decision" section).
    std::vector<ReferencedImport> s_ReferencedImports;
    for (const LIEF::ELF::Symbol& s_InputElfSymbol : s_InputElf.symbols()) {
        if (!ElfInfo::IsStubSymbol(s_InputElfSymbol))
            continue;

        const auto& s_Name = s_InputElfSymbol.name();
        if (std::ranges::find_if(s_ReferencedImports, [&](const auto& p_Import) { return p_Import.Name == s_Name; }) != s_ReferencedImports.end())
            continue;

        s_ReferencedImports.push_back({ s_Name, s_InputElfSymbol.type() == LIEF::ELF::Symbol::TYPE::FUNC });
    }

    if (g_Verbose) {
        std::cout << std::format("{}info: found {} referenced import(s).{}", KINFO, s_ReferencedImports.size(), KNRM) << std::endl;
        for (const auto& s_Import : s_ReferencedImports)
            std::cout << std::format("\t{} ({}){}", s_Import.Name, s_Import.IsFunction ? "function" : "object", KNRM) << std::endl;
    }

    auto s_NeededLibraries = s_InputElfInfo.GetNeededLibraries(); // Gets the list of the library minus the .so extension
    std::vector<std::string> s_FilteredNeededLibraries;

    // Since we only have library names, we have to figure out which modules they are in

    // Restrict our search list
    /*std::vector<std::shared_ptr<ElfInfo>> s_FilteredSharedLibraries;
    for (const auto& s_SharedObjectInfo : s_SharedObjectFiles) {
        // Get the module name
        const auto s_ModuleName = s_SharedObjectInfo->GetModuleName(); // TODO: Should this be library name?
        if (s_ModuleName.empty()) {
            std::cerr << std::format("{}err: shared object file: ({}) does not have a module name.{}", KERROR, s_SharedObjectInfo->GetFileLocation(), KNRM) << std::endl;
            continue;
        }

        if (std::ranges::find(s_NeededLibraries, s_ModuleName) != s_NeededLibraries.end())
            s_FilteredSharedLibraries.emplace_back(s_SharedObjectInfo);
    }*/

    // Now we have an entire list of MODULES that contain our required library name
    // This list may not contain the function we need in said module
    // An example of this is having 2 libc's, libc.so and libc_setjmp.so
    // Only one of them contains the actual function that we are looking for so we would need to filter down more

    // Create some lambdas for use later
    /*auto name_and_module_match = [](const std::shared_ptr<ModuleLibraryMapping> &p_Mapping, const std::string &p_SymbolName, const std::string &p_ModuleName) {
        return p_Mapping->GetModule() == p_ModuleName && p_Mapping->GetName() == p_SymbolName;
    };*/

    // Create a new library mapping
    /*std::vector<std::shared_ptr<ModuleLibraryMapping>> s_ModuleLibraryMappings;

    // Iterate all functions that are in the input elf
    auto s_InputElfImportedFunctions = s_InputElfInfo.GetImportedFunctions();

    // For each of our functions names in the input elf
    for (const auto& s_ImportSymbol : s_InputElfImportedFunctions) {

        // Collect every (module, library) that actually defines this symbol before
        // committing to a mapping. A symbol name alone doesn't guarantee a single
        // module owns it (e.g. it may be re-declared across libc.so and
        // libc_setjmp.so, or genuinely exported by more than one module), so we can't
        // safely create a mapping the moment we see the first textual match.
        std::vector<std::shared_ptr<ElfInfo>> s_MatchingLibraries;

        for (auto& s_FilteredSharedLibrary : s_FilteredSharedLibraries) {
            // Functions
            const auto s_ModuleExportedFunctions = s_FilteredSharedLibrary->GetExportedFunctions();
            if (std::ranges::find(s_ModuleExportedFunctions, s_ImportSymbol) != s_ModuleExportedFunctions.end())
                s_MatchingLibraries.emplace_back(s_FilteredSharedLibrary);

            // Data/objects
            const auto s_SharedObjectObjectSymbols = s_FilteredSharedLibrary->GetExportedObjects();
            if (std::ranges::find(s_SharedObjectObjectSymbols, s_ImportSymbol) != s_SharedObjectObjectSymbols.end())
                s_MatchingLibraries.emplace_back(s_FilteredSharedLibrary);
        }

        if (s_MatchingLibraries.empty())
            continue;

        // Determine how many distinct modules claim this symbol
        std::vector<std::string> s_CandidateModules;
        for (const auto& s_Lib : s_MatchingLibraries) {
            const auto s_ModuleName = s_Lib->GetModuleName();
            if (!std::ranges::contains(s_CandidateModules, s_ModuleName))
                s_CandidateModules.emplace_back(s_ModuleName);
        }

        if (s_CandidateModules.size() > 1) {
            std::cout << std::format("{}warn: {} is defined in {} different modules, using '{}'.{}",
                KWARN, s_ImportSymbol, s_CandidateModules.size(), s_CandidateModules.front(), KNRM) << std::endl;
        }

        // Pick the first module that claims this symbol as the canonical one; only
        // libraries belonging to that module become candidates for the mapping.
        // TODO: this is a first-found heuristic - revisit once overrides (see -r/--overrides-path) are honored.
        const auto& s_ChosenModule = s_CandidateModules.front();

        auto s_Mapping = std::make_shared<ModuleLibraryMapping>(s_ImportSymbol, s_ChosenModule);
        for (const auto& s_Lib : s_MatchingLibraries) {
            if (s_Lib->GetModuleName() != s_ChosenModule)
                continue;

            if (g_Verbose)
                std::cout << std::format("{}info: found {} in Module: ({}) Library ({}).{}", KINFO, s_ImportSymbol, s_Lib->GetModuleName(), s_Lib->GetLibraryName(), KNRM) << std::endl;

            s_Mapping->GetLibraries().emplace_back(s_Lib);
        }

        // Exactly one mapping is ever created per unique import symbol, so there is no
        // way for the same symbol to appear twice in s_ModuleLibraryMappings.
        s_ModuleLibraryMappings.emplace_back(std::move(s_Mapping));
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
*/
    for (const auto& s_ImportedFunction : s_InputElfInfo.GetImportedFunctions()) {

    }
    // Hold the final data
    std::vector<uint8_t> s_SceSpecialData;

    // Generate a new fingerprint
    auto s_Fingerprint = std::string("OPENORBIS-HOMEBREW-ROCKS"); // GenerateFingerprint();

    /*
     *dynlibdata based on elfs
     * Fingerprint (done)
     * Align 8 (done)
     * Dynstr
     *  .prx list, library list, compiled file path, project name, nids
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
    Utils::WriteToBuffer(s_SceSpecialData, s_Fingerprint.data(), s_Fingerprint.size());

    // Align to 8 bytes
    Utils::Align(s_SceSpecialData, 8);

    // Save the start of the module list
    const auto s_ModuleListStartOffset = s_SceSpecialData.size();

    // Hold module list data (each module name + .prx)
    std::vector<uint8_t> s_ModuleListData;
    std::map<std::string, uint64_t> s_ModuleListOffsets; // ModuleName, Offset

    // Hold library list data (library name, no extension)
    std::vector<uint8_t> s_LibraryListData;
    std::map<std::string, uint64_t> s_LibraryListOffsets;

    // List of libraries in order
    std::vector<std::string> s_ParsedLibraryOrder;

    // Track the DT_SCE_IMPORT_LIB and DT_SCE_IMPORT_LIB_ATTR's
    std::vector<LIEF::ELF::DynamicEntry> s_SceImportEntries;

    // Track the DT_SCE_NEEDED_MODULE
    std::vector<LIEF::ELF::DynamicEntry> s_SceNeededModules;
/*
    // Iterate each of the modules and create the table
    for (auto& s_ModuleNameWithoutExtension : s_ModuleOrder) {
        auto s_ModuleNameWithExtension = s_ModuleNameWithoutExtension + ".prx";

        // Track this for later for our DT_SCE_IMPORT_LIB
        s_ModuleListOffsets.insert_or_assign(s_ModuleNameWithoutExtension, s_ModuleListData.size());

        // Add the data to our range
        Utils::WriteToBuffer(s_ModuleListData, s_ModuleNameWithExtension.data(), s_ModuleNameWithExtension.size());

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

                Utils::WriteToBuffer(s_LibraryListData, s_LibraryName.data(), s_LibraryName.size());
                s_LibraryListData.push_back(0);
            }
        }
    }

    // A starting zero
    s_SceSpecialData.push_back(0);

    // Add the module list data
    Utils::WriteToBuffer(s_SceSpecialData, s_ModuleListData.data(), s_ModuleListData.size());

    // Add the library list data
    auto s_LibraryListStartOffset = s_SceSpecialData.size();
    Utils::WriteToBuffer(s_SceSpecialData, s_LibraryListData.data(), s_LibraryListData.size());

    // Add the file path
    auto s_FilePathStartOffset = s_SceSpecialData.size();
    Utils::WriteToBuffer(s_SceSpecialData, s_Config.InputFilePath.data(), s_Config.InputFilePath.size());
    s_SceSpecialData.push_back(0);

    // Add the project name
    Utils::WriteToBuffer(s_SceSpecialData, s_Config.ProjectName.data(), s_Config.ProjectName.size());
    s_SceSpecialData.push_back(0);

    // Hold NID data <nid>#<library id>#<module id>
    std::vector<uint8_t> s_ImportIdData;

    // TODO: BUG: There is an issue where _init_env shows up twice, even though it's only there once
    // There's something broken in the logic below.
    // You may just want to re-write it cleanly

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
        auto s_ModuleIndexEncoded = Utils::EncodeIndex(s_ModuleIndex + 1);

        // Get the library index encoded (starts at 0)
        auto s_LibraryIndexEncoded = Utils::EncodeIndex(s_LibraryIndex);

        // Get the import (NID) name
        std::string s_ImportIdName = s_Mapping->GetName();
        auto s_ImportId = Utils::EncodeName(s_ImportIdName);

        // Create the final chain
        auto s_FinalOutput = std::format("{}#{}#{}", s_ImportId, s_LibraryIndexEncoded, s_ModuleIndexEncoded);

        // Add to our import id table, with null terminator
        Utils::WriteToBuffer(s_ImportIdData, s_FinalOutput.data(), s_FinalOutput.size());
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

        // TODO: Fix this shit
        LIEF::ELF::DynamicEntry s_SceNeededModule;
        s_SceNeededModule.tag(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_NEEDED_MODULE));
        s_SceNeededModule.value(s_ModuleInfo.Value);

        if (std::ranges::find_if(s_SceNeededModules, [&](const auto& p_Dyn) {
            return p_Dyn.tag() == s_SceNeededModule.tag() && p_Dyn.value() == s_SceNeededModule.value();
        }) == s_SceNeededModules.end())
            s_SceNeededModules.push_back(s_SceNeededModule);


        // Create a new library info (which will fit inside d_ptr)
        SceLibraryInfo s_LibraryInfo =
        {
            .NameOffset = static_cast<uint32_t>(s_LibraryNameOffset),
            .Version = 1,
            .Id = static_cast<uint16_t>(s_LibraryIndex + 1)
        };

        LIEF::ELF::DynamicEntry s_SceImportLib;
        s_SceImportLib.tag(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_IMPORT_LIB));
        s_SceImportLib.value(s_LibraryInfo.Value);

        SceLibAttribute s_SceImportLibAttribute =
            {
            .Attribute = 0x9,
            .Alignment = 0x0,
            .Id = static_cast<uint16_t>(s_LibraryIndex + 1)
        };

        LIEF::ELF::DynamicEntry s_SceImportLibAttr;
        s_SceImportLibAttr.tag(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_IMPORT_LIB_ATTR));
        s_SceImportLibAttr.value(s_SceImportLibAttribute.Value);

        s_SceImportEntries.push_back(s_SceImportLib);
        s_SceImportEntries.push_back(s_SceImportLibAttr);
    }

    // Write our nid table
    Utils::WriteToBuffer(s_SceSpecialData, s_ImportIdData.data(), s_ImportIdData.size());

#if defined(CDEBUG)
    std::ofstream("dynlibdata_step1.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_SceSpecialData.data()), static_cast<std::streamsize>(s_SceSpecialData.size()));
    std::ofstream("moduletable.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ModuleListData.data()), static_cast<std::streamsize>(s_ModuleListData.size()));
    std::ofstream("librarytable.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_LibraryListData.data()), static_cast<std::streamsize>(s_LibraryListData.size()));
    std::ofstream("importids.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ImportIdData.data()), static_cast<std::streamsize>(s_ImportIdData.size()));
#endif

    // After the end of dynstr align by 8
    Utils::Align(s_SceSpecialData, 8);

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

    // Get the sections count
    const auto s_InputElfSectionsCount = s_InputElf.sections().size();

    // TODO: Handle symbol table after the NIDs

    std::vector<uint8_t> s_SymbolData;

    // TODO: Add the no type entry
    /*ELFIO::Elf64_Sym s_NoTypeSym = {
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
    WriteToBuffer(s_SymbolData, &s_SectionEntrySym, sizeof(s_SectionEntrySym));*/

    // Add external symbol entries
    /*for (auto s_InputSectionIndex = 0; s_InputSectionIndex < s_InputElfSectionsCount; s_InputSectionIndex++) {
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
    }*/

#if defined(CDEBUG)
    std::ofstream("symboldata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_SymbolData.data()), static_cast<std::streamsize>(s_SymbolData.size()));
#endif



    // Add the Dynamic Symbols
    Utils::WriteToBuffer(s_SceSpecialData, s_SymbolData.data(), s_SymbolData.size());

    // Handle the DT_SCE_* entries
    LIEF::ELF::DynamicEntry s_SceStrTabEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_STRTAB), s_ModuleListStartOffset);
    LIEF::ELF::DynamicEntry s_SceSymTabEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_SYMTAB), 0); // TODO: Implement
    LIEF::ELF::DynamicEntry s_SceHashSzEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_HASHSZ), 0); // TODO: Implement
    LIEF::ELF::DynamicEntry s_SceSymTabSzEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_SYMTABSZ), 0); // TODO: Implement
    LIEF::ELF::DynamicEntry s_ScePltGotEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_PLTGOT), 0);

    LIEF::ELF::DynamicEntry s_SceJmpRelEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_JMPREL), 0);
    LIEF::ELF::DynamicEntry s_ScePltRelSzEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_PLTRELSZ), 0);
    LIEF::ELF::DynamicEntry s_ScePltRelEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_PLTREL), 0);

    LIEF::ELF::DynamicEntry s_SceRelaEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_RELA), 0);
    LIEF::ELF::DynamicEntry s_SceRelaSzEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_RELASZ), 0);

    LIEF::ELF::DynamicEntry s_SceRelaEntEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_RELAENT), 0);
    LIEF::ELF::DynamicEntry s_SceSymEntEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_SYMENT), 0);

    LIEF::ELF::DynamicEntry s_SceModuleInfoEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_MODULE_INFO), 0);
    LIEF::ELF::DynamicEntry s_SceModuleAttrEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_MODULE_ATTR), 0);

    LIEF::ELF::DynamicEntry s_SceFileNameEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_FILENAME), 0);

    LIEF::ELF::DynamicEntry s_SceFingerprintEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_FINGERPRINT), 0);
/*
#if defined(CDEBUG)
    std::ofstream("importiddata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ImportIdData.data()), static_cast<std::streamsize>(s_ImportIdData.size()));
    std::ofstream("dynlibdata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_SceSpecialData.data()), static_cast<std::streamsize>(s_SceSpecialData.size()));
#endif
*/

    // TODO: Iterate all sections
    /*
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
    }*/

    // Create the custom segment (.sce_special) with the custom content
    LIEF::ELF::Segment s_SceSpecialSegment;
    s_SceSpecialSegment.type(static_cast<LIEF::ELF::Segment::TYPE>(PT_SCE_DYNLIBDATA));
    s_SceSpecialSegment.add(LIEF::ELF::Segment::FLAGS::R);
    s_SceSpecialSegment.alignment(0x10);

    // SCE Comment
    LIEF::ELF::Segment s_SceCommentSegment;
    s_SceCommentSegment.type(static_cast<LIEF::ELF::Segment::TYPE>(PT_SCE_COMMENT));
    s_SceCommentSegment.add(LIEF::ELF::Segment::FLAGS::NONE);
    s_SceCommentSegment.alignment(0x10);

    // SCE Version
    LIEF::ELF::Segment s_SceVersionSegment;
    s_SceVersionSegment.type(static_cast<LIEF::ELF::Segment::TYPE>(PT_SCE_VERSION));
    s_SceVersionSegment.add(LIEF::ELF::Segment::FLAGS::NONE);
    s_SceVersionSegment.alignment(0x10);

    // SCE Dynamic Library Data
    /*LIEF::ELF::Section s_Section(".sce_special", LIEF::ELF::Section::TYPE::PROGBITS);
    s_Section.add(LIEF::ELF::Section::FLAGS::ALLOC);
    s_Section.content(std::vector<uint8_t>());
    s_Section.alignment(0x4000);*/

    // SCE Process Param
    LIEF::ELF::Section s_ParamSection;
    if (s_Config.Type == Config::ExecutableType::Prx) {
        s_ParamSection = LIEF::ELF::Section(".sce_module_param", static_cast<LIEF::ELF::Section::TYPE>(PT_SCE_MODULE_PARAM));
    } else if (s_Config.Type == Config::ExecutableType::Eboot) {
        s_ParamSection = LIEF::ELF::Section(".sce_process_param", static_cast<LIEF::ELF::Section::TYPE>(PT_SCE_PROC_PARAM));
    }


    // Update the ELF type
    // s_InputElf.set_type(s_ElfType);



    // Save the output elf file
    s_InputElfInfo.GetElfFile().write(s_Config.OutputFilePath);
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
