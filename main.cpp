#include <iostream>
#include <fstream>
#include <iterator>
#include <filesystem>
#include <format>
#include <algorithm>
#include <cstring>
#include <map>
#include <random>
#include <openssl/sha.h>
#include <argh/argh.h>
#include <nlohmann/json.hpp>
#include <LIEF/LIEF.hpp> // #include <LIEF/LIEF.hpp> // https://lief.re/doc/latest/formats/elf/index.html


#include "ElfInfo.h"
#include "SceHeaders.h"
#include "Config.h"
#include "Utils.h"
#include "Layout.h"

#if defined(_WIN32)
#include <Windows.h>
#endif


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

// SLOP: A -r/--overrides-path entry forcing a specific symbol to resolve to a specific
// (module, library) instead of the first-found heuristic (see PLAN.md Phase 3).
struct ImportOverride {
    std::string Module;
    std::string Library;
};

// SLOP: A referenced import fully resolved to the (module, library, NID) that will go into the
// sce_special buffer (see PLAN.md Phase 3/4).
struct ResolvedImport {
    std::string SymbolName;
    bool IsFunction;
    std::string Module;
    std::string Library;
    std::string Nid;
};

// SLOP: a PRX's own exported symbol (IMPLEMENT_PRX.md work item D) - real shndx/value/size, unlike
// imports' all-zero placeholders.
struct ExportedSymbol {
    std::string Name;
    bool IsFunction;
    uint16_t Shndx;
    uint64_t Value;
    uint64_t Size;
};

// SLOP: A standard on-disk Elf64_Sym entry (PLAN.md Phase 7 - DT_SCE_SYMTAB is a completely
// standard Elf64_Sym array, no custom layout). Defined by hand rather than reused from elsewhere:
// checked both options first - <elf.h> isn't portable to every platform this project's paths
// suggest it may need to build on (e.g. Windows), and while LIEF does define an equivalent struct,
// it lives in its private/unstable src/ELF/structures.inc, not the public include/LIEF/ API, so
// depending on it would mean relying on a third-party library's internal implementation detail
// with no stability guarantee. Matches this codebase's existing convention of hand-defining raw
// on-disk structs in SceHeaders.h instead. Packed defensively (this struct's field widths don't
// actually need it - 4+1+1+2+8+8 already sums to a naturally 8-aligned 24 bytes - but
// SceLibAttribute's silent padding bug earlier is reason enough to not assume).
#pragma pack(push, 1)
struct Elf64Sym {
    uint32_t st_name;
    uint8_t st_info;
    uint8_t st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};
#pragma pack(pop)
static_assert(sizeof(Elf64Sym) == 0x18, "Elf64Sym must be exactly 0x18 bytes (DT_SCE_SYMENT)");

// SLOP: A standard on-disk Elf64_Rela entry (PLAN.md Phase 8 - DT_SCE_JMPREL/DT_SCE_RELA are
// standard Elf64_Rela arrays, no custom layout). Same rationale as Elf64Sym above for defining
// this by hand instead of reusing LIEF's private one.
#pragma pack(push, 1)
struct Elf64Rela {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t r_addend;
};
#pragma pack(pop)
static_assert(sizeof(Elf64Rela) == 0x18, "Elf64Rela must be exactly 0x18 bytes (DT_SCE_RELAENT)");

// On-disk Elf64_Phdr / Elf64_Dyn, for patching the written output (FinalizeDynamicSection).
#pragma pack(push, 1)
struct Elf64Phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};
struct Elf64Dyn {
    int64_t d_tag;
    uint64_t d_val;
};
#pragma pack(pop)
static_assert(sizeof(Elf64Phdr) == 0x38, "Elf64Phdr must be exactly 0x38 bytes");
static_assert(sizeof(Elf64Dyn) == 0x10, "Elf64Dyn must be exactly 0x10 bytes");

bool FinalizeDynamicSection(const std::string& p_Path, const std::map<std::string, uint64_t>& p_NeededOffsets);

bool LoadOverrides(const std::filesystem::path& p_Path, std::map<std::string, ImportOverride>& p_Overrides);

std::map<std::string, std::string> g_FunctionModuleMap;
std::map<std::string, std::vector<std::string>> g_ModuleLibraryMap;
bool g_Verbose = false;

std::vector<std::shared_ptr<ElfInfo>> LoadLibraries(const std::filesystem::path& p_Path);

// Reads a whole string parameter; operator>> would stop at the first space (e.g. in a path)
bool GetStringParam(const argh::parser& p_ArgParser, std::initializer_list<const char* const> p_Names, std::string& p_Value) {
    auto s_Stream = p_ArgParser(p_Names);
    if (!s_Stream)
        return false;

    p_Value = s_Stream.str();
    return true;
}

void PrintLayoutIssues(const std::vector<LayoutIssue>& p_Issues, const char* p_Prefix = "") {
    for (const auto& s_Issue : p_Issues) {
        std::cerr << std::format("{}warn: {}{}.{}{}", KWARN, p_Prefix, s_Issue.Message,
            s_Issue.Fix.empty() ? "" : std::format(" {}.", s_Issue.Fix), KNRM) << std::endl;
    }
}

bool HasLayoutIssue(const std::vector<LayoutIssue>& p_Issues) {
    return std::ranges::any_of(p_Issues, &LayoutIssue::AffectsLayout);
}

// A PRX export: a defined (not imported) GLOBAL FUNC/OBJECT dynamic symbol
bool IsExportedSymbol(const LIEF::ELF::Symbol& p_Symbol) {
    const auto s_Type = p_Symbol.type();
    return !p_Symbol.is_imported() &&
        p_Symbol.binding() == LIEF::ELF::Symbol::BINDING::GLOBAL &&
        (s_Type == LIEF::ELF::Symbol::TYPE::FUNC || s_Type == LIEF::ELF::Symbol::TYPE::OBJECT);
}

// --check-layout: run the layout checks on one file and exit. A finished OELF (SCE e_type) gets
// the output checks, with its type taken from e_type; any other ELF gets the input checks for -t.
int RunCheckLayout(const argh::parser& p_ArgParser) {
    std::string s_Path;
    if (!GetStringParam(p_ArgParser, {"-i", "--input"}, s_Path) || !std::filesystem::exists(s_Path)) {
        std::cerr << std::format("{}err: --check-layout needs an existing -i/--input file.{}", KERROR, KNRM) << std::endl;
        return -1;
    }

    auto s_Elf = LIEF::ELF::Parser::parse(s_Path);
    if (s_Elf == nullptr) {
        std::cerr << std::format("{}err: could not parse {}.{}", KERROR, s_Path, KNRM) << std::endl;
        return -1;
    }

    uint16_t s_EType = 0;
    {
        std::ifstream s_File(s_Path, std::ios::binary);
        s_File.seekg(0x10);
        s_File.read(reinterpret_cast<char*>(&s_EType), sizeof(s_EType));
    }

    std::vector<LayoutIssue> s_Issues;
    if (s_EType == ET_SCE_EXEC || s_EType == ET_SCE_EXEC_ASLR || s_EType == ET_SCE_DYNAMIC) {
        const auto s_Type = s_EType == ET_SCE_DYNAMIC ? Config::ExecutableType::Prx : Config::ExecutableType::Eboot;
        s_Issues = Layout::CheckOutputLayout(*s_Elf, s_Type, nullptr, false);
    } else {
        std::string s_TypeName = "eboot";
        p_ArgParser({"-t", "--type"}) >> s_TypeName;
        const auto s_Type = s_TypeName == "prx" ? Config::ExecutableType::Prx : Config::ExecutableType::Eboot;
        size_t s_Exports = 0;
        for (const auto& s_Symbol : s_Elf->dynamic_symbols())
            s_Exports += IsExportedSymbol(s_Symbol) ? 1 : 0;
        s_Issues = Layout::CheckInputLayout(*s_Elf, s_Type, s_Exports);
    }

    PrintLayoutIssues(s_Issues);
    if (s_Issues.empty())
        std::cout << std::format("{}info: {}: layout OK.{}", KINFO, s_Path, KNRM) << std::endl;

    return s_Issues.empty() ? 0 : 1;
}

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
    if (!GetStringParam(p_ArgParser, {"-i", "--input"}, s_InputFilePath)) {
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
    if (!GetStringParam(p_ArgParser, {"-o", "--output"}, s_OutputFilePath)) {
        std::cerr << std::format("{}err: output file path is required with -o or --output.{}", KERROR, KNRM) << std::endl;
        return false;
    }

    // Get the library path
    if (!GetStringParam(p_ArgParser, {"-l", "--library-path"}, s_LibraryPath)) {
        std::cout << std::format("{}warn: no library path is found, are you sure this is intended behavior?{}", KWARN, KNRM) << std::endl;
    } else {
        // Validate that the library path exists
        if (!std::filesystem::is_directory(s_LibraryPath)) {
            std::cerr << std::format("{}err: library path ({}) does not exist.{}", KERROR, s_LibraryPath, KNRM) << std::endl;
            return false;
        }
    }

    // Get the overrides path
    if (!GetStringParam(p_ArgParser, {"-r", "--overrides-path"}, s_OverridesPath)) {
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
    if (!GetStringParam(p_ArgParser, {"-p", "--project-name"}, s_ProjectName)) {
#if defined(CDEBUG)
        s_ProjectName = "OpenOrbisProject";
#else
        s_ProjectName = std::filesystem::path(s_OutputFilePath).stem().string();
#endif
        std::cerr << std::format("{}info: no project name specified, defaulting to '{}'.{}", KINFO, s_ProjectName, KNRM) << std::endl;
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

    std::cout << "\t--check-layout -i <file> [-t <eboot/prx>]" << std::endl;
    std::cout << "\t\tOnly check a file's segment layout and exit (1 if anything is reported)." << std::endl;
    std::cout << "\t\tA finished OELF gets the output checks; any other ELF the input checks for -t." << std::endl;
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

// SLOP: Loads the -r/--overrides-path JSON file, e.g.
// {"sceKernelOpen": {"module": "libkernel", "library": "libkernel"}}
bool LoadOverrides(const std::filesystem::path& p_Path, std::map<std::string, ImportOverride>& p_Overrides) {
    std::ifstream s_File(p_Path);
    if (!s_File) {
        std::cerr << std::format("{}err: could not open overrides file ({}).{}", KERROR, p_Path.string(), KNRM) << std::endl;
        return false;
    }

    nlohmann::json s_Json;
    try {
        s_File >> s_Json;
    } catch (const nlohmann::json::parse_error& p_Error) {
        std::cerr << std::format("{}err: failed to parse overrides file ({}): {}.{}", KERROR, p_Path.string(), p_Error.what(), KNRM) << std::endl;
        return false;
    }

    if (!s_Json.is_object()) {
        std::cerr << std::format("{}err: overrides file ({}) must be a JSON object.{}", KERROR, p_Path.string(), KNRM) << std::endl;
        return false;
    }

    for (const auto& [s_Symbol, s_Entry] : s_Json.items()) {
        if (!s_Entry.contains("module") || !s_Entry.contains("library")) {
            std::cerr << std::format("{}err: overrides entry for '{}' is missing 'module' or 'library'.{}", KERROR, s_Symbol, KNRM) << std::endl;
            return false;
        }

        p_Overrides[s_Symbol] = ImportOverride{ s_Entry.at("module").get<std::string>(), s_Entry.at("library").get<std::string>() };
    }

    return true;
}

// TIP To <b>Run</b> code, press <shortcut actionId="Run"/> or click the <icon src="AllIcons.Actions.Execute"/> icon in the gutter.
int main(int p_ArgCount, char* p_Args[])
{
    #if defined(_WIN32)
    // Requested by red_prig
    auto s_ConsoleHandle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (s_ConsoleHandle != INVALID_HANDLE_VALUE)
    {
        DWORD s_ConsoleMode = 0;
        if (GetConsoleMode(s_ConsoleHandle, &s_ConsoleMode)) 
            SetConsoleMode(s_ConsoleHandle, s_ConsoleMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        
    }

    s_ConsoleHandle = GetStdHandle(STD_ERROR_HANDLE);
    if (s_ConsoleHandle != INVALID_HANDLE_VALUE)
    {
        DWORD s_ConsoleMode = 0;
        if (GetConsoleMode(s_ConsoleHandle, &s_ConsoleMode)) 
            SetConsoleMode(s_ConsoleHandle, s_ConsoleMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        
    }
    #endif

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

    if (cmdl[{"--check-layout"}])
        return RunCheckLayout(cmdl);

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

    // The output self-check compares against the PT_LOADs as linked
    const auto s_InputLoads = Layout::SnapshotLoads(s_InputElf);
    const bool s_InputHasParam = s_InputElf.get_section(s_Config.Type == Config::ExecutableType::Prx ? ".sce_module_param" : ".sce_process_param") != nullptr;

    // LIEF moves .dynamic into a new PT_LOAD if the final entries outgrow this
    const auto* s_InputDynamic = s_InputElf.get(LIEF::ELF::Segment::TYPE::DYNAMIC);
    const uint64_t s_OriginalDynamicSize = s_InputDynamic != nullptr ? s_InputDynamic->physical_size() : 0;

    auto s_ElfType = static_cast<uint16_t>(LIEF::ELF::Header::FILE_TYPE::NONE);
    if (!Utils::GetSceElfType(s_InputElf, s_Config.Type, s_ElfType)) {
        std::cerr << std::format("{}err: could not determine elf type.{}", KERROR, KNRM) << std::endl;
        return -7;
    }

    // SLOP: Collect every stub import the input ELF actually references. The input ELF is now
    // linked against stool's real per-library shared objects (<library>_stub.so, ET_DYN - not
    // statically-linked stub archives, see PLAN.md's "Ground truth: the Phase 8 shortcut is real"),
    // so a referenced import shows up as an ordinary UNDEFINED GLOBAL symbol in .dynsym - exactly
    // what the real linker left unresolved for the loader to satisfy against each DT_NEEDED
    // <library>_stub.so. Same underlying principle as before (a symbol only appears here if
    // something actually referenced it - stool's per-symbol split means unreferenced library
    // symbols never enter the link at all), just read from .dynsym instead of a defined local
    // symbol's section name, since there's no local stub body anymore to carry that section.
    std::vector<ReferencedImport> s_ReferencedImports;
    for (const LIEF::ELF::Symbol& s_DynSymbol : s_InputElf.dynamic_symbols()) {
        if (!s_DynSymbol.is_imported())
            continue;

        if (s_DynSymbol.binding() != LIEF::ELF::Symbol::BINDING::GLOBAL)
            continue;

        const auto s_Type = s_DynSymbol.type();
        if (s_Type != LIEF::ELF::Symbol::TYPE::FUNC && s_Type != LIEF::ELF::Symbol::TYPE::OBJECT)
            continue;

        const auto& s_Name = s_DynSymbol.name();
        if (std::ranges::find_if(s_ReferencedImports, [&](const auto& p_Import) { return p_Import.Name == s_Name; }) != s_ReferencedImports.end())
            continue;

        s_ReferencedImports.push_back({ s_Name, s_Type == LIEF::ELF::Symbol::TYPE::FUNC });
    }

    if (g_Verbose) {
        std::cout << std::format("{}info: found {} referenced import(s).{}", KINFO, s_ReferencedImports.size(), KNRM) << std::endl;
        for (const auto& s_Import : s_ReferencedImports)
            std::cout << std::format("\t{} ({}){}", s_Import.Name, s_Import.IsFunction ? "function" : "object", KNRM) << std::endl;
    }

    // SLOP: PRX exports - defined (not undefined) GLOBAL FUNC/OBJECT symbols. Inverse of the
    // import scan above.
    std::vector<ExportedSymbol> s_ExportedSymbols;
    if (s_Config.Type == Config::ExecutableType::Prx) {
        for (const LIEF::ELF::Symbol& s_DynSymbol : s_InputElf.dynamic_symbols()) {
            if (!IsExportedSymbol(s_DynSymbol))
                continue;

            s_ExportedSymbols.push_back({
                s_DynSymbol.name(), s_DynSymbol.type() == LIEF::ELF::Symbol::TYPE::FUNC,
                static_cast<uint16_t>(s_DynSymbol.shndx()), s_DynSymbol.value(), s_DynSymbol.size()
            });
        }

        if (g_Verbose) {
            std::cout << std::format("{}info: found {} exported symbol(s).{}", KINFO, s_ExportedSymbols.size(), KNRM) << std::endl;
            for (const auto& s_Export : s_ExportedSymbols)
                std::cout << std::format("\t{} ({}){}", s_Export.Name, s_Export.IsFunction ? "function" : "object", KNRM) << std::endl;
        }
    }

    const auto s_InputIssues = Layout::CheckInputLayout(s_InputElf, s_Config.Type, s_ExportedSymbols.size());
    PrintLayoutIssues(s_InputIssues);
    bool s_InputLayoutOk = !HasLayoutIssue(s_InputIssues);

    // Grow the program header table into the file gap after a PT_LOAD (the R E segment, with
    // ps4_*.ld) instead of LIEF's default PIE_SHIFT, which moves everything after the table by
    // 0x1000 and breaks 16 KiB alignment. Must run before anything adds a segment. On failure
    // LIEF falls back to PIE_SHIFT; CheckInputLayout has already warned about that.
    const bool s_PhdrRoomPredicted = Layout::HasRoomForPhdrTable(s_InputElf);
    const bool s_PhdrRelocated = s_InputElf.relocate_phdr_table(LIEF::ELF::Binary::PHDR_RELOC::SEGMENT_GAP) != 0;
    if (s_PhdrRelocated != s_PhdrRoomPredicted)
        std::cerr << std::format("{}warn: internal: program header table relocation {} but the layout check predicted it would {}.{}",
            KWARN, s_PhdrRelocated ? "succeeded" : "failed", s_PhdrRoomPredicted ? "succeed" : "fail", KNRM) << std::endl;

    // SLOP: Load overrides (if any) before resolving imports, so ambiguous symbols can be
    // user-resolved instead of falling back to the deterministic-but-arbitrary first-found pick.
    std::map<std::string, ImportOverride> s_Overrides;
    if (!s_Config.OverridesFilePath.empty()) {
        if (!LoadOverrides(s_Config.OverridesFilePath, s_Overrides))
            return -8;
    }

    // SLOP: Resolve each referenced import to a single (module, library, NID) by searching every
    // loaded stub .so directly. There is no DT_NEEDED-based restriction here (unlike the old dead
    // code this replaces) - a statically-linked input ELF has no DT_NEEDED entries pointing at
    // our stub libraries in the first place (confirmed empirically against stub_sample).
    std::vector<ResolvedImport> s_ResolvedImports;
    for (const auto& s_Import : s_ReferencedImports) {
        // Collect every stub ElfInfo that actually exports this symbol
        std::vector<std::shared_ptr<ElfInfo>> s_MatchingLibraries;
        for (const auto& s_SharedObjectInfo : s_SharedObjectFiles) {
            const auto s_Exports = s_Import.IsFunction ? s_SharedObjectInfo->GetExportedFunctions() : s_SharedObjectInfo->GetExportedObjects();
            if (std::ranges::find(s_Exports, s_Import.Name) != s_Exports.end())
                s_MatchingLibraries.emplace_back(s_SharedObjectInfo);
        }

        if (s_MatchingLibraries.empty()) {
            std::cerr << std::format("{}warn: {} is referenced but was not found in any library on the -l path; it will be omitted.{}", KWARN, s_Import.Name, KNRM) << std::endl;
            continue;
        }

        // Determine distinct candidate modules
        std::vector<std::string> s_CandidateModules;
        for (const auto& s_Lib : s_MatchingLibraries) {
            const auto s_ModuleName = s_Lib->GetModuleName();
            if (!std::ranges::contains(s_CandidateModules, s_ModuleName))
                s_CandidateModules.emplace_back(s_ModuleName);
        }

        std::string s_ChosenModule;
        std::string s_ChosenLibrary;

        if (const auto s_OverrideIt = s_Overrides.find(s_Import.Name); s_OverrideIt != s_Overrides.end()) {
            s_ChosenModule = s_OverrideIt->second.Module;
            s_ChosenLibrary = s_OverrideIt->second.Library;

            const auto s_Found = std::ranges::find_if(s_MatchingLibraries, [&](const auto& p_Lib) {
                return p_Lib->GetModuleName() == s_ChosenModule && p_Lib->GetLibraryName() == s_ChosenLibrary;
            });

            if (s_Found == s_MatchingLibraries.end()) {
                std::cerr << std::format("{}err: override for {} points at module '{}' library '{}', which does not export it.{}",
                    KERROR, s_Import.Name, s_ChosenModule, s_ChosenLibrary, KNRM) << std::endl;
                return -9;
            }
        } else {
            if (s_CandidateModules.size() > 1) {
                std::ranges::sort(s_CandidateModules);
                std::cout << std::format("{}warn: {} is defined in {} different modules, using '{}'. Use -r/--overrides-path to choose explicitly.{}",
                    KWARN, s_Import.Name, s_CandidateModules.size(), s_CandidateModules.front(), KNRM) << std::endl;
            }

            s_ChosenModule = s_CandidateModules.front();

            // Narrow to libraries within the chosen module, then pick deterministically -
            // don't depend on filesystem iteration order from LoadLibraries.
            std::vector<std::string> s_CandidateLibraries;
            for (const auto& s_Lib : s_MatchingLibraries) {
                if (s_Lib->GetModuleName() != s_ChosenModule)
                    continue;

                if (!std::ranges::contains(s_CandidateLibraries, s_Lib->GetLibraryName()))
                    s_CandidateLibraries.emplace_back(s_Lib->GetLibraryName());
            }
            std::ranges::sort(s_CandidateLibraries);
            s_ChosenLibrary = s_CandidateLibraries.front();
        }

        const auto s_LibraryInfoIt = std::ranges::find_if(s_MatchingLibraries, [&](const auto& p_Lib) {
            return p_Lib->GetModuleName() == s_ChosenModule && p_Lib->GetLibraryName() == s_ChosenLibrary;
        });

        const auto s_Nid = (*s_LibraryInfoIt)->GetNidForSymbol(s_Import.Name);
        if (!s_Nid) {
            std::cerr << std::format("{}err: could not read NID for {} from module '{}' library '{}'.{}",
                KERROR, s_Import.Name, s_ChosenModule, s_ChosenLibrary, KNRM) << std::endl;
            return -10;
        }

        if (g_Verbose)
            std::cout << std::format("{}info: {} resolved to module '{}' library '{}' nid '{}'.{}", KINFO, s_Import.Name, s_ChosenModule, s_ChosenLibrary, *s_Nid, KNRM) << std::endl;

        s_ResolvedImports.push_back({ s_Import.Name, s_Import.IsFunction, s_ChosenModule, s_ChosenLibrary, *s_Nid });
    }

    // SLOP: Sanity checks - exactly one libkernel* module (a module with multiple libraries,
    // e.g. libkernel + libkernel_pre250mmap, is still one module and does not trip this), warn
    // if no libkernel/libc found.
    std::vector<std::string> s_EncounteredModules;
    for (const auto& s_Resolved : s_ResolvedImports) {
        if (!std::ranges::contains(s_EncounteredModules, s_Resolved.Module))
            s_EncounteredModules.emplace_back(s_Resolved.Module);
    }

    std::vector<std::string> s_LibKernelModules;
    for (const auto& s_ModuleName : s_EncounteredModules) {
        auto s_Lower = s_ModuleName;
        std::ranges::transform(s_Lower, s_Lower.begin(), [](unsigned char c) { return std::tolower(c); });
        if (s_Lower.starts_with("libkernel"))
            s_LibKernelModules.emplace_back(s_ModuleName);
    }

    if (s_LibKernelModules.size() > 1) {
        std::cerr << std::format("{}err: you cannot link 2 kinds of libkernel into the same project.{}", KERROR, KNRM) << std::endl;
        return -5;
    }

    if (s_LibKernelModules.empty())
        std::cout << std::format("{}warn: no libkernel was found.{}", KWARN, KNRM) << std::endl;

    const auto s_LibcIt = std::ranges::find(s_EncounteredModules, std::string("libc"));
    if (s_LibcIt == s_EncounteredModules.end())
        std::cout << std::format("{}warn: no libc was found.{}", KWARN, KNRM) << std::endl;

    // SLOP: Order modules libkernel-first, libc-second, remaining modules in first-encountered
    // order; libraries follow the first module they belong to, in first-encountered order.
    std::vector<std::string> s_ModuleOrder;
    if (!s_LibKernelModules.empty())
        s_ModuleOrder.emplace_back(s_LibKernelModules.front());

    if (s_LibcIt != s_EncounteredModules.end() && !std::ranges::contains(s_ModuleOrder, *s_LibcIt))
        s_ModuleOrder.emplace_back(*s_LibcIt);

    for (const auto& s_ModuleName : s_EncounteredModules) {
        if (!std::ranges::contains(s_ModuleOrder, s_ModuleName))
            s_ModuleOrder.emplace_back(s_ModuleName);
    }

    std::vector<std::string> s_LibraryOrder;
    for (const auto& s_ModuleName : s_ModuleOrder) {
        for (const auto& s_Resolved : s_ResolvedImports) {
            if (s_Resolved.Module != s_ModuleName)
                continue;

            if (!std::ranges::contains(s_LibraryOrder, s_Resolved.Library))
                s_LibraryOrder.emplace_back(s_Resolved.Library);
        }
    }

    if (g_Verbose) {
        std::cout << KINFO << "info: module order:";
        for (const auto& s_ModuleName : s_ModuleOrder)
            std::cout << " " << s_ModuleName;
        std::cout << KNRM << std::endl;

        std::cout << KINFO << "info: library order:";
        for (const auto& s_LibraryName : s_LibraryOrder)
            std::cout << " " << s_LibraryName;
        std::cout << KNRM << std::endl;
    }

    // SLOP: the PRX's own exported library gets the next sequential library id after every import
    // library - confirmed against example_Project2.prx (2 import libs id 0/1, export lib id 2).
    const auto s_ExportLibraryIndex = s_LibraryOrder.size();

    // Hold the final data
    std::vector<uint8_t> s_SceSpecialData;

    // Generate a new fingerprint
#if defined(CDEBUG)
    auto s_Fingerprint = std::string("OPENORBIS-HOMEBREW-ROCKS"); // exactly 0x18 bytes, no padding needed
#else
    auto s_Fingerprint = Utils::GenerateFingerprint();
#endif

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

    // Add the fingerprint to our final dynamic library data
    Utils::WriteToBuffer(s_SceSpecialData, s_Fingerprint.data(), s_Fingerprint.size());

    // Align to 8 bytes
    Utils::Align(s_SceSpecialData, 8);

    // SLOP: DT_SCE_STRTAB points at this offset (the leading empty string below) - every
    // NameOffset field built in later sections is relative to it, not to the segment start
    // (confirmed against the reference OELF, see PLAN.md ground-truth point 6).
    const auto s_ModuleListStartOffset = s_SceSpecialData.size();

    // Hold module list data (each module name + .prx)
    std::vector<uint8_t> s_ModuleListData;
    std::map<std::string, uint64_t> s_ModuleListOffsets; // ModuleName, Offset (within s_SceSpecialData)

    for (const auto& s_ModuleName : s_ModuleOrder) {
        // Track this for later - the DT_NEEDED rewrite points here (Section 5/6)
        s_ModuleListOffsets.insert_or_assign(s_ModuleName, s_ModuleListStartOffset + 1 + s_ModuleListData.size());

        auto s_ModuleNameWithExtension = s_ModuleName + ".prx";
        Utils::WriteToBuffer(s_ModuleListData, s_ModuleNameWithExtension.data(), s_ModuleNameWithExtension.size());
        s_ModuleListData.push_back(0);
    }

    // SLOP: Bare-name table (no .prx) - one entry per module name and per library name, deduped
    // across both, since DT_SCE_NEEDED_MODULE and DT_SCE_IMPORT_LIB's NameOffset fields both point
    // in here (PLAN.md ground-truth point 6). When a module's own name differs from every library
    // it uses (e.g. module libkernel importing only from library libkernel_pre250mmap), both
    // strings end up written separately - the single-library-per-module reference sample couldn't
    // confirm this case, so this is the conservative superset that covers it.
    std::vector<uint8_t> s_LibraryListData;
    std::map<std::string, uint64_t> s_BareNameOffsets; // ModuleName or LibraryName, Offset (within s_SceSpecialData)

    // A starting zero (the empty string DT_SCE_STRTAB points at)
    s_SceSpecialData.push_back(0);

    // Add the module list data
    Utils::WriteToBuffer(s_SceSpecialData, s_ModuleListData.data(), s_ModuleListData.size());

    // Add the bare-name table
    auto s_LibraryListStartOffset = s_SceSpecialData.size();
    for (const auto& s_ModuleName : s_ModuleOrder) {
        if (s_BareNameOffsets.contains(s_ModuleName))
            continue;

        s_BareNameOffsets.insert_or_assign(s_ModuleName, s_LibraryListStartOffset + s_LibraryListData.size());
        Utils::WriteToBuffer(s_LibraryListData, s_ModuleName.data(), s_ModuleName.size());
        s_LibraryListData.push_back(0);
    }
    for (const auto& s_LibraryName : s_LibraryOrder) {
        if (s_BareNameOffsets.contains(s_LibraryName))
            continue;

        s_BareNameOffsets.insert_or_assign(s_LibraryName, s_LibraryListStartOffset + s_LibraryListData.size());
        Utils::WriteToBuffer(s_LibraryListData, s_LibraryName.data(), s_LibraryName.size());
        s_LibraryListData.push_back(0);
    }
    Utils::WriteToBuffer(s_SceSpecialData, s_LibraryListData.data(), s_LibraryListData.size());

    // SLOP: Absolute path to the input ELF, forward-slash-normalized to match the reference
    // toolchain's output even on Windows (Config.InputFilePath is whatever the user typed on -i).
    auto s_AbsoluteInputPath = std::filesystem::absolute(s_Config.InputFilePath).string();
    std::ranges::replace(s_AbsoluteInputPath, '\\', '/');

    // Add the file path
    auto s_FilePathStartOffset = s_SceSpecialData.size();
    Utils::WriteToBuffer(s_SceSpecialData, s_AbsoluteInputPath.data(), s_AbsoluteInputPath.size());
    s_SceSpecialData.push_back(0);

    // Add the project name
    auto s_ProjectNameStartOffset = s_SceSpecialData.size();
    Utils::WriteToBuffer(s_SceSpecialData, s_Config.ProjectName.data(), s_Config.ProjectName.size());
    s_SceSpecialData.push_back(0);

    // SLOP: Group resolved imports by library (itself already module-grouped via s_LibraryOrder)
    // so the NID table below is written in the same module/library order as the lists above.
    // Section 6/7's DT_SCE_SYMTAB reuses this exact order.
    std::vector<ResolvedImport> s_OrderedResolvedImports;
    for (const auto& s_LibraryName : s_LibraryOrder) {
        for (const auto& s_Resolved : s_ResolvedImports) {
            if (s_Resolved.Library == s_LibraryName)
                s_OrderedResolvedImports.push_back(s_Resolved);
        }
    }

    // Hold NID data <nid>#<library id>#<module id>
    std::vector<uint8_t> s_ImportIdData;

    // SLOP: Tracks each entry's offset within s_ImportIdData (rebased to absolute once appended
    // below) and the actual string written - Section 6's DT_SCE_SYMTAB/DT_SCE_HASH need both
    // (st_name offset, and the name itself for hashing) per entry, in this same order.
    std::vector<uint64_t> s_ImportIdOffsets;
    std::vector<std::string> s_ImportIdStrings;

    for (const auto& s_Resolved : s_OrderedResolvedImports) {
        const auto s_ModuleIndexIt = std::ranges::find(s_ModuleOrder, s_Resolved.Module);
        const auto s_ModuleIndex = static_cast<std::size_t>(s_ModuleIndexIt - s_ModuleOrder.begin());

        const auto s_LibraryIndexIt = std::ranges::find(s_LibraryOrder, s_Resolved.Library);
        const auto s_LibraryIndex = static_cast<std::size_t>(s_LibraryIndexIt - s_LibraryOrder.begin());

        // The index into the library list starts at 0, and the index into the module list starts at 1
        const auto s_ModuleIndexEncoded = Utils::EncodeIndex(static_cast<uint32_t>(s_ModuleIndex + 1));
        const auto s_LibraryIndexEncoded = Utils::EncodeIndex(static_cast<uint32_t>(s_LibraryIndex));

        auto s_FinalOutput = std::format("{}#{}#{}", s_Resolved.Nid, s_LibraryIndexEncoded, s_ModuleIndexEncoded);

        s_ImportIdOffsets.push_back(s_ImportIdData.size());
        s_ImportIdStrings.push_back(s_FinalOutput);

        // Add to our import id table, with null terminator
        Utils::WriteToBuffer(s_ImportIdData, s_FinalOutput.data(), s_FinalOutput.size());
        s_ImportIdData.push_back(0);
    }

    // SLOP: export NID entries use module=EncodeIndex(0) ('A', the real self module id) instead
    // of index+1 - confirmed against example_Project2.prx.
    for (const auto& s_Export : s_ExportedSymbols) {
        const auto s_Nid = Utils::EncodeName(s_Export.Name);
        auto s_FinalOutput = std::format("{}#{}#{}", s_Nid, Utils::EncodeIndex(static_cast<uint32_t>(s_ExportLibraryIndex)), Utils::EncodeIndex(0));

        s_ImportIdOffsets.push_back(s_ImportIdData.size());
        s_ImportIdStrings.push_back(s_FinalOutput);

        Utils::WriteToBuffer(s_ImportIdData, s_FinalOutput.data(), s_FinalOutput.size());
        s_ImportIdData.push_back(0);
    }

    // Write our nid table
    const auto s_ImportIdDataBase = s_SceSpecialData.size();
    Utils::WriteToBuffer(s_SceSpecialData, s_ImportIdData.data(), s_ImportIdData.size());
    for (auto& s_Offset : s_ImportIdOffsets)
        s_Offset += s_ImportIdDataBase;

#if defined(CDEBUG)
    std::ofstream("dynlibdata_step1.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_SceSpecialData.data()), static_cast<std::streamsize>(s_SceSpecialData.size()));
    std::ofstream("moduletable.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ModuleListData.data()), static_cast<std::streamsize>(s_ModuleListData.size()));
    std::ofstream("librarytable.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_LibraryListData.data()), static_cast<std::streamsize>(s_LibraryListData.size()));
    std::ofstream("importids.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ImportIdData.data()), static_cast<std::streamsize>(s_ImportIdData.size()));
#endif

    // After the end of dynstr align by 8
    Utils::Align(s_SceSpecialData, 8);

    // SLOP: Per-item DT_SCE_* dynamic entries (PLAN.md Phase 6). All NameOffset fields are
    // STRTAB-relative, i.e. relative to s_ModuleListStartOffset (== DT_SCE_STRTAB's value).

    // DT_SCE_NEEDED_MODULE - one per module, in module order
    std::vector<LIEF::ELF::DynamicEntry> s_SceNeededModules;
    for (std::size_t s_ModuleIndex = 0; s_ModuleIndex < s_ModuleOrder.size(); ++s_ModuleIndex) {
        const auto& s_ModuleName = s_ModuleOrder[s_ModuleIndex];

        SceModuleInfo s_ModuleInfo = {
            .NameOffset = static_cast<uint32_t>(s_BareNameOffsets[s_ModuleName] - s_ModuleListStartOffset),
            .VersionMinor = 1,
            .VersionMajor = 1,
            .Id = static_cast<uint16_t>(s_ModuleIndex + 1)
        };

        s_SceNeededModules.emplace_back(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_NEEDED_MODULE), s_ModuleInfo.Value);
    }

    // DT_SCE_IMPORT_LIB / DT_SCE_IMPORT_LIB_ATTR - one pair per library, in library order.
    // Library index is 0-based (confirmed against the reference OELF - PLAN.md ground-truth
    // point 7; the original dead code's "+1" here was a bug).
    std::vector<LIEF::ELF::DynamicEntry> s_SceImportEntries;
    for (std::size_t s_LibraryIndex = 0; s_LibraryIndex < s_LibraryOrder.size(); ++s_LibraryIndex) {
        const auto& s_LibraryName = s_LibraryOrder[s_LibraryIndex];

        SceLibraryInfo s_LibraryInfo = {
            .NameOffset = static_cast<uint32_t>(s_BareNameOffsets[s_LibraryName] - s_ModuleListStartOffset),
            .Version = 1,
            .Id = static_cast<uint16_t>(s_LibraryIndex)
        };
        s_SceImportEntries.emplace_back(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_IMPORT_LIB), s_LibraryInfo.Value);

        SceLibAttribute s_SceImportLibAttribute = {
            .Attribute = 0x9,
            .Alignment = 0x0,
            .Id = static_cast<uint16_t>(s_LibraryIndex)
        };
        s_SceImportEntries.emplace_back(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_IMPORT_LIB_ATTR), s_SceImportLibAttribute.Value);
    }

    // DT_SCE_EXPORT_LIB / DT_SCE_EXPORT_LIB_ATTR - the PRX's own exported library. NameOffset
    // reuses the project name string (same offset as DT_SCE_MODULE_INFO's own name) rather than a
    // new bare-name-table entry - confirmed identical in both real PRX samples. Attribute = 0x1,
    // not IMPORT_LIB_ATTR's 0x9.
    std::vector<LIEF::ELF::DynamicEntry> s_SceExportEntries;
    if (!s_ExportedSymbols.empty()) {
        const SceLibraryInfo s_ExportLibraryInfo = {
            .NameOffset = static_cast<uint32_t>(s_ProjectNameStartOffset - s_ModuleListStartOffset),
            .Version = 1,
            .Id = static_cast<uint16_t>(s_ExportLibraryIndex)
        };
        s_SceExportEntries.emplace_back(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_EXPORT_LIB), s_ExportLibraryInfo.Value);

        const SceLibAttribute s_ExportLibAttribute = {
            .Attribute = 0x1,
            .Alignment = 0,
            .Id = static_cast<uint16_t>(s_ExportLibraryIndex)
        };
        s_SceExportEntries.emplace_back(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_EXPORT_LIB_ATTR), s_ExportLibAttribute.Value);
    }

    // DT_NEEDED (standard tag) - one per module, <name>.prx string. These replace whatever
    // DT_NEEDED entries the input ELF originally had (pointing at stool's build-time-only
    // <library>_stub.so files) - Section 8 splices them into the output ELF's .dynamic section.
    //
    // SLOP: originally built as plain LIEF::ELF::DynamicEntry(TAG::NEEDED, precomputed offset)
    // objects, reusing DT_SCE_STRTAB as the string base the same way every DT_SCE_* NameOffset
    // does (PLAN.md ground-truth point 6 - there's no separate standard .dynstr in the real
    // reference OELF). That crashed: LIEF's builder unconditionally downcasts every
    // TAG::NEEDED-tagged entry to DynamicEntryLibrary when computing .dynstr's size
    // (ExeLayout::dynstr_size(), which every Binary::write() goes through, tag-matching alone -
    // not real RTTI), and a plain DynamicEntry object doesn't actually have the string field that
    // downcast assumes exists, so it read garbage heap memory as a string length and threw
    // std::bad_alloc trying to allocate ~93TB. DynamicEntryLibrary's value is always
    // builder-computed from its name() (Value is fixed at construction to 0, not settable), so
    // there is no way to make its d_val land in DT_SCE_STRTAB via this path.
    // LIEF therefore writes these into its own .dynstr; FinalizeDynamicSection() repoints them
    // into DT_SCE_STRTAB (and restores module order) in the written file.
    std::vector<LIEF::ELF::DynamicEntryLibrary> s_NeededEntries;
    for (const auto& s_ModuleName : s_ModuleOrder) {
        s_NeededEntries.emplace_back(s_ModuleName + ".prx");
    }

    if (g_Verbose) {
        for (std::size_t s_Index = 0; s_Index < s_SceNeededModules.size(); ++s_Index) {
            SceModuleInfo s_Decoded{ .Value = s_SceNeededModules[s_Index].value() };
            std::cout << std::format("{}info: DT_SCE_NEEDED_MODULE[{}] NameOffset=0x{:x} Version={}.{} Id={}.{}",
                KINFO, s_Index, s_Decoded.NameOffset, s_Decoded.VersionMajor, s_Decoded.VersionMinor, s_Decoded.Id, KNRM) << std::endl;
        }

        for (std::size_t s_Index = 0; s_Index < s_SceImportEntries.size(); s_Index += 2) {
            SceLibraryInfo s_DecodedLib{ .Value = s_SceImportEntries[s_Index].value() };
            SceLibAttribute s_DecodedAttr{ .Value = s_SceImportEntries[s_Index + 1].value() };
            std::cout << std::format("{}info: DT_SCE_IMPORT_LIB[{}] NameOffset=0x{:x} Version={} Id={}, DT_SCE_IMPORT_LIB_ATTR Attribute=0x{:x} Id={}{}",
                KINFO, s_Index / 2, s_DecodedLib.NameOffset, s_DecodedLib.Version, s_DecodedLib.Id, s_DecodedAttr.Attribute, s_DecodedAttr.Id, KNRM) << std::endl;
        }

        for (std::size_t s_Index = 0; s_Index < s_NeededEntries.size(); ++s_Index) {
            std::cout << std::format("{}info: DT_NEEDED[{}] (module '{}') name='{}'{}",
                KINFO, s_Index, s_ModuleOrder[s_Index], s_NeededEntries[s_Index].name(), KNRM) << std::endl;
        }
    }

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

    // SLOP: DT_SCE_SYMTAB - a standard Elf64_Sym array (PLAN.md Phase 7 - confirmed standard
    // format against the reference OELF, no custom layout). Entry 0 is the all-zero STN_UNDEF
    // placeholder, entry 1 is a STB_LOCAL/STT_SECTION placeholder, then one entry per resolved
    // import in the same order as the NID table (s_OrderedResolvedImports / s_ImportIdOffsets).
    std::vector<uint8_t> s_SymbolData;

    // SLOP: LIEF::ELF::Symbol::BINDING/TYPE are public, documented to match the standard
    // STB_xxx/STT_xxx ELF spec values (Symbol.hpp) - reused here instead of hand-rolled numeric
    // constants. (The raw Elf64_Sym byte layout itself has no public LIEF equivalent to reuse -
    // LIEF does define one, but only in its private/unstable src/ELF/structures.inc, not its
    // public API, so Elf64Sym above stays hand-defined.)
    constexpr auto ElfStInfo = [](LIEF::ELF::Symbol::BINDING p_Bind, LIEF::ELF::Symbol::TYPE p_Type) -> uint8_t {
        return static_cast<uint8_t>((static_cast<uint8_t>(p_Bind) << 4) | static_cast<uint8_t>(p_Type));
    };

    const Elf64Sym s_NoTypeSym = {};
    Utils::WriteToBuffer(s_SymbolData, &s_NoTypeSym, sizeof(s_NoTypeSym));

    const Elf64Sym s_SectionEntrySym = { .st_name = 0, .st_info = ElfStInfo(LIEF::ELF::Symbol::BINDING::LOCAL, LIEF::ELF::Symbol::TYPE::SECTION), .st_other = 0, .st_shndx = 0, .st_value = 0, .st_size = 0 };
    Utils::WriteToBuffer(s_SymbolData, &s_SectionEntrySym, sizeof(s_SectionEntrySym));

    for (std::size_t s_Index = 0; s_Index < s_OrderedResolvedImports.size(); ++s_Index) {
        const auto& s_Resolved = s_OrderedResolvedImports[s_Index];

        const Elf64Sym s_ImportSym = {
            .st_name = static_cast<uint32_t>(s_ImportIdOffsets[s_Index] - s_ModuleListStartOffset),
            .st_info = ElfStInfo(LIEF::ELF::Symbol::BINDING::GLOBAL, s_Resolved.IsFunction ? LIEF::ELF::Symbol::TYPE::FUNC : LIEF::ELF::Symbol::TYPE::OBJECT),
            .st_other = 0,
            .st_shndx = 0,
            .st_value = 0,
            .st_size = 0,
        };
        Utils::WriteToBuffer(s_SymbolData, &s_ImportSym, sizeof(s_ImportSym));
    }

    // SLOP: export symtab entries carry real shndx/value/size, unlike imports' placeholders -
    // remembered so Section 8's layout-shift patch can fix up st_value too.
    const auto s_ExportSymtabRelativeOffset = s_SymbolData.size();
    for (std::size_t s_Index = 0; s_Index < s_ExportedSymbols.size(); ++s_Index) {
        const auto& s_Export = s_ExportedSymbols[s_Index];

        const Elf64Sym s_ExportSym = {
            .st_name = static_cast<uint32_t>(s_ImportIdOffsets[s_OrderedResolvedImports.size() + s_Index] - s_ModuleListStartOffset),
            .st_info = ElfStInfo(LIEF::ELF::Symbol::BINDING::GLOBAL, s_Export.IsFunction ? LIEF::ELF::Symbol::TYPE::FUNC : LIEF::ELF::Symbol::TYPE::OBJECT),
            .st_other = 0,
            .st_shndx = s_Export.Shndx,
            .st_value = s_Export.Value,
            .st_size = s_Export.Size,
        };
        Utils::WriteToBuffer(s_SymbolData, &s_ExportSym, sizeof(s_ExportSym));
    }

#if defined(CDEBUG)
    std::ofstream("symboldata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_SymbolData.data()), static_cast<std::streamsize>(s_SymbolData.size()));
#endif

    Utils::Align(s_SceSpecialData, 8);
    const auto s_SymTabOffset = s_SceSpecialData.size();
    Utils::WriteToBuffer(s_SceSpecialData, s_SymbolData.data(), s_SymbolData.size());
    const auto s_SymTabSize = s_SymbolData.size();

    // SLOP: DT_SCE_HASH - a standard SysV [nbucket, nchain, bucket[], chain[]] hash table over
    // the symtab above. UNCONFIRMED against real Sony output: the structural layout and the fact
    // that empty-named placeholder entries participate in hashing were confirmed against the
    // reference OELF, but the exact hash function/nbucket-selection formula could not be
    // reproduced despite brute-forcing several hash functions (classic SysV elf_hash, GNU
    // djb2-style, plain djb2, FNV-1a), input strings (full "nid#lib#mod" vs bare NID), and
    // insertion orders against that file's actual bucket/chain arrays - none matched. What
    // follows is the standard, spec-correct SysV elf_hash algorithm and a best-effort nbucket
    // heuristic (nbucket = max(1, symbolCount / 4), which is the only formula that reproduced the
    // one known data point: 42 symbols -> 10 buckets). Revisit if a second, differently-sized
    // reference sample or real documentation becomes available.
    const auto s_ElfHash = [](std::string_view p_Name) -> uint32_t {
        uint32_t s_Hash = 0;
        for (const auto s_Char : p_Name) {
            s_Hash = (s_Hash << 4) + static_cast<uint8_t>(s_Char);
            const uint32_t s_High = s_Hash & 0xf0000000;
            if (s_High != 0)
                s_Hash ^= s_High >> 24;
            s_Hash &= ~s_High;
        }
        return s_Hash;
    };

    const auto s_SymbolCount = s_SymbolData.size() / sizeof(Elf64Sym);
    const uint32_t s_NBucket = static_cast<uint32_t>(std::max<std::size_t>(1, s_SymbolCount / 4));
    const uint32_t s_NChain = static_cast<uint32_t>(s_SymbolCount);

    std::vector<uint32_t> s_HashBuckets(s_NBucket, 0);
    std::vector<uint32_t> s_HashChain(s_NChain, 0);

    // Symbol names, in symtab order: entries 0 and 1 have no name (STRTAB offset 0, the empty
    // string); entries 2+ are the NID strings, reusing s_ImportIdStrings from the NID table above.
    for (uint32_t s_SymIndex = 0; s_SymIndex < s_NChain; ++s_SymIndex) {
        const std::string s_Name = s_SymIndex >= 2 ? s_ImportIdStrings[s_SymIndex - 2] : std::string();

        const auto s_Bucket = s_ElfHash(s_Name) % s_NBucket;
        s_HashChain[s_SymIndex] = s_HashBuckets[s_Bucket];
        s_HashBuckets[s_Bucket] = s_SymIndex;
    }

    std::vector<uint8_t> s_HashData;
    Utils::WriteToBuffer(s_HashData, &s_NBucket, sizeof(s_NBucket));
    Utils::WriteToBuffer(s_HashData, &s_NChain, sizeof(s_NChain));
    Utils::WriteToBuffer(s_HashData, s_HashBuckets.data(), s_HashBuckets.size() * sizeof(uint32_t));
    Utils::WriteToBuffer(s_HashData, s_HashChain.data(), s_HashChain.size() * sizeof(uint32_t));

#if defined(CDEBUG)
    std::ofstream("hashdata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_HashData.data()), static_cast<std::streamsize>(s_HashData.size()));
#endif

    Utils::Align(s_SceSpecialData, 8);
    const auto s_HashOffset = s_SceSpecialData.size();
    Utils::WriteToBuffer(s_SceSpecialData, s_HashData.data(), s_HashData.size());
    const auto s_HashSize = s_HashData.size();

    // SLOP: PLT/GOT/relocations (PLAN.md Phase 8) - the input ELF is now linked against stool's
    // real per-library shared objects instead of a static stub archive, so the standard linker
    // (lld) already built a correct .plt/.got.plt (byte-for-byte the same trampoline shape this
    // tool used to synthesize by hand, confirmed against two real Sony OELFs), a real .got for
    // object references, and real .rela.plt/.rela.dyn relocations pointing at them - confirmed by
    // direct prototyping (see PLAN.md's "Ground truth: the Phase 8 shortcut is real"). So this
    // reads that already-correct structure and re-tags it into DT_SCE_* form, instead of
    // allocating new sections and scanning/patching .text for E8/LEA byte patterns. Nothing here
    // adds a loaded section or moves anything else in the file, so (unlike the old approach, kept
    // commented out below for reference) no address goes stale partway through this section.

    // Map each resolved import's name to its DT_SCE_SYMTAB index (2 + position in
    // s_OrderedResolvedImports - same numbering DT_SCE_SYMTAB/DT_SCE_HASH use everywhere else).
    std::map<std::string, std::size_t> s_SceSymtabIndexByName;
    for (std::size_t s_Index = 0; s_Index < s_OrderedResolvedImports.size(); ++s_Index)
        s_SceSymtabIndexByName[s_OrderedResolvedImports[s_Index].SymbolName] = 2 + s_Index;

    constexpr auto ElfRInfo = [](uint32_t p_Sym, uint32_t p_Type) -> uint64_t {
        return (static_cast<uint64_t>(p_Sym) << 32) | p_Type;
    };

    // .plt/.got.plt/.got already exist - the real linker built them. Just read their real
    // addresses (.got is only used for the verbose log below - each relocation's own address()
    // is already the correct r_offset regardless of which section it falls in).
    auto* s_PltSectionPtr = s_InputElf.get_section(".plt");
    auto* s_GotPltSectionPtr = s_InputElf.get_section(".got.plt");
    auto* s_GotSectionPtr = s_InputElf.get_section(".got");
    const auto s_PltBase = s_PltSectionPtr ? s_PltSectionPtr->virtual_address() : 0;
    const auto s_GotPltBase = s_GotPltSectionPtr ? s_GotPltSectionPtr->virtual_address() : 0;
    const auto s_GotBase = s_GotSectionPtr ? s_GotSectionPtr->virtual_address() : 0;

    // SLOP: DT_SCE_JMPREL (PLAN.md Phase 8 step 2) - re-tag the real .rela.plt
    // R_X86_64_JUMP_SLOT entries the linker already built. r_offset is already a genuine
    // .got.plt slot address (no change needed); only r_sym is remapped, from "index into the
    // input ELF's own .dynsym" to "index into our DT_SCE_SYMTAB".
    const auto s_JumpSlotType = LIEF::ELF::Relocation::to_value(LIEF::ELF::Relocation::TYPE::X86_64_JUMP_SLOT);

    std::vector<uint8_t> s_JmpRelData;
    for (const LIEF::ELF::Relocation& s_Reloc : s_InputElf.pltgot_relocations()) {
        if (!s_Reloc.has_symbol()) {
            std::cerr << std::format("{}warn: .rela.plt has an entry with no symbol at 0x{:x}; skipping.{}", KWARN, s_Reloc.address(), KNRM) << std::endl;
            continue;
        }

        const auto& s_Name = s_Reloc.symbol()->name();
        const auto s_It = s_SceSymtabIndexByName.find(s_Name);
        if (s_It == s_SceSymtabIndexByName.end()) {
            std::cerr << std::format("{}warn: .rela.plt references {} which was not resolved to a module/library; it will not be usable.{}", KWARN, s_Name, KNRM) << std::endl;
            continue;
        }

        const Elf64Rela s_JmpRelEntry = {
            .r_offset = s_Reloc.address(),
            .r_info = ElfRInfo(static_cast<uint32_t>(s_It->second), s_JumpSlotType),
            .r_addend = 0,
        };
        Utils::WriteToBuffer(s_JmpRelData, &s_JmpRelEntry, sizeof(s_JmpRelEntry));
    }

    const auto s_FuncCount = s_JmpRelData.size() / sizeof(Elf64Rela);

#if defined(CDEBUG)
    std::ofstream("jmpreldata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_JmpRelData.data()), static_cast<std::streamsize>(s_JmpRelData.size()));
#endif

    Utils::Align(s_SceSpecialData, 8);
    const auto s_JmpRelOffset = s_SceSpecialData.size();
    Utils::WriteToBuffer(s_SceSpecialData, s_JmpRelData.data(), s_JmpRelData.size());
    const auto s_JmpRelSize = s_JmpRelData.size();

    if (g_Verbose) {
        std::cout << std::format("{}info: .plt at 0x{:x}, .got.plt at 0x{:x} (already built by the real linker), {} function import(s){}",
            KINFO, s_PltBase, s_GotPltBase, s_FuncCount, KNRM) << std::endl;
        for (std::size_t s_N = 0; s_N < s_FuncCount; ++s_N) {
            Elf64Rela s_Entry{};
            std::memcpy(&s_Entry, s_JmpRelData.data() + s_N * sizeof(Elf64Rela), sizeof(Elf64Rela));
            std::cout << std::format("{}info: DT_SCE_JMPREL[{}] r_offset=0x{:x} r_sym={} r_type={} r_addend={}{}",
                KINFO, s_N, s_Entry.r_offset, s_Entry.r_info >> 32, s_Entry.r_info & 0xffffffff, s_Entry.r_addend, KNRM) << std::endl;
        }
    }

    // SLOP: DT_SCE_RELA (PLAN.md Phase 8 step 3) - re-tag the real .rela.dyn entries the linker
    // already built. This handles both kinds of entries confirmed to live there (PLAN.md
    // ground-truth point 13): R_X86_64_GLOB_DAT (one per object import, r_sym remapped the same
    // way as JMPREL above) and R_X86_64_RELATIVE (ordinary PIE load-bias fixups, r_sym always 0,
    // copied through unchanged). Previously only GLOB_DAT was synthesized and RELATIVE entries
    // were merely flagged as "not yet merged" (PLAN.md's largest real-sample category, ~255k
    // entries there) - now that the real table is read directly instead of synthesizing GLOB_DAT
    // from scratch, RELATIVE entries are right there in the same pass, so merging them is no
    // longer extra work.
    const auto s_GlobDatType = LIEF::ELF::Relocation::to_value(LIEF::ELF::Relocation::TYPE::X86_64_GLOB_DAT);
    const auto s_RelativeType = LIEF::ELF::Relocation::to_value(LIEF::ELF::Relocation::TYPE::X86_64_RELATIVE);

    std::vector<uint8_t> s_RelaData;
    std::size_t s_GlobDatCount = 0;
    std::size_t s_RelativeCount = 0;

    for (const LIEF::ELF::Relocation& s_Reloc : s_InputElf.dynamic_relocations()) {
        const auto s_Type = LIEF::ELF::Relocation::to_value(s_Reloc.type());

        if (s_Type == s_RelativeType) {
            const Elf64Rela s_RelaEntry = {
                .r_offset = s_Reloc.address(),
                .r_info = ElfRInfo(0, s_RelativeType),
                .r_addend = s_Reloc.addend(),
            };
            Utils::WriteToBuffer(s_RelaData, &s_RelaEntry, sizeof(s_RelaEntry));
            ++s_RelativeCount;
            continue;
        }

        if (s_Type == s_GlobDatType) {
            if (!s_Reloc.has_symbol()) {
                std::cerr << std::format("{}warn: .rela.dyn has a GLOB_DAT entry with no symbol at 0x{:x}; skipping.{}", KWARN, s_Reloc.address(), KNRM) << std::endl;
                continue;
            }

            const auto& s_Name = s_Reloc.symbol()->name();
            const auto s_It = s_SceSymtabIndexByName.find(s_Name);
            if (s_It == s_SceSymtabIndexByName.end()) {
                std::cerr << std::format("{}warn: .rela.dyn references {} which was not resolved to a module/library; it will not be usable.{}", KWARN, s_Name, KNRM) << std::endl;
                continue;
            }

            const Elf64Rela s_RelaEntry = {
                .r_offset = s_Reloc.address(),
                .r_info = ElfRInfo(static_cast<uint32_t>(s_It->second), s_GlobDatType),
                .r_addend = s_Reloc.addend(),
            };
            Utils::WriteToBuffer(s_RelaData, &s_RelaEntry, sizeof(s_RelaEntry));
            ++s_GlobDatCount;
            continue;
        }

        // Anything else (e.g. the scattered-static-data R_X86_64_64 pattern - PLAN.md
        // ground-truth point 13) is a different, still-unimplemented mechanism - flagged rather
        // than silently dropped.
        std::cerr << std::format("{}warn: .rela.dyn has an entry of unhandled relocation type {} at 0x{:x}; it will not be merged into DT_SCE_RELA.{}",
            KWARN, static_cast<uint32_t>(s_Type), s_Reloc.address(), KNRM) << std::endl;
    }

#if defined(CDEBUG)
    std::ofstream("reladata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_RelaData.data()), static_cast<std::streamsize>(s_RelaData.size()));
#endif

    Utils::Align(s_SceSpecialData, 8);
    const auto s_RelaOffset = s_SceSpecialData.size();
    Utils::WriteToBuffer(s_SceSpecialData, s_RelaData.data(), s_RelaData.size());
    const auto s_RelaSize = s_RelaData.size();

    if (g_Verbose) {
        std::cout << std::format("{}info: .got at 0x{:x}, DT_SCE_RELA: {} GLOB_DAT (object import) entries, {} RELATIVE (PIE fixup) entries{}",
            KINFO, s_GotBase, s_GlobDatCount, s_RelativeCount, KNRM) << std::endl;
    }

    // SLOP: original from-scratch synthesis, kept for reference (see the comment above for why
    // this was replaced). Not compiled, not called from anywhere anymore.
    /*
    std::vector<std::size_t> s_FunctionImportIndices; // indices into s_OrderedResolvedImports, in order
    std::vector<std::size_t> s_ObjectImportIndices;
    for (std::size_t s_Index = 0; s_Index < s_OrderedResolvedImports.size(); ++s_Index) {
        if (s_OrderedResolvedImports[s_Index].IsFunction)
            s_FunctionImportIndices.push_back(s_Index);
        else
            s_ObjectImportIndices.push_back(s_Index);
    }
    const auto s_FuncCount = s_FunctionImportIndices.size();

    // Allocate both sections with correctly-sized placeholder content first, so LIEF assigns them
    // real virtual addresses - .plt's and .got.plt's content each need the other's real address
    // (the lazy-binding self-reference trick), so content has to be filled in as a second pass.
    LIEF::ELF::Section s_PltSection(".plt", LIEF::ELF::Section::TYPE::PROGBITS);
    s_PltSection.add(LIEF::ELF::Section::FLAGS::ALLOC);
    s_PltSection.add(LIEF::ELF::Section::FLAGS::EXECINSTR);
    s_PltSection.alignment(0x10);
    s_PltSection.content(std::vector<uint8_t>(0x10 * (1 + s_FuncCount), 0));
    auto* s_PltSectionPtr = s_InputElf.add(s_PltSection, true);

    LIEF::ELF::Section s_GotPltSection(".got.plt", LIEF::ELF::Section::TYPE::PROGBITS);
    s_GotPltSection.add(LIEF::ELF::Section::FLAGS::ALLOC);
    s_GotPltSection.add(LIEF::ELF::Section::FLAGS::WRITE);
    s_GotPltSection.alignment(0x8);
    s_GotPltSection.content(std::vector<uint8_t>(0x8 * (3 + s_FuncCount), 0));
    auto* s_GotPltSectionPtr = s_InputElf.add(s_GotPltSection, true);

    const auto s_PltBase = s_PltSectionPtr->virtual_address();
    const auto s_GotPltBase = s_GotPltSectionPtr->virtual_address();

    std::vector<uint8_t> s_PltData(0x10 * (1 + s_FuncCount), 0);
    std::vector<uint8_t> s_GotPltData(0x8 * (3 + s_FuncCount), 0); // GOT[0..2] stay zero - filled by the OS loader

    const auto s_WriteU32 = [](std::vector<uint8_t>& p_Buf, std::size_t p_Offset, uint32_t p_Value) {
        std::memcpy(p_Buf.data() + p_Offset, &p_Value, sizeof(p_Value));
    };
    const auto s_WriteU64 = [](std::vector<uint8_t>& p_Buf, std::size_t p_Offset, uint64_t p_Value) {
        std::memcpy(p_Buf.data() + p_Offset, &p_Value, sizeof(p_Value));
    };

    // .plt[0]: the resolver-trigger stub - push [GOT+8](%rip); jmp *[GOT+16](%rip); 4x nop.
    // RIP-relative displacements are relative to the END of the instruction they're part of.
    s_PltData[0] = 0xff; s_PltData[1] = 0x35; // push qword [rip+disp32]
    s_WriteU32(s_PltData, 2, static_cast<uint32_t>((s_GotPltBase + 8) - (s_PltBase + 6)));
    s_PltData[6] = 0xff; s_PltData[7] = 0x25; // jmp qword [rip+disp32]
    s_WriteU32(s_PltData, 8, static_cast<uint32_t>((s_GotPltBase + 16) - (s_PltBase + 12)));
    s_PltData[12] = 0x90; s_PltData[13] = 0x90; s_PltData[14] = 0x90; s_PltData[15] = 0x90;

    // .plt[N] (N = 0-based position among function imports, matching DT_SCE_JMPREL's array index -
    // confirmed against the reference OELF, e.g. .plt[0] pushes $0, .plt[1] pushes $1, etc.,
    // regardless of any object imports interleaved in the symtab):
    // jmp *GOT[3+N](%rip); push $N; jmp .plt[0]
    for (std::size_t s_N = 0; s_N < s_FuncCount; ++s_N) {
        const auto s_PltEntryOffset = 0x10 * (1 + s_N);
        const auto s_PltEntryAddr = s_PltBase + s_PltEntryOffset;
        const auto s_GotSlotIndex = 3 + s_N;
        const auto s_GotSlotAddr = s_GotPltBase + 8 * s_GotSlotIndex;

        s_PltData[s_PltEntryOffset + 0] = 0xff; s_PltData[s_PltEntryOffset + 1] = 0x25; // jmp qword [rip+disp32]
        s_WriteU32(s_PltData, s_PltEntryOffset + 2, static_cast<uint32_t>(s_GotSlotAddr - (s_PltEntryAddr + 6)));

        s_PltData[s_PltEntryOffset + 6] = 0x68; // push imm32
        s_WriteU32(s_PltData, s_PltEntryOffset + 7, static_cast<uint32_t>(s_N));

        s_PltData[s_PltEntryOffset + 11] = 0xe9; // jmp rel32
        s_WriteU32(s_PltData, s_PltEntryOffset + 12, static_cast<uint32_t>(s_PltBase - (s_PltEntryAddr + 16)));

        // .got.plt[3+N] initial value = address of this entry's "push $N" instruction (lazy-binding
        // self-reference: the first call jumps here via the GOT, hits push+jmp .plt[0], which
        // triggers the resolver; the resolver then overwrites this slot with the real address).
        s_WriteU64(s_GotPltData, 8 * s_GotSlotIndex, s_PltEntryAddr + 6);
    }

    s_PltSectionPtr->content(s_PltData);
    s_GotPltSectionPtr->content(s_GotPltData);

    if (g_Verbose) {
        std::cout << std::format("{}info: .plt at 0x{:x} ({} bytes), .got.plt at 0x{:x} ({} bytes), {} function import(s){}",
            KINFO, s_PltBase, s_PltData.size(), s_GotPltBase, s_GotPltData.size(), s_FuncCount, KNRM) << std::endl;
    }

    // SLOP: DT_SCE_JMPREL (PLAN.md Phase 8 step 2) - one Elf64_Rela per function import. Lives in
    // our custom s_SceSpecialData buffer at a segment-relative offset (like DT_SCE_SYMTAB/HASH -
    // NOT STRTAB-relative), but each entry's r_offset is a genuine virtual address (the function's
    // real .got.plt slot, computed above). r_sym indexes DT_SCE_SYMTAB using the same numbering as
    // everywhere else (symtab index 2 + position in s_OrderedResolvedImports).
    constexpr auto ElfRInfo_Original = [](uint32_t p_Sym, uint32_t p_Type) -> uint64_t {
        return (static_cast<uint64_t>(p_Sym) << 32) | p_Type;
    };
    const auto s_JumpSlotType_Original = LIEF::ELF::Relocation::to_value(LIEF::ELF::Relocation::TYPE::X86_64_JUMP_SLOT);

    std::vector<uint8_t> s_JmpRelData_Original;
    for (std::size_t s_N = 0; s_N < s_FuncCount; ++s_N) {
        const auto s_SymtabIndex = 2 + s_FunctionImportIndices[s_N];
        const auto s_GotSlotAddr = s_GotPltBase + 8 * (3 + s_N);

        const Elf64Rela s_JmpRelEntry = {
            .r_offset = s_GotSlotAddr,
            .r_info = ElfRInfo_Original(static_cast<uint32_t>(s_SymtabIndex), s_JumpSlotType_Original),
            .r_addend = 0,
        };
        Utils::WriteToBuffer(s_JmpRelData_Original, &s_JmpRelEntry, sizeof(s_JmpRelEntry));
    }

    // SLOP: Single pass over every executable section looking for reference sites (PLAN.md
    // Phase 8 steps 3/4): direct "call rel32" (E8) sites for functions, and "lea reg,[rip+disp32]"
    // (48 8D /r) sites for objects - built together since they share the same scan, even though
    // only the object (LEA) sites are consumed in this sub-step; the call sites are ready for a
    // later sub-step to patch.
    //
    // The LEA pattern was empirically derived, not assumed: compiled a standalone test
    // referencing a real object-type stub symbol (__stack_chk_guard) with this project's own
    // toolchain and found the compiler emits a direct RIP-relative LEA computing the stub's
    // address, for exactly the same reason function calls emit a direct E8 rel32 - the linker
    // resolved it to a local symbol, since it doesn't know it's meant to be external. Fixing this
    // means changing the LEA into an equivalent-length MOV (same ModRM/SIB/rel32 encoding - only
    // the opcode byte differs, 0x8D -> 0x8B) so the instruction *loads* the resolved address from
    // a new GOT-style slot instead of *computing* the (now-removed) stub's address directly -
    // exactly what a real -fPIC/-fPIE compiler emits for a genuinely external object from the
    // start. This has not been cross-checked against real production PS4 SDK-compiled code (only
    // this project's own generic clang test), though it reflects standard, non-toolchain-specific
    // x86-64 PIC/PIE codegen behavior.
    // SLOP: The StubAddress captured back when imports were first detected is now stale - adding
    // .plt/.got.plt above shifted the rest of the binary's layout (confirmed: .text moved from
    // 0x1000 to 0x2000 in testing), and LIEF::ELF::Symbol::value() is a snapshot, not a live
    // reference. Re-fetch every stub symbol's *current* address here rather than trusting the
    // frozen value from Section 2.
    std::map<std::string, uint64_t> s_CurrentStubAddresses;
    for (const LIEF::ELF::Symbol& s_Symbol : s_InputElf.symbols()) {
        if (ElfInfo::IsStubSymbol(s_Symbol))
            s_CurrentStubAddresses.insert_or_assign(s_Symbol.name(), s_Symbol.value());
    }

    struct ReferenceSite {
        std::string SectionName;
        uint64_t OffsetInSection;
        std::size_t ImportIndex; // index into s_OrderedResolvedImports
    };
    std::vector<ReferenceSite> s_CallSites; // E8 rel32, for function imports (a later sub-step)
    std::vector<ReferenceSite> s_LeaSites;  // 48 8D /r rel32, for object imports (this sub-step)

    for (LIEF::ELF::Section& s_ExecSection : s_InputElf.sections()) {
        if (!s_ExecSection.has(LIEF::ELF::Section::FLAGS::EXECINSTR))
            continue;

        const auto s_Content = s_ExecSection.content();
        const auto s_SectionAddr = s_ExecSection.virtual_address();

        for (std::size_t s_Offset = 0; s_Offset < s_Content.size(); ++s_Offset) {
            if (s_Content[s_Offset] == 0xe8 && s_Offset + 5 <= s_Content.size()) {
                int32_t s_Rel32;
                std::memcpy(&s_Rel32, s_Content.data() + s_Offset + 1, sizeof(s_Rel32));
                const uint64_t s_Target = s_SectionAddr + s_Offset + 5 + s_Rel32;

                for (std::size_t s_Idx = 0; s_Idx < s_OrderedResolvedImports.size(); ++s_Idx) {
                    const auto& s_Candidate = s_OrderedResolvedImports[s_Idx];
                    if (s_Candidate.IsFunction && s_CurrentStubAddresses.contains(s_Candidate.SymbolName) && s_CurrentStubAddresses.at(s_Candidate.SymbolName) == s_Target) {
                        s_CallSites.push_back({ s_ExecSection.name(), s_Offset, s_Idx });
                        break;
                    }
                }
            }

            if (s_Offset + 7 <= s_Content.size() && s_Content[s_Offset] == 0x48 && s_Content[s_Offset + 1] == 0x8d
                && (s_Content[s_Offset + 2] & 0xc7) == 0x05) { // REX.W LEA, ModRM mod=00 rm=101 (RIP-relative)
                int32_t s_Rel32;
                std::memcpy(&s_Rel32, s_Content.data() + s_Offset + 3, sizeof(s_Rel32));
                const uint64_t s_Target = s_SectionAddr + s_Offset + 7 + s_Rel32;

                for (std::size_t s_Idx = 0; s_Idx < s_OrderedResolvedImports.size(); ++s_Idx) {
                    const auto& s_Candidate = s_OrderedResolvedImports[s_Idx];
                    if (!s_Candidate.IsFunction && s_CurrentStubAddresses.contains(s_Candidate.SymbolName) && s_CurrentStubAddresses.at(s_Candidate.SymbolName) == s_Target) {
                        s_LeaSites.push_back({ s_ExecSection.name(), s_Offset, s_Idx });
                        break;
                    }
                }
            }
        }
    }

    std::vector<std::size_t> s_PatchedObjectIndices;
    for (std::size_t s_ObjIdx : s_ObjectImportIndices) {
        if (std::ranges::any_of(s_LeaSites, [&](const auto& p_Site) { return p_Site.ImportIndex == s_ObjIdx; }))
            s_PatchedObjectIndices.push_back(s_ObjIdx);
        else
            std::cerr << std::format("{}warn: object import {} was resolved but no reference site was found to patch; it will not be usable.{}",
                KWARN, s_OrderedResolvedImports[s_ObjIdx].SymbolName, KNRM) << std::endl;
    }

    LIEF::ELF::Section* s_GotSectionPtr_Original = nullptr;
    uint64_t s_GotBase_Original = 0;
    if (!s_PatchedObjectIndices.empty()) {
        // ALLOC only, deliberately no WRITE: confirmed against the reference OELF's own .got
        // (RELRO-style - the OS loader still writes the resolved address here once during its
        // privileged relocation pass, before the segment's final read-only protection applies;
        // this differs from .got.plt, which stays writable for ongoing lazy-binding updates).
        LIEF::ELF::Section s_GotSection(".got", LIEF::ELF::Section::TYPE::PROGBITS);
        s_GotSection.add(LIEF::ELF::Section::FLAGS::ALLOC);
        s_GotSection.alignment(0x8);
        s_GotSection.content(std::vector<uint8_t>(8 * s_PatchedObjectIndices.size(), 0));
        s_GotSectionPtr_Original = s_InputElf.add(s_GotSection, true);
        s_GotBase_Original = s_GotSectionPtr_Original->virtual_address();
    }

    std::vector<uint8_t> s_RelaData_Original;
    const auto s_GlobDatType_Original = LIEF::ELF::Relocation::to_value(LIEF::ELF::Relocation::TYPE::X86_64_GLOB_DAT);

    for (std::size_t s_Slot = 0; s_Slot < s_PatchedObjectIndices.size(); ++s_Slot) {
        const auto s_ObjIdx = s_PatchedObjectIndices[s_Slot];
        const auto s_SymtabIndex = 2 + s_ObjIdx;
        const auto s_SlotAddr = s_GotBase_Original + 8 * s_Slot;

        const Elf64Rela s_RelaEntry = {
            .r_offset = s_SlotAddr,
            .r_info = ElfRInfo_Original(static_cast<uint32_t>(s_SymtabIndex), s_GlobDatType_Original),
            .r_addend = 0,
        };
        Utils::WriteToBuffer(s_RelaData_Original, &s_RelaEntry, sizeof(s_RelaEntry));

        // Patch every found LEA site for this object: 0x8D (LEA) -> 0x8B (MOV), rel32 retargeted
        // at this GOT slot. Same instruction length either way, so nothing downstream shifts.
        for (const auto& s_Site : s_LeaSites) {
            if (s_Site.ImportIndex != s_ObjIdx)
                continue;

            auto* s_PatchSection = s_InputElf.get_section(s_Site.SectionName);
            auto s_PatchContent = std::vector<uint8_t>(s_PatchSection->content().begin(), s_PatchSection->content().end());

            s_PatchContent[s_Site.OffsetInSection + 1] = 0x8b; // LEA -> MOV
            const uint32_t s_NewRel32 = static_cast<uint32_t>(s_SlotAddr - (s_PatchSection->virtual_address() + s_Site.OffsetInSection + 7));
            std::memcpy(s_PatchContent.data() + s_Site.OffsetInSection + 3, &s_NewRel32, sizeof(s_NewRel32));

            s_PatchSection->content(s_PatchContent);
        }
    }
    */

    // Handle the DT_SCE_* entries
    LIEF::ELF::DynamicEntry s_SceStrTabEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_STRTAB), s_ModuleListStartOffset);
    // DT_SCE_STRSZ: size of the dynstr region, i.e. everything from the leading empty string
    // through the end of the NID table (before the SYMTAB/HASH regions and their own alignment).
    LIEF::ELF::DynamicEntry s_SceStrSzEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_STRSZ), s_SymTabOffset - s_ModuleListStartOffset);
    LIEF::ELF::DynamicEntry s_SceSymTabEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_SYMTAB), s_SymTabOffset);
    LIEF::ELF::DynamicEntry s_SceHashEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_HASH), s_HashOffset); // SLOP: see DT_SCE_HASH construction above - unconfirmed hash algorithm
    LIEF::ELF::DynamicEntry s_SceHashSzEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_HASHSZ), s_HashSize);
    LIEF::ELF::DynamicEntry s_SceSymTabSzEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_SYMTABSZ), s_SymTabSize);
    // DT_SCE_PLTGOT is a genuine virtual address (into the real loaded address space), unlike
    // every other DT_SCE_* tag above which is relative to the zero-based PT_SCE_DYNLIBDATA segment.
    LIEF::ELF::DynamicEntry s_ScePltGotEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_PLTGOT), s_GotPltBase);

    LIEF::ELF::DynamicEntry s_SceJmpRelEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_JMPREL), s_JmpRelOffset);
    LIEF::ELF::DynamicEntry s_ScePltRelSzEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_PLTRELSZ), s_JmpRelSize);
    // DT_SCE_PLTREL's value is the standard DT_RELA tag (7), declaring "this table's entries are
    // Elf64_Rela-shaped" - reused from LIEF's public DynamicEntry::TAG::RELA rather than hardcoded.
    LIEF::ELF::DynamicEntry s_ScePltRelEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_PLTREL), static_cast<uint64_t>(LIEF::ELF::DynamicEntry::TAG::RELA));

    LIEF::ELF::DynamicEntry s_SceRelaEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_RELA), s_RelaOffset);
    LIEF::ELF::DynamicEntry s_SceRelaSzEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_RELASZ), s_RelaSize);

    LIEF::ELF::DynamicEntry s_SceRelaEntEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_RELAENT), sizeof(Elf64Rela));
    LIEF::ELF::DynamicEntry s_SceSymEntEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_SYMENT), sizeof(Elf64Sym));

    if (g_Verbose) {
        std::cout << std::format("{}info: DT_SCE_STRTAB=0x{:x} DT_SCE_STRSZ=0x{:x}{}", KINFO, s_SceStrTabEntry.value(), s_SceStrSzEntry.value(), KNRM) << std::endl;
        std::cout << std::format("{}info: DT_SCE_SYMTAB=0x{:x} DT_SCE_SYMTABSZ=0x{:x} DT_SCE_SYMENT=0x{:x}{}",
            KINFO, s_SceSymTabEntry.value(), s_SceSymTabSzEntry.value(), s_SceSymEntEntry.value(), KNRM) << std::endl;
        std::cout << std::format("{}info: DT_SCE_HASH=0x{:x} DT_SCE_HASHSZ=0x{:x} (nbucket={} nchain={}, UNCONFIRMED hash algorithm){}",
            KINFO, s_SceHashEntry.value(), s_SceHashSzEntry.value(), s_NBucket, s_NChain, KNRM) << std::endl;

        for (std::size_t s_Index = 0; s_Index < s_OrderedResolvedImports.size(); ++s_Index) {
            Elf64Sym s_Sym{};
            std::memcpy(&s_Sym, s_SymbolData.data() + (s_Index + 2) * sizeof(Elf64Sym), sizeof(Elf64Sym));
            std::cout << std::format("{}info: symtab[{}] ({}) st_name=0x{:x} st_info=0x{:x}{}",
                KINFO, s_Index + 2, s_OrderedResolvedImports[s_Index].SymbolName, s_Sym.st_name, s_Sym.st_info, KNRM) << std::endl;
        }
    }

    // SLOP: DT_SCE_MODULE_INFO describes the module being built itself ("self"), not any needed
    // module - self is always id 0 (PLAN.md ground-truth point 8).
    SceModuleInfo s_SelfModuleInfo = {
        .NameOffset = static_cast<uint32_t>(s_ProjectNameStartOffset - s_ModuleListStartOffset),
        .VersionMinor = 1,
        .VersionMajor = 1,
        .Id = 0
    };
    LIEF::ELF::DynamicEntry s_SceModuleInfoEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_MODULE_INFO), s_SelfModuleInfo.Value);

    // 0 confirmed for a plain executable against the reference OELF; the PRX value is not yet
    // confirmed (no PRX reference sample was available - PLAN.md/IMPLEMENT.md open item).
    LIEF::ELF::DynamicEntry s_SceModuleAttrEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_MODULE_ATTR), 0);

    LIEF::ELF::DynamicEntry s_SceFileNameEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_FILENAME), s_FilePathStartOffset - s_ModuleListStartOffset);

    // Always the constant 0 - a presence marker, not a pointer (the fingerprint bytes live at the
    // fixed start of the region, offset 0 - PLAN.md ground-truth point 8).
    LIEF::ELF::DynamicEntry s_SceFingerprintEntry(static_cast<LIEF::ELF::DynamicEntry::TAG>(DT_SCE_FINGERPRINT), 0);

    if (g_Verbose) {
        std::cout << std::format("{}info: DT_SCE_MODULE_INFO NameOffset=0x{:x} Version={}.{} Id={}{}",
            KINFO, s_SelfModuleInfo.NameOffset, s_SelfModuleInfo.VersionMajor, s_SelfModuleInfo.VersionMinor, s_SelfModuleInfo.Id, KNRM) << std::endl;
        std::cout << std::format("{}info: DT_SCE_MODULE_ATTR value=0x{:x}{}", KINFO, s_SceModuleAttrEntry.value(), KNRM) << std::endl;
        std::cout << std::format("{}info: DT_SCE_FILENAME NameOffset=0x{:x}{}", KINFO, s_SceFileNameEntry.value(), KNRM) << std::endl;
        std::cout << std::format("{}info: DT_SCE_FINGERPRINT value=0x{:x}{}", KINFO, s_SceFingerprintEntry.value(), KNRM) << std::endl;
    }
/*
#if defined(CDEBUG)
    std::ofstream("importiddata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_ImportIdData.data()), static_cast<std::streamsize>(s_ImportIdData.size()));
    std::ofstream("dynlibdata.bin", std::ios::binary).write(reinterpret_cast<const char*>(s_SceSpecialData.data()), static_cast<std::streamsize>(s_SceSpecialData.size()));
#endif
*/

    // SLOP: PLAN.md Phase 9 / IMPLEMENT.md Section 8 - attach everything built above to the
    // actual output ELF. Nothing before this point has modified s_InputElf's .dynamic section or
    // segment list; it was all just building buffers/DynamicEntry objects in memory.

    // SLOP: originally also stripped STRTAB/SYMTAB/HASH/GNU_HASH/PLTGOT/PLTRELSZ/PLTREL/JMPREL/
    // RELA/RELASZ/RELAENT/RELACOUNT/RELCOUNT here, matching the real reference OELF (which has
    // only DT_SCE_* tags, none of these standard ones). That crashed too, for a related but
    // distinct reason from the DT_NEEDED bug above: LIEF's builder doesn't treat "no more DT_JMPREL
    // entry" as "stop touching .rela.plt" - it still holds the original Relocation objects
    // (binary_->pltgot_relocations()/dynamic_relocations(), parsed from the input file) and tries
    // to rebuild/repatch .rela.plt/.rela.dyn's content from them on every write() regardless,
    // needing DT_JMPREL/DT_PLTRELSZ/etc. to still exist to know where to patch - remove them and
    // it hard-errors ("Unable to find the DT_JMPREL entry") instead. Short of clearing those
    // Relocation collections directly (not exposed) or hand-rebuilding .dynamic as raw bytes
    // bypassing LIEF's DynamicEntry object model entirely (a materially bigger change), the
    // pragmatic fix is to leave these standard tags in place - they still point at real, valid,
    // unmodified structures (nothing wrong with them, just redundant with the new DT_SCE_*
    // equivalents pointing at our own copy of the same semantic data).
    // They are stripped after write() instead, by FinalizeDynamicSection().
    for (const auto s_Tag : {
        LIEF::ELF::DynamicEntry::TAG::NEEDED,
        LIEF::ELF::DynamicEntry::TAG::RUNPATH,
        LIEF::ELF::DynamicEntry::TAG::RPATH,
        LIEF::ELF::DynamicEntry::TAG::FLAGS_1,
    }) {
        s_InputElf.remove(s_Tag);
    }

    // Attach the rebuilt standard DT_NEEDED entries (one per module, <name>.prx-shaped) and every
    // DT_SCE_* entry built in Sections 5-7.
    for (const auto& s_Entry : s_NeededEntries)
        s_InputElf.add(s_Entry);
    for (const auto& s_Entry : s_SceNeededModules)
        s_InputElf.add(s_Entry);
    for (const auto& s_Entry : s_SceImportEntries)
        s_InputElf.add(s_Entry);
    for (const auto& s_Entry : s_SceExportEntries)
        s_InputElf.add(s_Entry);

    s_InputElf.add(s_SceStrTabEntry);
    s_InputElf.add(s_SceStrSzEntry);
    s_InputElf.add(s_SceSymTabEntry);
    s_InputElf.add(s_SceSymTabSzEntry);
    s_InputElf.add(s_SceSymEntEntry);
    s_InputElf.add(s_SceHashEntry);
    s_InputElf.add(s_SceHashSzEntry);
    auto& s_AttachedPltGotEntry = s_InputElf.add(s_ScePltGotEntry);
    s_InputElf.add(s_SceJmpRelEntry);
    s_InputElf.add(s_ScePltRelSzEntry);
    s_InputElf.add(s_ScePltRelEntry);
    s_InputElf.add(s_SceRelaEntry);
    s_InputElf.add(s_SceRelaSzEntry);
    s_InputElf.add(s_SceRelaEntEntry);
    s_InputElf.add(s_SceModuleInfoEntry);
    s_InputElf.add(s_SceModuleAttrEntry);
    s_InputElf.add(s_SceFileNameEntry);
    s_InputElf.add(s_SceFingerprintEntry);

    // SLOP: DT_FLAGS is always present (0 for PRX, DF_TEXTREL for EBOOT); standalone DT_TEXTREL
    // is EBOOT-only. ORs into any existing flags rather than overwriting.
    {
        const bool s_IsEboot = s_Config.Type == Config::ExecutableType::Eboot;

        uint64_t s_ExistingFlags = 0;
        for (const auto& s_Entry : s_InputElf.dynamic_entries()) {
            if (s_Entry.tag() == LIEF::ELF::DynamicEntry::TAG::FLAGS) {
                s_ExistingFlags = s_Entry.value();
                break;
            }
        }

        const auto s_NewFlags = s_IsEboot ? s_ExistingFlags | static_cast<uint64_t>(LIEF::ELF::DynamicEntryFlags::FLAG::TEXTREL) : s_ExistingFlags;

        s_InputElf.remove(LIEF::ELF::DynamicEntry::TAG::FLAGS);
        s_InputElf.add(LIEF::ELF::DynamicEntryFlags::create_dt_flag(s_NewFlags));

        if (g_Verbose)
            std::cout << std::format("{}info: DT_FLAGS set to 0x{:x}.{}", KINFO, s_NewFlags, KNRM) << std::endl;

        if (s_IsEboot && !s_InputElf.get(LIEF::ELF::DynamicEntry::TAG::TEXTREL))
            s_InputElf.add(LIEF::ELF::DynamicEntry(LIEF::ELF::DynamicEntry::TAG::TEXTREL, 0));
    }

    // DT_DEBUG = 0 is in every real PS4 ELF (eboots, game PRXs and system modules alike), but lld
    // only emits it for -pie, not -shared.
    if (!s_InputElf.has(LIEF::ELF::DynamicEntry::TAG::DEBUG_TAG))
        s_InputElf.add(LIEF::ELF::DynamicEntry(LIEF::ELF::DynamicEntry::TAG::DEBUG_TAG, 0));

    // An empty PT_TLS gets p_align 0 from lld; real PS4 ELFs use 1 (equivalent per the ELF spec)
    if (auto* s_Tls = s_InputElf.get(LIEF::ELF::Segment::TYPE::TLS); s_Tls != nullptr && s_Tls->alignment() == 0)
        s_Tls->alignment(1);

    // RELRO, for EBOOT and PRX alike: the PT_LOAD that GNU_RELRO covers (its own segment with
    // ps4_*.ld) becomes PT_SCE_RELRO itself, read-only, and GNU_RELRO is dropped. Without such a
    // PT_LOAD, fall back to relabelling GNU_RELRO; CheckInputLayout has already warned about it.
    if (auto* s_Relro = s_InputElf.get(LIEF::ELF::Segment::TYPE::GNU_RELRO)) {
        if (auto* s_RelroLoad = Layout::FindRelroLoad(s_InputElf)) {
            s_RelroLoad->type(static_cast<LIEF::ELF::Segment::TYPE>(PT_SCE_RELRO));
            s_RelroLoad->flags(LIEF::ELF::Segment::FLAGS::R);
            s_InputElf.remove(LIEF::ELF::Segment::TYPE::GNU_RELRO);
        } else {
            s_Relro->type(static_cast<LIEF::ELF::Segment::TYPE>(PT_SCE_RELRO));
        }
    }

    // Attach PT_SCE_DYNLIBDATA with Sections 4-7's finished buffer as its content - every
    // DT_SCE_* offset above is relative to this segment's own start (zero-based), computed as
    // s_SceSpecialData.size() at each append, so it stays correct regardless of where this
    // segment actually lands in the output file.
    LIEF::ELF::Segment s_SceSpecialSegment;
    s_SceSpecialSegment.type(static_cast<LIEF::ELF::Segment::TYPE>(PT_SCE_DYNLIBDATA));
    s_SceSpecialSegment.add(LIEF::ELF::Segment::FLAGS::R);
    s_SceSpecialSegment.alignment(0x10);
    s_SceSpecialSegment.content(s_SceSpecialData);
    auto* s_AttachedSpecialSegment = s_InputElf.add(s_SceSpecialSegment);

    // SLOP: PT_SCE_COMMENT/.prodg_meta_data and PT_SCE_VERSION/.sceversion have real content in
    // the reference file (ProDG debugger metadata, a version blob respectively) that hasn't been
    // reverse-engineered (PLAN.md Phase 9 point 3, IMPLEMENT.md Section 8's open item) - attached
    // here as empty placeholder segments, explicitly not "done".
    LIEF::ELF::Segment s_SceCommentSegment;
    s_SceCommentSegment.type(static_cast<LIEF::ELF::Segment::TYPE>(PT_SCE_COMMENT));
    s_SceCommentSegment.add(LIEF::ELF::Segment::FLAGS::NONE);
    s_SceCommentSegment.alignment(0x10);
    s_InputElf.add(s_SceCommentSegment);

    LIEF::ELF::Segment s_SceVersionSegment;
    s_SceVersionSegment.type(static_cast<LIEF::ELF::Segment::TYPE>(PT_SCE_VERSION));
    s_SceVersionSegment.add(LIEF::ELF::Segment::FLAGS::NONE);
    s_SceVersionSegment.alignment(0x10);
    s_InputElf.add(s_SceVersionSegment);

    // Param segment. ps4_*.ld already emits the header over the section at the start of RW, so
    // there is nothing to add. Otherwise the content (the input's section, or a synthesized
    // default) goes into a new segment, which lands outside every PT_LOAD.
    const bool s_IsPrx = s_Config.Type == Config::ExecutableType::Prx;
    const auto s_ParamSectionName = s_IsPrx ? ".sce_module_param" : ".sce_process_param";
    const auto s_ParamSegmentType = static_cast<LIEF::ELF::Segment::TYPE>(s_IsPrx ? PT_SCE_MODULE_PARAM : PT_SCE_PROC_PARAM);

    if (s_InputElf.has(s_ParamSegmentType)) {
        if (g_Verbose)
            std::cout << std::format("{}info: input already has a {} header, not adding one.{}", KINFO, s_IsPrx ? "PT_SCE_MODULE_PARAM" : "PT_SCE_PROC_PARAM", KNRM) << std::endl;
    } else {
        std::vector<uint8_t> s_ParamData;
        if (auto* s_ExistingParam = s_InputElf.get_section(s_ParamSectionName)) {
            const auto s_Content = s_ExistingParam->content();
            s_ParamData.assign(s_Content.begin(), s_Content.end());

            std::cerr << std::format("{}warn: input has {} but no {} header; its content is copied into a segment outside any loaded segment. Link with ld.lld -T {} (see README.md).{}",
                KWARN, s_ParamSectionName, s_IsPrx ? "PT_SCE_MODULE_PARAM" : "PT_SCE_PROC_PARAM", s_IsPrx ? "ps4_prx.ld" : "ps4_eboot.ld", KNRM) << std::endl;
        } else if (s_IsPrx) {
            const SceModuleParam s_Default
            { 
                .Size = sizeof(SceModuleParam),
                .Magic = 0x4942524F, // "ORBI"
                .SdkVersion = 0x0000000005508001 
            };
            Utils::WriteToBuffer(s_ParamData, &s_Default, sizeof(s_Default));
        } else {
            SceProcessParam s_Default = { 0 };
            s_Default.Size = sizeof(SceProcessParam);
            s_Default.Magic = 0x4942524F; // "ORBI"
            s_Default.SdkVersion = 0x0000000005508001;
            Utils::WriteToBuffer(s_ParamData, &s_Default, sizeof(s_Default));
        }

        LIEF::ELF::Segment s_SceParamSegment;
        s_SceParamSegment.type(s_ParamSegmentType);
        s_SceParamSegment.add(LIEF::ELF::Segment::FLAGS::R);
        s_SceParamSegment.alignment(0x8);
        s_SceParamSegment.content(s_ParamData);
        s_InputElf.add(s_SceParamSegment);
    }

    // SLOP: real bug, found and fixed while verifying this section - everything above this point
    // (growing .dynamic to fit ~20 new entries, then adding 3 new PT_LOAD-adjacent segments,
    // which grows the program header table) shifts the file layout, and LIEF correctly re-lays-out
    // everything IT understands (.plt/.got.plt/.got included) when that happens - but Section 7
    // already read .plt/.got.plt/.got's addresses and baked them into s_SceSpecialData (every
    // DT_SCE_JMPREL/DT_SCE_RELA r_offset) and DT_SCE_PLTGOT's value *before* any of this ran, so
    // those values go stale exactly the same way the Section-7-internal StubAddress bug did
    // earlier (PLAN.md/IMPLEMENT.md Section 7) - confirmed empirically: .got.plt/.got both shifted
    // by exactly +0x1000 in testing, and DT_SCE_PLTGOT was left pointing at the old address.
    // Fixed by re-reading .got.plt's now-final address here (after every layout-affecting op above
    // has run) and, if it moved, patching every affected value by the same uniform delta: DT_SCE_
    // PLTGOT's entry (mutated in place via the reference add() returned, not re-added - re-adding
    // would grow .dynamic again and shift things a second time) and every r_offset field inside
    // the already-built DT_SCE_JMPREL/DT_SCE_RELA byte ranges of s_SceSpecialData, then
    // re-attaching the corrected buffer as PT_SCE_DYNLIBDATA's content (same size, so this last
    // step doesn't itself trigger another shift). Assumes a single uniform whole-file shift - true
    // for every case observed so far, not proven true in general (flagged, not asserted).
    if (const auto s_FinalGotPltBase = s_InputElf.get_section(".got.plt")->virtual_address(); s_FinalGotPltBase != s_GotPltBase) {
        const int64_t s_VaShift = static_cast<int64_t>(s_FinalGotPltBase) - static_cast<int64_t>(s_GotPltBase);

        // Expected only after PIE_SHIFT; with SEGMENT_GAP nothing should move.
        if (s_PhdrRelocated)
            std::cerr << std::format("{}warn: internal: .got.plt moved from 0x{:x} to 0x{:x} although the program header table was relocated without shifting - patching DT_SCE_PLTGOT/JMPREL/RELA by 0x{:x}.{}",
                KWARN, s_GotPltBase, s_FinalGotPltBase, s_VaShift, KNRM) << std::endl;
        else if (g_Verbose)
            std::cout << std::format("{}info: .got.plt moved from 0x{:x} to 0x{:x} while attaching segments/dynamic entries - patching {} DT_SCE_PLTGOT/JMPREL/RELA by 0x{:x}.{}",
                KINFO, s_GotPltBase, s_FinalGotPltBase, KWARN, s_VaShift, KNRM) << std::endl;

        s_AttachedPltGotEntry.value(s_FinalGotPltBase);

        const auto s_PatchRelaRange = [&](std::size_t p_Offset, std::size_t p_Size) {
            for (std::size_t s_EntryOffset = p_Offset; s_EntryOffset < p_Offset + p_Size; s_EntryOffset += sizeof(Elf64Rela)) {
                Elf64Rela s_Entry{};
                std::memcpy(&s_Entry, s_SceSpecialData.data() + s_EntryOffset, sizeof(Elf64Rela));
                s_Entry.r_offset = static_cast<uint64_t>(static_cast<int64_t>(s_Entry.r_offset) + s_VaShift);
                std::memcpy(s_SceSpecialData.data() + s_EntryOffset, &s_Entry, sizeof(Elf64Rela));
            }
        };
        s_PatchRelaRange(s_JmpRelOffset, s_JmpRelSize);
        s_PatchRelaRange(s_RelaOffset, s_RelaSize);

        // Export symtab entries carry real st_value addresses too - same shift applies.
        const auto s_ExportSymtabAbsOffset = s_SymTabOffset + s_ExportSymtabRelativeOffset;
        for (std::size_t s_Index = 0; s_Index < s_ExportedSymbols.size(); ++s_Index) {
            Elf64Sym s_Entry{};
            const auto s_EntryOffset = s_ExportSymtabAbsOffset + s_Index * sizeof(Elf64Sym);
            std::memcpy(&s_Entry, s_SceSpecialData.data() + s_EntryOffset, sizeof(Elf64Sym));
            s_Entry.st_value = static_cast<uint64_t>(static_cast<int64_t>(s_Entry.st_value) + s_VaShift);
            std::memcpy(s_SceSpecialData.data() + s_EntryOffset, &s_Entry, sizeof(Elf64Sym));
        }

        s_AttachedSpecialSegment->content(s_SceSpecialData);
    }

    const auto s_DynamicIssues = Layout::CheckDynamicRoom(s_InputElf, s_Config.Type, s_OriginalDynamicSize);
    PrintLayoutIssues(s_DynamicIssues);
    s_InputLayoutOk = s_InputLayoutOk && !HasLayoutIssue(s_DynamicIssues);

    // Save the output elf file
    s_InputElfInfo.GetElfFile().write(s_Config.OutputFilePath);

    // SLOP: set the real e_type (ET_SCE_EXEC/ET_SCE_EXEC_ASLR, from Utils::GetSceElfType() at the
    // top of main) - noticed as a gap during Phase 10 validation (IMPLEMENT.md Section 9): without
    // this, the output kept the input ELF's own standard DYN/EXEC e_type instead of the real SCE
    // one. Tried the obvious fix first (s_InputElf.header().file_type(...) before write()) and it
    // was worse than the gap: LIEF::ELF::Builder's constructor hard std::abort()s for any
    // FILE_TYPE outside {CORE, DYN, EXEC, REL} - it has no path at all for OS-specific extension
    // values, our SCE types included, so going through LIEF's object model here kills the entire
    // write instead of just warning like the DynamicEntry-tag cases. Since e_type is just 2 bytes
    // right after the 16-byte e_ident (a fixed, well-known offset for every valid ELF file
    // regardless of what's in it), patched it directly in the just-written file's raw bytes
    // instead - simpler and safer than fighting LIEF's builder over a value it flatly refuses to
    // serialize.
    {
        std::fstream s_OutputFile(s_Config.OutputFilePath, std::ios::in | std::ios::out | std::ios::binary);
        s_OutputFile.seekp(0x10);
        s_OutputFile.write(reinterpret_cast<const char*>(&s_ElfType), sizeof(s_ElfType));
    }

    // Real OELFs have no standard symtab/strtab/hash/PLT/RELA tags (their DT_SCE_* versions
    // replace them), and DT_NEEDED points into DT_SCE_STRTAB. LIEF can do neither (see Section 8
    // and the DT_NEEDED notes), so both are patched in the written file.
    std::map<std::string, uint64_t> s_NeededOffsets; // "<module>.prx", offset relative to DT_SCE_STRTAB
    for (const auto& [s_ModuleName, s_Offset] : s_ModuleListOffsets)
        s_NeededOffsets.insert_or_assign(s_ModuleName + ".prx", s_Offset - s_ModuleListStartOffset);

    if (!FinalizeDynamicSection(s_Config.OutputFilePath, s_NeededOffsets))
        return -9;

    // Self-check the finished file. Only meaningful when the input was linked into the PS4 layout;
    // otherwise the input warnings above already explain what is wrong.
    if (s_InputLayoutOk) {
        if (auto s_OutputElf = LIEF::ELF::Parser::parse(s_Config.OutputFilePath)) {
            PrintLayoutIssues(Layout::CheckOutputLayout(*s_OutputElf, s_Config.Type, &s_InputLoads, s_InputHasParam), "internal: ");
        } else {
            std::cerr << std::format("{}warn: internal: could not re-parse {} for the layout self-check.{}", KWARN, s_Config.OutputFilePath, KNRM) << std::endl;
        }
    } else if (g_Verbose) {
        std::cout << std::format("{}info: skipping the output layout self-check (input layout issues reported above).{}", KINFO, KNRM) << std::endl;
    }

    return 0;
}

// Strips the standard dynamic tags that the DT_SCE_* entries replace, and repoints DT_NEEDED from
// .dynstr to the "<module>.prx" strings in DT_SCE_STRTAB. .dynamic keeps its size; freed entries
// become DT_NULL.
bool FinalizeDynamicSection(const std::string& p_Path, const std::map<std::string, uint64_t>& p_NeededOffsets) {
    std::vector<uint8_t> s_File;
    {
        std::ifstream s_Input(p_Path, std::ios::binary);
        s_File.assign(std::istreambuf_iterator<char>(s_Input), std::istreambuf_iterator<char>());
    }

    const auto s_Fail = [&](const std::string& p_Reason) {
        std::cerr << std::format("{}err: could not finalize .dynamic in {}: {}.{}", KERROR, p_Path, p_Reason, KNRM) << std::endl;
        return false;
    };

    if (s_File.size() < 0x40)
        return s_Fail("file too small");

    uint64_t s_PhOff = 0;
    uint16_t s_PhNum = 0;
    std::memcpy(&s_PhOff, s_File.data() + 0x20, sizeof(s_PhOff));
    std::memcpy(&s_PhNum, s_File.data() + 0x38, sizeof(s_PhNum));
    if (s_PhOff + s_PhNum * sizeof(Elf64Phdr) > s_File.size())
        return s_Fail("program headers out of range");

    std::vector<Elf64Phdr> s_Phdrs(s_PhNum);
    std::memcpy(s_Phdrs.data(), s_File.data() + s_PhOff, s_PhNum * sizeof(Elf64Phdr));

    // Projections return by value: GCC won't bind references to packed fields
    const auto s_DynamicIt = std::ranges::find_if(s_Phdrs, [](const Elf64Phdr& p_Phdr) { return p_Phdr.p_type == 2; /* PT_DYNAMIC */ });
    if (s_DynamicIt == s_Phdrs.end())
        return s_Fail("no PT_DYNAMIC");
    if (s_DynamicIt->p_offset + s_DynamicIt->p_filesz > s_File.size())
        return s_Fail("PT_DYNAMIC out of range");

    std::vector<Elf64Dyn> s_Entries;
    for (uint64_t s_Offset = s_DynamicIt->p_offset; s_Offset + sizeof(Elf64Dyn) <= s_DynamicIt->p_offset + s_DynamicIt->p_filesz; s_Offset += sizeof(Elf64Dyn)) {
        Elf64Dyn s_Entry{};
        std::memcpy(&s_Entry, s_File.data() + s_Offset, sizeof(s_Entry));
        if (s_Entry.d_tag == 0 /* DT_NULL */)
            break;
        s_Entries.push_back(s_Entry);
    }

    // The current DT_NEEDED names live in .dynstr, found through DT_STRTAB's address
    const auto s_StrTabIt = std::ranges::find_if(s_Entries, [](const Elf64Dyn& p_Entry) { return p_Entry.d_tag == 5; /* DT_STRTAB */ });
    uint64_t s_StrTabOffset = 0;
    if (s_StrTabIt != s_Entries.end()) {
        for (const auto& s_Phdr : s_Phdrs) {
            if (s_Phdr.p_type == 1 /* PT_LOAD */ && s_StrTabIt->d_val >= s_Phdr.p_vaddr && s_StrTabIt->d_val < s_Phdr.p_vaddr + s_Phdr.p_filesz)
                s_StrTabOffset = s_Phdr.p_offset + (s_StrTabIt->d_val - s_Phdr.p_vaddr);
        }
    }

    static constexpr int64_t c_StrippedTags[] = {
        2,  // DT_PLTRELSZ
        3,  // DT_PLTGOT
        4,  // DT_HASH
        5,  // DT_STRTAB
        6,  // DT_SYMTAB
        7,  // DT_RELA
        8,  // DT_RELASZ
        9,  // DT_RELAENT
        10, // DT_STRSZ
        11, // DT_SYMENT
        14, // DT_SONAME (would point into the removed .dynstr)
        20, // DT_PLTREL
        23, // DT_JMPREL
        0x6ffffef5, // DT_GNU_HASH
        0x6ffffff0, // DT_VERSYM
        0x6ffffff9, // DT_RELACOUNT
        0x6ffffffc, // DT_VERDEF
        0x6ffffffd, // DT_VERDEFNUM
        0x6ffffffe, // DT_VERNEED
        0x6fffffff, // DT_VERNEEDNUM
    };

    std::vector<Elf64Dyn> s_Kept;
    for (auto s_Entry : s_Entries) {
        if (std::ranges::contains(c_StrippedTags, s_Entry.d_tag))
            continue;

        if (s_Entry.d_tag == 1 /* DT_NEEDED */) {
            if (s_StrTabOffset == 0 || s_StrTabOffset + s_Entry.d_val >= s_File.size())
                return s_Fail("DT_NEEDED name is not readable");

            const std::string s_Name(reinterpret_cast<const char*>(s_File.data() + s_StrTabOffset + s_Entry.d_val));
            const auto s_NeededIt = p_NeededOffsets.find(s_Name);
            if (s_NeededIt == p_NeededOffsets.end())
                return s_Fail(std::format("DT_NEEDED {} has no DT_SCE_STRTAB string", s_Name));

            s_Entry.d_val = s_NeededIt->second;
        }

        s_Kept.push_back(s_Entry);
    }

    // LIEF inserts each added DT_NEEDED before the previous ones. The "<module>.prx" strings are
    // laid out in module order (libkernel first), so ascending offsets restore that order.
    std::vector<uint64_t> s_NeededValues;
    for (const auto& s_Entry : s_Kept) {
        if (s_Entry.d_tag == 1 /* DT_NEEDED */)
            s_NeededValues.push_back(s_Entry.d_val);
    }
    std::ranges::sort(s_NeededValues);
    for (auto s_NeededValue = s_NeededValues.begin(); auto& s_Entry : s_Kept) {
        if (s_Entry.d_tag == 1 /* DT_NEEDED */)
            s_Entry.d_val = *s_NeededValue++;
    }

    // Same reversal for DT_SCE_NEEDED_MODULE; every real PS4 ELF lists them by ascending module Id
    std::vector<uint64_t> s_NeededModules;
    for (const auto& s_Entry : s_Kept) {
        if (s_Entry.d_tag == DT_SCE_NEEDED_MODULE)
            s_NeededModules.push_back(s_Entry.d_val);
    }
    std::ranges::sort(s_NeededModules, {}, [](uint64_t p_Value) { return SceModuleInfo{ .Value = p_Value }.Id; });
    for (auto s_NeededModule = s_NeededModules.begin(); auto& s_Entry : s_Kept) {
        if (s_Entry.d_tag == DT_SCE_NEEDED_MODULE)
            s_Entry.d_val = *s_NeededModule++;
    }

    std::memset(s_File.data() + s_DynamicIt->p_offset, 0, s_DynamicIt->p_filesz);
    std::memcpy(s_File.data() + s_DynamicIt->p_offset, s_Kept.data(), s_Kept.size() * sizeof(Elf64Dyn));

    if (g_Verbose)
        std::cout << std::format("{}info: .dynamic: removed {} standard entries, repointed DT_NEEDED into DT_SCE_STRTAB.{}",
            KINFO, s_Entries.size() - s_Kept.size(), KNRM) << std::endl;

    std::ofstream s_Output(p_Path, std::ios::binary | std::ios::trunc);
    s_Output.write(reinterpret_cast<const char*>(s_File.data()), static_cast<std::streamsize>(s_File.size()));
    return static_cast<bool>(s_Output);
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
