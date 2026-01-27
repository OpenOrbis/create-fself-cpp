#include <iostream>

#include "ElfInfo.h"
#include <filesystem>

#include "ModuleLibraryMapping.h"

std::vector<ElfInfo> LoadLibraries(const std::filesystem::path& p_Path);

// TIP To <b>Run</b> code, press <shortcut actionId="Run"/> or click the <icon src="AllIcons.Actions.Execute"/> icon in the gutter.
int main(int p_ArgCount, char* p_Args[])
{
    auto s_InputFilePath = "/home/godiwik/Documents/_bin/openorbis-samples/hello_world/hello_world/x64/Debug/hello_world.elf";
    auto s_OutputFilePath = "output.elf";
    auto s_LibraryPath = "/home/godiwik/Documents/_bin/orbis455/";
    auto s_OverridesPath = "";

    auto s_LibrariesInPath = LoadLibraries(std::filesystem::path(s_LibraryPath));

#if defined(DEBUG)
    for (auto& s_ElfInfo : s_LibrariesInPath) {
        std::cout << s_ElfInfo.GetModuleName() << ":" << s_ElfInfo.GetLibraryName() << std::endl;
    }
#endif

    ElfInfo s_InputElfInfo(s_InputFilePath);
    auto& s_InputElf = s_InputElfInfo.GetElfFile();

    auto s_NeededLibraries = s_InputElfInfo.GetNeededLibraries();
    std::vector<std::string> s_FilteredSharedLibraries;

    // Restrict our search list
    for (const auto& s_SharedObjectInfo : s_LibrariesInPath) {
        const auto s_ModuleName = s_SharedObjectInfo.GetModuleName();

        // Check to see if our module is in our needed list
        if (std::ranges::find(s_NeededLibraries, s_ModuleName) != s_NeededLibraries.end()) {
            s_FilteredSharedLibraries.push_back(s_ModuleName);
        }
    }

    // Create a new library mapping
    std::vector<ModuleLibraryMapping> s_ModuleLibraryMappings;

    // Iterate all functions that are in the input elf
    auto s_Functions = s_InputElfInfo.GetFunctions();

    // For each of our functions names in the input elf
    for (auto& s_FunctionName : s_Functions) {

        // Iterate all the shared elf infos
        for (auto& s_SharedElfInfo : s_LibrariesInPath) {
            // Get the functions in the shared library
            auto s_SharedObjectSymbols = s_SharedElfInfo.GetFunctions();

            for (auto& s_SharedObjectSymbol : s_SharedObjectSymbols) {
                if (s_FunctionName != s_SharedObjectSymbol)
                    continue;

                std::cout << "found " << s_FunctionName << " in " << s_SharedElfInfo.GetLibraryName() << std::endl;

                // Attempt to get a mapping if it exists
                ModuleLibraryMapping* s_Mapping = nullptr;

                if (auto s_It = std::find_if(s_ModuleLibraryMappings.begin(), s_ModuleLibraryMappings.end(),
                    [&](const ModuleLibraryMapping& Mapping) {
                        return Mapping.GetName() == s_SharedObjectSymbol &&
                            Mapping.GetModule() == s_SharedElfInfo.GetModuleName();
                    }); s_It != s_ModuleLibraryMappings.end()) {
                    s_Mapping = &(*s_It);
                }

                // Grade-A level fuckery
                if (s_Mapping != nullptr) {
                    auto& s_Libraries = s_Mapping->GetLibraries();
                    s_Libraries.emplace_back(std::move(s_SharedElfInfo));
                }
                else {
                    ModuleLibraryMapping s_NewMapping(s_FunctionName, s_SharedElfInfo.GetModuleName());
                    s_NewMapping.GetLibraries().emplace_back(std::move(s_SharedElfInfo));
                    s_ModuleLibraryMappings.push_back(s_NewMapping);
                }
            }
        }
    }

    return 0;
}

std::vector<ElfInfo> LoadLibraries(const std::filesystem::path& p_Path)
{
    std::error_code s_Error;
    std::vector<ElfInfo> s_Libraries;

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
        ElfInfo s_Info(s_FilePath);

        // Validate our ELF
        if (!s_Info.ValidateELF())
            continue;

        // Add the ELFInfo to our libraries list
        s_Libraries.push_back(std::move(s_Info));
    }

    return s_Libraries;
}