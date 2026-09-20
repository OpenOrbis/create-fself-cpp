//
// Created by godiwik on 1/27/26.
//

#ifndef CREATE_FSELF_CPP_ELF_INFO_H
#define CREATE_FSELF_CPP_ELF_INFO_H
#include <filesystem>
#include <string>
#include <optional>
#include <unordered_map>
#include <LIEF/LIEF.hpp>
#include <LIEF/ELF.hpp>
#include <utility>
#include <memory>
#include <iostream>

class ElfInfo
{
private:
    std::filesystem::path m_FilePath;
    std::unique_ptr<LIEF::ELF::Binary> m_ElfFile;

    // SLOP: Memoizes GetNidForSymbol() lookups - it's called once per matched import during
    // module/library resolution, and re-scanning symtab_symbols() each time is wasteful.
    mutable std::unordered_map<std::string, std::optional<std::string>> m_NidCache;

public:
    const std::string c_FInfoPrefix = ".openorbis.finfo.";
    const std::string c_FStubsPrefix = ".openorbis.fstubs.";

    explicit ElfInfo(std::filesystem::path p_FilePath) :
        m_FilePath(std::move(p_FilePath)) {

        m_ElfFile = LIEF::ELF::Parser::parse(m_FilePath.string());
        if (!m_ElfFile) {
            std::cerr << "[ElfInfo] Failed to load ELF file: " << m_FilePath << std::endl;
            return;
        }
    }

    [[nodiscard]] std::string GetLibraryName() const;
    [[nodiscard]] std::string GetModuleName() const;
    [[nodiscard]] std::string GetFileLocation() const;
    [[nodiscard]] std::vector<std::string> GetNeededLibraries() const;
    [[nodiscard]] std::vector<std::string> GetImportedFunctions() const;
    [[nodiscard]] std::vector<std::string> GetExportedFunctions() const;
    [[nodiscard]] std::vector<std::string> GetExportedObjects() const;

    [[nodiscard]] std::vector<std::string> GetImportedObjects() const;

    /**
     * Looks up a stub symbol by name (must live in an .openorbis.fstubs.* section) and reads its
     * NID out of the raw section content at the symbol's value - the NID is stored as a literal
     * null-terminated string there, not computed.
     *
     * @param p_Name The stub symbol name to look up (e.g. "sceKernelOpen")
     * @return The NID string if found, std::nullopt otherwise
     */
    [[nodiscard]] std::optional<std::string> GetNidForSymbol(const std::string& p_Name) const;

    [[nodiscard]] LIEF::ELF::Binary& GetElfFile() const;
    [[nodiscard]] bool ValidateELF() const;

    /**
     * Checks if the specified section is an OpenOrbis stub section
     * (.openorbis.fstubs.* or .openorbis.vstubs.*)
     *
     * @param p_Section The LIEF ELF section to be checked
     * @return True if OpenOrbis stub section, False otherwise
     */
    [[nodiscard]] static bool IsStubSection(const LIEF::ELF::Section* p_Section);

    /**
     * Checks if the specified symbol lives in an OpenOrbis stub section
     *
     * @param p_Symbol LIEF ELF Symbol to be checked
     * @return True if OpenOrbis stub symbol, false otherwise
     */
    [[nodiscard]] static bool IsStubSymbol(const LIEF::ELF::Symbol& p_Symbol);

protected:
    [[nodiscard]] std::string GetStubByName(const std::string_view& p_Prefix) const;

    static void replace_all(std::string& s, const std::string_view from, const std::string_view to) {
        if (from.empty()) return;

        std::size_t pos = 0;
        while ((pos = s.find(from, pos)) != std::string::npos)
        {
            s.replace(pos, from.size(), to);
            pos += to.size(); // advance past what we just inserted (C#-like)
        }
    }
};


#endif //CREATE_FSELF_CPP_ELF_INFO_H