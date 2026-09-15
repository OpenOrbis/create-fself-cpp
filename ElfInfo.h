//
// Created by godiwik on 1/27/26.
//

#ifndef CREATE_FSELF_CPP_ELF_INFO_H
#define CREATE_FSELF_CPP_ELF_INFO_H
#include <filesystem>
#include <string>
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

    [[nodiscard]] LIEF::ELF::Binary& GetElfFile() const;
    [[nodiscard]] bool ValidateELF() const;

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