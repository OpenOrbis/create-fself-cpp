//
// Created by godiwik on 1/27/26.
//

#ifndef CREATE_FSELF_CPP_ELF_INFO_H
#define CREATE_FSELF_CPP_ELF_INFO_H
#include <filesystem>
#include <string>
#include <elfio/elfio.hpp>
#include <utility>

class ElfInfo
{
private:
    std::filesystem::path m_FilePath;
    ELFIO::elfio m_ElfFile;

public:
    const std::string c_FInfoPrefix = ".openorbis.finfo.";
    const std::string c_FStubsPrefix = ".openorbis.fstubs.";

    explicit ElfInfo(std::filesystem::path p_FilePath) :
        m_FilePath(std::move(p_FilePath)) {

        if (!m_ElfFile.load(m_FilePath.string())) {
            std::cerr << "[ElfInfo] Failed to load ELF file: " << m_FilePath << std::endl;
            return;
        }
    }

    [[nodiscard]] std::string GetLibraryName() const;
    [[nodiscard]] std::string GetModuleName() const;
    [[nodiscard]] std::string GetFileLocation() const;
    [[nodiscard]] std::vector<std::string> GetNeededLibraries() const;
    [[nodiscard]] std::vector<std::string> GetFunctions() const;
    [[nodiscard]] std::vector<std::string> GetObjects() const;
    [[nodiscard]] ELFIO::elfio& GetElfFile();
    [[nodiscard]] bool ValidateELF() const;
    [[nodiscard]] ELFIO::section* GetSectionByName(const std::string& p_Name) const;

protected:
    [[nodiscard]] std::vector<std::string> GetSymbolNamesByType(unsigned char p_Type) const;

    [[nodiscard]] std::string GetStubByName(const std::string& p_Prefix) const;

    static void replace_all(std::string& s, std::string_view from, std::string_view to) {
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