//
// Created by godiwik on 1/27/26.
//

#include "ElfInfo.h"

std::string ElfInfo::GetLibraryName() const {
    return GetStubByName(c_FStubsPrefix);
}

std::string ElfInfo::GetModuleName() const {
    return GetStubByName(c_FInfoPrefix);
}

std::string ElfInfo::GetFileLocation() const {
    return m_FilePath.string();
}

std::vector<std::string> ElfInfo::GetNeededLibraries() const {
    std::vector<std::string> s_NeededLibraries;

    // Get the sections count
    const auto s_InputElfSectionsCount = m_ElfFile.sections.size();

    // Iterate all sections
    for (auto s_InputSectionIndex = 0; s_InputSectionIndex < s_InputElfSectionsCount; s_InputSectionIndex++) {
        ELFIO::section* s_InputSection = m_ElfFile.sections[s_InputSectionIndex];

        // Filter out anything that is not SHT_DYNAMIC with the name .dynamic
        if (s_InputSection->get_type() != ELFIO::SHT_DYNAMIC ||
            s_InputSection->get_name() != ".dynamic")
            continue;

        // Use ELFIO's accessor
        const ELFIO::dynamic_section_accessor s_Dynamic(m_ElfFile, s_InputSection);

        // Get the count of dynamic entries
        const auto s_DynamicCount = s_Dynamic.get_entries_num();

        // Iterate all dynamic entries
        for (auto s_DynamicEntryIndex = 0; s_DynamicEntryIndex < s_DynamicCount; s_DynamicEntryIndex++) {
            ELFIO::Elf_Xword s_Tag = 0;
            ELFIO::Elf_Xword s_Value = 0;
            std::string s_String;

            // Get the dynamic entry
            if (!s_Dynamic.get_entry(s_DynamicEntryIndex, s_Tag, s_Value, s_String))
                continue;

            // We only want the needed dynamic tags
            if (s_Tag != ELFIO::DT_NEEDED)
                continue;

            replace_all(s_String, ".so", "");

            s_NeededLibraries.push_back(s_String);
        }
    }

    return s_NeededLibraries;
}

std::vector<std::string> ElfInfo::GetFunctions() const {
    return GetSymbolNamesByType(ELFIO::STT_FUNC);
}

std::vector<std::string> ElfInfo::GetObjects() const {
    return GetSymbolNamesByType(ELFIO::STT_OBJECT);
}

std::vector<std::string> ElfInfo::GetSymbolNamesByType(unsigned char p_Type) const {
    std::vector<std::string> s_Functions;

    const auto s_SectionsCount = m_ElfFile.sections.size();
    for (auto s_SectionIndex = 0; s_SectionIndex < s_SectionsCount; s_SectionIndex++) {
        ELFIO::section* s_Section = m_ElfFile.sections[s_SectionIndex];

        if (s_Section->get_name() != ".symtab")
            continue;

        if (s_Section->get_type() != ELFIO::SHT_SYMTAB)
            continue;

        const ELFIO::symbol_section_accessor s_Symbols(m_ElfFile, s_Section);

        const auto s_SymbolCount = s_Symbols.get_symbols_num();
        for (auto s_SymbolIndex = 0; s_SymbolIndex < s_SymbolCount; s_SymbolIndex++) {
            std::string s_SymbolName;
            ELFIO::Elf64_Addr s_SymbolAddress = 0;
            unsigned char s_Type = 0;
            unsigned char s_Bind = 0;
            ELFIO::Elf_Xword s_SymbolSize = 0;
            unsigned char s_Other = 0;
            ELFIO::Elf_Half s_SectionIndexRef = 0;
            if (!s_Symbols.get_symbol(s_SymbolIndex, s_SymbolName, s_SymbolAddress, s_SymbolSize, s_Bind, s_Type, s_SectionIndexRef, s_Other))
                continue;

            if (s_Type != p_Type)
                continue;

            s_Functions.push_back(s_SymbolName);
        }
    }

    return s_Functions;
}

ELFIO::elfio & ElfInfo::GetElfFile() {
    return m_ElfFile;
}

bool ElfInfo::ValidateELF() const {
    // Validate ELF class
    auto s_Class = m_ElfFile.get_class();
    if (s_Class != ELFIO::ELFCLASS64) {
        std::cerr << "err: invalid class" << std::endl;
        return false;
    }

    // Validate LSB
    if (m_ElfFile.get_encoding() != ELFIO::ELFDATA2LSB) {
        std::cerr << "err: invalid encoding" << std::endl;
        return false;
    }

    // Validate machine type
    if (m_ElfFile.get_machine() != ELFIO::EM_X86_64) {
        std::cerr << "err: invalid machine" << std::endl;
        return false;
    }

    return true;
}

std::string ElfInfo::GetStubByName(const std::string &p_Prefix) const {
    // Get the section count
    const auto s_SectionCount = m_ElfFile.sections.size();

    // Iterate each section
    for (auto i = 0; i < s_SectionCount; ++i) {
        const ELFIO::section* s_Section = m_ElfFile.sections[i];

        // Get the section name
        const auto s_SectionName = s_Section->get_name();

        // Check if the section name starts with our prefix
        if (!s_SectionName.starts_with(p_Prefix))
            continue;

        // Return the name after the prefix
        return s_SectionName.substr(p_Prefix.length());
    }

    // No sections were found, return empty
    return "";
}

ELFIO::section* ElfInfo::GetSectionByName(const std::string &p_Name) const {
    // Get the section count
    const auto s_SectionCount = m_ElfFile.sections.size();

    // Iterate each section
    for (auto i = 0; i < s_SectionCount; ++i) {
        ELFIO::section* s_Section = m_ElfFile.sections[i];

        // Get the section name
        const auto s_SectionName = s_Section->get_name();

        // Check if the section name matches our name
        if (s_SectionName == p_Name)
            return s_Section;
    }

    // No sections were found, return nullptr
    return nullptr;
}
