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
    // Hold our list of needed libraries
    std::vector<std::string> s_NeededLibraries;

    // Iterate all the dynamic entries
    for (const LIEF::ELF::DynamicEntry& s_Entry : GetElfFile().dynamic_entries()) {
        // We only want the needed dynamic tags
        if (const auto s_Tag = s_Entry.tag(); s_Tag != LIEF::ELF::DynamicEntry::TAG::NEEDED)
            continue;

        // Get the library name
        const auto& s_Library = dynamic_cast<const LIEF::ELF::DynamicEntryLibrary&>(s_Entry);
        std::string s_String = s_Library.name();

        // Strip the .so from the library name
        replace_all(s_String, ".so", "");

        // Add the library to our list
        s_NeededLibraries.push_back(s_String);
    }

    return s_NeededLibraries;
}

std::vector<std::string> ElfInfo::GetImportedFunctions() const {
    std::vector<std::string> s_FunctionNames;

    for (const LIEF::Function& s_Function : GetElfFile().functions()) {
        if (s_Function.flags() != LIEF::Function::FLAGS::IMPORTED)
            continue;

        s_FunctionNames.push_back(s_Function.name());
    }

    return s_FunctionNames;
}

std::vector<std::string> ElfInfo::GetExportedFunctions() const {
    std::vector<std::string> s_FunctionNames;

    for (const LIEF::Function& s_Function : GetElfFile().functions()) {
        if (s_Function.flags() != LIEF::Function::FLAGS::EXPORTED)
            continue;

        s_FunctionNames.push_back(s_Function.name());
    }

    return s_FunctionNames;
}

std::vector<std::string> ElfInfo::GetExportedObjects() const {
    // ELF Files have 2 separate symbol tables and STT_OBJECT symbols can be in one, another, or both
    std::vector<std::string> s_ObjectNames;

    // Iterate through dynamic symbols and look for objects
    for (const LIEF::ELF::Symbol& s_Symbol : GetElfFile().dynamic_symbols()) {
        if (s_Symbol.type() == LIEF::ELF::Symbol::TYPE::OBJECT) {
            // We only care about imported symbols
            if (!s_Symbol.is_exported())
                continue;

            s_ObjectNames.push_back(s_Symbol.name());
        }
    }

    // Iterate through static symbols and look for objects
    for (const LIEF::ELF::Symbol& s_Symbol : GetElfFile().symtab_symbols()) {
        if (s_Symbol.type() == LIEF::ELF::Symbol::TYPE::OBJECT) {
            // We only care about imported symbols
            if (!s_Symbol.is_exported())
                continue;

            s_ObjectNames.push_back(s_Symbol.name());
        }
    }

    return s_ObjectNames;
}

std::vector<std::string> ElfInfo::GetImportedObjects() const {
    // ELF Files have 2 separate symbol tables and STT_OBJECT symbols can be in one, another, or both
    std::vector<std::string> s_ObjectNames;

    // Iterate through dynamic symbols and look for objects
    for (const LIEF::ELF::Symbol& s_Symbol : GetElfFile().dynamic_symbols()) {
        if (s_Symbol.type() == LIEF::ELF::Symbol::TYPE::OBJECT) {
            // We only care about imported symbols
            if (!s_Symbol.is_imported())
                continue;

            s_ObjectNames.push_back(s_Symbol.name());
        }
    }

    // Iterate through static symbols and look for objects
    for (const LIEF::ELF::Symbol& s_Symbol : GetElfFile().symtab_symbols()) {
        if (s_Symbol.type() == LIEF::ELF::Symbol::TYPE::OBJECT) {
            // We only care about imported symbols
            if (!s_Symbol.is_imported())
                continue;

            s_ObjectNames.push_back(s_Symbol.name());
        }
    }

    return s_ObjectNames;
}

LIEF::ELF::Binary& ElfInfo::GetElfFile() const {
    return *m_ElfFile;
}

bool ElfInfo::ValidateELF() const {
    const auto& s_ElfFile = GetElfFile();

    // Validate ELF class
    const auto s_Class = s_ElfFile.header().identity_class();
    if (s_Class != LIEF::ELF::Header::CLASS::ELF64) {
        std::cerr << "err: invalid class" << std::endl;
        return false;
    }

    // Validate LSB
    /*if (s_ElfFile.header(). != ELFIO::ELFDATA2LSB) {
        std::cerr << "err: invalid encoding" << std::endl;
        return false;
    }*/

    // Validate machine type
    if (s_ElfFile.header().machine_type() != LIEF::ELF::ARCH::X86_64) {
        std::cerr << "err: invalid machine" << std::endl;
        return false;
    }

    return true;
}

std::string ElfInfo::GetStubByName(const std::string_view& p_Prefix) const {
    for (auto& s_Section : GetElfFile().sections()) {
        const auto s_SectionName = s_Section.name();

        if (!s_SectionName.starts_with(p_Prefix))
            continue;

        return s_SectionName.substr(p_Prefix.length());
    }

    return "";
}