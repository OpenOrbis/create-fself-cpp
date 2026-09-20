//
// Created by godiwik on 1/27/26.
//

#include "ElfInfo.h"

#include <regex>

std::string ElfInfo::GetLibraryName() const {
    return GetStubByName(c_FStubsPrefix);
}

std::string ElfInfo::GetModuleName() const {
    // SLOP: .openorbis.finfo.<module> sections carry zero content (just a bare section
    // directive, nothing else) - fine as long as nothing actually links the object, but once
    // stool started linking a real shared object instead of just compiling .o's, the linker
    // treats an entirely-empty section as dead weight and drops it (confirmed via readelf: only
    // .openorbis.fstubs.<library>, which has real symbol content, survives real linking).
    // stool's own directory layout already encodes the same information just as reliably -
    // <module>/<library>_stub.so - and always has, by construction (StubGenerator.cs passes the
    // exact same module name for both the section name and the directory) - so that's the
    // primary source now. The section lookup is kept as a fallback for any ELF not laid out this
    // way (e.g. an older, still-unlinked .o from the previous archive-style build).
    if (const auto s_ModuleFromPath = m_FilePath.parent_path().filename().string(); !s_ModuleFromPath.empty())
        return s_ModuleFromPath;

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
    // SLOP: Stub .so files have no .dynsym and no real code, so LIEF's .functions() heuristics
    // don't apply - any qualifying symtab symbol in an .openorbis.fstubs.* section is an export.
    std::vector<std::string> s_FunctionNames;

    for (const LIEF::ELF::Symbol& s_Symbol : GetElfFile().symtab_symbols()) {
        if (s_Symbol.binding() != LIEF::ELF::Symbol::BINDING::GLOBAL)
            continue;

        if (s_Symbol.type() != LIEF::ELF::Symbol::TYPE::FUNC)
            continue;

        if (!IsStubSymbol(s_Symbol))
            continue;

        s_FunctionNames.push_back(s_Symbol.name());
    }

    return s_FunctionNames;
}

std::vector<std::string> ElfInfo::GetExportedObjects() const {
    // SLOP: See GetExportedFunctions() - same reasoning, symtab-only, no dynamic_symbols() involved.
    std::vector<std::string> s_ObjectNames;

    for (const LIEF::ELF::Symbol& s_Symbol : GetElfFile().symtab_symbols()) {
        if (s_Symbol.binding() != LIEF::ELF::Symbol::BINDING::GLOBAL)
            continue;

        if (s_Symbol.type() != LIEF::ELF::Symbol::TYPE::OBJECT)
            continue;

        if (!IsStubSymbol(s_Symbol))
            continue;

        s_ObjectNames.push_back(s_Symbol.name());
    }

    return s_ObjectNames;
}

std::optional<std::string> ElfInfo::GetNidForSymbol(const std::string& p_Name) const {
    if (const auto s_CacheIt = m_NidCache.find(p_Name); s_CacheIt != m_NidCache.end())
        return s_CacheIt->second;

    for (const LIEF::ELF::Symbol& s_Symbol : GetElfFile().symtab_symbols()) {
        if (s_Symbol.name() != p_Name)
            continue;

        if (!IsStubSymbol(s_Symbol))
            continue;

        // SLOP: The NID is stored as a raw null-terminated string in the stub section's content,
        // starting at the symbol's value - it is not computed. value() is section-relative only
        // for an unlinked ET_REL object (sh_addr == 0 there, so subtracting it is a no-op); for a
        // real linked ET_DYN .so (stool now links one per library instead of just compiling to
        // .o - see PLAN.md's "Ground truth: the Phase 8 shortcut is real") it's an absolute
        // virtual address, so the section's own virtual_address() has to be subtracted back out.
        const auto s_Content = s_Symbol.section()->content();
        const auto s_Offset = s_Symbol.value() - s_Symbol.section()->virtual_address();

        if (s_Offset >= s_Content.size())
            break;

        auto s_End = s_Offset;
        while (s_End < s_Content.size() && s_Content[s_End] != 0)
            ++s_End;

        auto s_Nid = std::string(reinterpret_cast<const char*>(s_Content.data() + s_Offset), s_End - s_Offset);
        m_NidCache[p_Name] = s_Nid;
        return s_Nid;
    }

    m_NidCache[p_Name] = std::nullopt;
    return std::nullopt;
}

bool ElfInfo::IsStubSection(const LIEF::ELF::Section* p_Section) {
    static std::regex s_StubRegex(R"(^\.openorbis\.(f|v)stubs\.)");

    if (p_Section == nullptr)
        return false;

    return std::regex_search(p_Section->name(), s_StubRegex);
}

bool ElfInfo::IsStubSymbol(const LIEF::ELF::Symbol& p_Symbol) {
    if (!p_Symbol.section())
        return false;

    return IsStubSection(p_Symbol.section());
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