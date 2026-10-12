//
// Checks that an input ELF was linked into the PS4 segment layout (see PLAN_MERGE.md).
//

#include "Layout.h"
#include <algorithm>
#include <format>
#include "SceHeaders.h"

namespace {
    using LIEF::ELF::Segment;

    constexpr uint64_t c_PhdrSize = 56; // sizeof(Elf64_Phdr)

    std::string LinkHint(Config::ExecutableType p_Type, const std::string& p_Flags = "") {
        return std::format("Link with ld.lld {}-T {} (see README.md)", p_Flags.empty() ? "" : p_Flags + " ",
            p_Type == Config::ExecutableType::Prx ? "ps4_prx.ld" : "ps4_eboot.ld");
    }

    bool IsReadOnly(const Segment& p_Segment) {
        return !p_Segment.has(Segment::FLAGS::X) && !p_Segment.has(Segment::FLAGS::W);
    }

    // Either RELRO marker: GNU_RELRO from the linker, or an already-converted PT_SCE_RELRO
    const Segment* FindRelro(const LIEF::ELF::Binary& p_Elf) {
        if (const auto* s_Relro = p_Elf.get(Segment::TYPE::GNU_RELRO))
            return s_Relro;

        return p_Elf.get(static_cast<Segment::TYPE>(PT_SCE_RELRO));
    }

}

const Segment* Layout::FindRelroLoad(const LIEF::ELF::Binary& p_Elf) {
    const auto* s_Relro = p_Elf.get(Segment::TYPE::GNU_RELRO);
    if (s_Relro == nullptr)
        return nullptr;

    for (const auto& s_Segment : p_Elf.segments()) {
        if (!s_Segment.is_load() || s_Segment.virtual_address() != s_Relro->virtual_address())
            continue;

        // RELRO's end rounded up to the segment's page must cover the whole PT_LOAD
        const auto s_Alignment = std::max<uint64_t>(s_Segment.alignment(), 1);
        const auto s_RelroEnd = s_Relro->virtual_address() + s_Relro->virtual_size();
        const auto s_RelroEndAligned = (s_RelroEnd + s_Alignment - 1) / s_Alignment * s_Alignment;
        if (s_Segment.virtual_address() + s_Segment.virtual_size() <= s_RelroEndAligned)
            return &s_Segment;
    }

    return nullptr;
}

Segment* Layout::FindRelroLoad(LIEF::ELF::Binary& p_Elf) {
    return const_cast<Segment*>(FindRelroLoad(static_cast<const LIEF::ELF::Binary&>(p_Elf)));
}

// Same acceptance rules as LIEF's SEGMENT_GAP program header relocation
// (Binary::relocate_phdr_table_v1), plus room for the segments we add afterwards.
bool Layout::HasRoomForPhdrTable(const LIEF::ELF::Binary& p_Elf, uint64_t* p_Available, uint64_t* p_Required) {
    std::vector<const Segment*> s_Loads;
    for (const auto& s_Segment : p_Elf.segments()) {
        if (s_Segment.is_load())
            s_Loads.push_back(&s_Segment);
    }

    uint64_t s_Available = 0;
    for (size_t i = 0; i + 1 < s_Loads.size(); ++i) {
        const auto* s_Current = s_Loads[i];
        if (s_Current->virtual_size() != s_Current->physical_size())
            continue;

        const auto s_End = s_Current->file_offset() + s_Current->physical_size();
        const auto s_NextOffset = s_Loads[i + 1]->file_offset();
        if (s_NextOffset > s_End)
            s_Available = std::max(s_Available, s_NextOffset - s_End);
    }

    const uint64_t s_Count = p_Elf.header().numberof_segments();
    const uint64_t s_Required = c_PhdrSize * (s_Count + std::max({ s_Count, AddedSegmentCount, uint64_t{2} }));

    if (p_Available != nullptr)
        *p_Available = s_Available;
    if (p_Required != nullptr)
        *p_Required = s_Required;

    return s_Available >= s_Required;
}

std::vector<LayoutIssue> Layout::CheckInputLayout(const LIEF::ELF::Binary& p_Elf, Config::ExecutableType p_Type, size_t p_ExportCount) {
    std::vector<LayoutIssue> s_Issues;
    const auto s_LinkHint = LinkHint(p_Type);
    const auto* s_RelroLoad = FindRelroLoad(p_Elf);

    std::vector<const Segment*> s_Loads;
    for (const auto& s_Segment : p_Elf.segments()) {
        if (s_Segment.is_load())
            s_Loads.push_back(&s_Segment);
    }

    // Too many loadable segments: the PS4 accepts R E, RELRO and RW only
    const auto s_NonRelroLoads = s_Loads.size() - (s_RelroLoad != nullptr ? 1 : 0);
    if (s_Loads.size() > 3 || s_NonRelroLoads > 2) {
        s_Issues.push_back({
            std::format("input has {} PT_LOAD segments; the PS4 loader accepts only R E, RELRO and RW", s_Loads.size()),
            s_LinkHint, true
        });
    }

    // Page size
    for (const auto* s_Load : s_Loads) {
        if (s_Load->alignment() < PageSize || s_Load->virtual_address() % PageSize != 0) {
            s_Issues.push_back({
                std::format("PT_LOAD at 0x{:x} is aligned to 0x{:x}; PS4 segments must be aligned to 16 KiB (0x{:x})", s_Load->virtual_address(), s_Load->alignment(), PageSize),
                LinkHint(p_Type, "-z max-page-size=0x4000"), true
            });
            break;
        }
    }

    // Read-only data outside R E (only the RELRO PT_LOAD may be read-only)
    for (const auto* s_Load : s_Loads) {
        if (s_Load != s_RelroLoad && IsReadOnly(*s_Load)) {
            s_Issues.push_back({
                std::format("read-only PT_LOAD at 0x{:x}; read-only data such as .rodata must be in the R E segment", s_Load->virtual_address()),
                s_LinkHint, true
            });
            break;
        }
    }

    // Lazy binding: .got.plt must be inside RELRO
    uint64_t s_GotPltStart = 0;
    uint64_t s_GotPltEnd = 0;
    if (const auto* s_GotPlt = p_Elf.get_section(".got.plt")) {
        s_GotPltStart = s_GotPlt->virtual_address();
        s_GotPltEnd = s_GotPltStart + s_GotPlt->size();
    } else if (const auto* s_PltGot = p_Elf.get(LIEF::ELF::DynamicEntry::TAG::PLTGOT)) {
        s_GotPltStart = s_PltGot->value();
        s_GotPltEnd = s_GotPltStart + 1;
    }

    if (s_GotPltStart != 0) {
        const auto* s_Relro = FindRelro(p_Elf);
        const bool s_Inside = s_Relro != nullptr &&
            s_GotPltStart >= s_Relro->virtual_address() &&
            s_GotPltEnd <= s_Relro->virtual_address() + s_Relro->virtual_size();
        if (!s_Inside) {
            s_Issues.push_back({
                std::format(".got.plt at 0x{:x} is outside RELRO (lazy binding)", s_GotPltStart),
                LinkHint(p_Type, "-z now"), true
            });
        }
    }

    // No room for the grown program header table
    uint64_t s_Available = 0;
    uint64_t s_Required = 0;
    if (!HasRoomForPhdrTable(p_Elf, &s_Available, &s_Required)) {
        s_Issues.push_back({
            std::format("only 0x{:x} bytes free after a PT_LOAD for the program header table (0x{:x} needed); the layout will shift by 0x1000 and lose 16 KiB alignment", s_Available, s_Required),
            s_LinkHint, true
        });
    }

    // Address order must be R E < RELRO < RW (read-only non-RELRO loads are reported above)
    {
        std::vector<const Segment*> s_Sorted = s_Loads;
        std::ranges::sort(s_Sorted, {}, [](const Segment* p_Segment) { return p_Segment->virtual_address(); });

        int s_LastRank = -1;
        for (const auto* s_Load : s_Sorted) {
            int s_Rank;
            if (s_Load == s_RelroLoad)
                s_Rank = 1;
            else if (s_Load->has(Segment::FLAGS::X))
                s_Rank = 0;
            else if (s_Load->has(Segment::FLAGS::W))
                s_Rank = 2;
            else
                continue;

            if (s_Rank < s_LastRank) {
                s_Issues.push_back({
                    "PT_LOAD segments are not ordered R E, RELRO, RW by address; the output will not load",
                    s_LinkHint, true
                });
                break;
            }
            s_LastRank = s_Rank;
        }
    }

    // Allocated sections must sit inside a PT_LOAD with matching permissions. With ps4_*.ld, a
    // section the script doesn't list (an orphan) joins the segment of the section before it.
    {
        using LIEF::ELF::Section;
        std::vector<std::string> s_Unloaded;
        std::vector<std::string> s_WrongPermissions;
        for (const auto& s_Section : p_Elf.sections()) {
            if (!s_Section.has(Section::FLAGS::ALLOC) || s_Section.size() == 0)
                continue;

            // .tbss takes no space in the loaded image
            if (s_Section.has(Section::FLAGS::TLS) && s_Section.type() == Section::TYPE::NOBITS)
                continue;

            const auto s_Start = s_Section.virtual_address();
            const auto s_End = s_Start + s_Section.size();
            const auto s_LoadIt = std::ranges::find_if(s_Loads, [&](const Segment* p_Load) {
                return s_Start >= p_Load->virtual_address() && s_End <= p_Load->virtual_address() + p_Load->virtual_size();
            });

            if (s_LoadIt == s_Loads.end()) {
                s_Unloaded.push_back(s_Section.name());
                continue;
            }

            // Writable sections may sit in RELRO (.got, .dynamic, ...); the loader relocates before protecting it
            const auto* s_Load = *s_LoadIt;
            const bool s_BadExec = s_Section.has(Section::FLAGS::EXECINSTR) && !s_Load->has(Segment::FLAGS::X);
            const bool s_BadWrite = s_Section.has(Section::FLAGS::WRITE) && !s_Load->has(Segment::FLAGS::W) && s_Load != s_RelroLoad;
            if (s_BadExec || s_BadWrite)
                s_WrongPermissions.push_back(std::format("{} ({} in {} segment at 0x{:x})", s_Section.name(), s_BadExec ? "executable" : "writable",
                    s_Load->has(Segment::FLAGS::X) ? "R E" : (s_Load->has(Segment::FLAGS::W) ? "RW" : "read-only"), s_Load->virtual_address()));
        }

        const auto s_Join = [](const std::vector<std::string>& p_Names) {
            std::string s_Joined;
            for (const auto& s_Name : p_Names)
                s_Joined += (s_Joined.empty() ? "" : ", ") + s_Name;
            return s_Joined;
        };

        if (!s_Unloaded.empty()) {
            s_Issues.push_back({
                std::format("allocated section(s) outside every PT_LOAD, so they won't be loaded: {}", s_Join(s_Unloaded)),
                std::format("Add them to the right segment in {}", p_Type == Config::ExecutableType::Prx ? "ps4_prx.ld" : "ps4_eboot.ld")
            });
        }

        if (!s_WrongPermissions.empty()) {
            s_Issues.push_back({
                std::format("section(s) in a segment with the wrong permissions: {}", s_Join(s_WrongPermissions)),
                std::format("List them in the matching segment in {} (unlisted sections join the segment of the section before them)",
                    p_Type == Config::ExecutableType::Prx ? "ps4_prx.ld" : "ps4_eboot.ld")
            });
        }
    }

    // Wrong linker script for the requested type
    const bool s_IsPrx = p_Type == Config::ExecutableType::Prx;
    const auto s_OtherParamType = static_cast<Segment::TYPE>(s_IsPrx ? PT_SCE_PROC_PARAM : PT_SCE_MODULE_PARAM);
    if (p_Elf.has(s_OtherParamType)) {
        s_Issues.push_back({
            std::format("input has a {} header but -t {} was requested", s_IsPrx ? "PT_SCE_PROC_PARAM" : "PT_SCE_MODULE_PARAM", s_IsPrx ? "prx" : "eboot"),
            s_LinkHint
        });
    }

    // Param section missing
    const auto* s_ParamSectionName = s_IsPrx ? ".sce_module_param" : ".sce_process_param";
    if (p_Elf.get_section(s_ParamSectionName) == nullptr) {
        s_Issues.push_back({
            std::format("input has no {} section; a default will be synthesized, but it will not be inside a loaded segment", s_ParamSectionName),
            std::format("Define a writable {} variable (see README.md)", s_ParamSectionName)
        });
    }

    // PRX with no exports
    if (s_IsPrx && p_ExportCount == 0) {
        s_Issues.push_back({
            "PRX exports no symbols",
            "With --target=x86_64-scei-ps4 symbols are hidden by default; mark exports __declspec(dllexport)"
        });
    }

    // DT_INIT / DT_FINI: every real PS4 ELF has both, pointing at the crt's .init / .fini
    const bool s_HasInit = p_Elf.has(LIEF::ELF::DynamicEntry::TAG::INIT);
    const bool s_HasFini = p_Elf.has(LIEF::ELF::DynamicEntry::TAG::FINI);
    if (!s_HasInit || !s_HasFini) {
        s_Issues.push_back({
            std::format("input has no {}; every PS4 ELF has DT_INIT and DT_FINI (from the crt's .init/.fini)",
                !s_HasInit && !s_HasFini ? "DT_INIT or DT_FINI" : (s_HasInit ? "DT_FINI" : "DT_INIT")),
            "Link a crt that defines _init and _fini; lld emits DT_INIT/DT_FINI for them"
        });
    }

    // OS/ABI
    const auto s_OsAbi = p_Elf.header().identity_os_abi();
    if (s_OsAbi != LIEF::ELF::Header::OS_ABI::FREEBSD) {
        s_Issues.push_back({
            std::format("input OS/ABI is {}, not FreeBSD", LIEF::ELF::to_string(s_OsAbi)),
            "Compile with --target=x86_64-scei-ps4"
        });
    }

    return s_Issues;
}

std::vector<LayoutIssue> Layout::CheckDynamicRoom(const LIEF::ELF::Binary& p_Elf, Config::ExecutableType p_Type, uint64_t p_OriginalDynamicSize) {
    // Same size LIEF's builder computes (ExeLayout::dynamic_size), DT_NULL included
    const uint64_t s_Needed = p_Elf.dynamic_entries().size() * 16;
    if (p_OriginalDynamicSize == 0 || s_Needed <= p_OriginalDynamicSize)
        return {};

    return {{
        std::format(".dynamic needs 0x{:x} bytes but the input reserved 0x{:x}; it will be moved into an extra PT_LOAD", s_Needed, p_OriginalDynamicSize),
        LinkHint(p_Type), true
    }};
}

std::vector<LoadSnapshot> Layout::SnapshotLoads(const LIEF::ELF::Binary& p_Elf) {
    std::vector<LoadSnapshot> s_Loads;
    for (const auto& s_Segment : p_Elf.segments()) {
        if (s_Segment.is_load())
            s_Loads.push_back({ s_Segment.virtual_address(), s_Segment.virtual_size(), s_Segment.alignment(), s_Segment.has(Segment::FLAGS::X) });
    }
    return s_Loads;
}

std::vector<LayoutIssue> Layout::CheckOutputLayout(const LIEF::ELF::Binary& p_Elf, Config::ExecutableType p_Type,
    const std::vector<LoadSnapshot>* p_InputLoads, bool p_ExpectParam) {
    std::vector<LayoutIssue> s_Issues;
    const auto s_Add = [&](std::string p_Message) { s_Issues.push_back({ std::move(p_Message), "", true }); };

    const Segment* s_Text = nullptr;
    const Segment* s_Data = nullptr;
    size_t s_LoadCount = 0;
    size_t s_RelroCount = 0;
    const Segment* s_Relro = nullptr;
    for (const auto& s_Segment : p_Elf.segments()) {
        if (s_Segment.is_load()) {
            ++s_LoadCount;
            if (s_Segment.has(Segment::FLAGS::X))
                s_Text = &s_Segment;
            else if (s_Segment.has(Segment::FLAGS::W))
                s_Data = &s_Segment;
        } else if (s_Segment.type() == static_cast<Segment::TYPE>(PT_SCE_RELRO)) {
            ++s_RelroCount;
            s_Relro = &s_Segment;
        }
    }

    // R E, optional PT_SCE_RELRO, RW - nothing else loadable
    if (s_LoadCount != 2 || s_Text == nullptr || s_Data == nullptr)
        s_Add(std::format("output has {} PT_LOAD segments; expected exactly one R E and one RW", s_LoadCount));
    if (s_RelroCount > 1)
        s_Add(std::format("output has {} PT_SCE_RELRO segments; expected at most one", s_RelroCount));
    if (p_Elf.has(Segment::TYPE::GNU_RELRO))
        s_Add("output still has a GNU_RELRO segment");

    // Address order and overlap
    std::vector<const Segment*> s_Ordered;
    for (const auto* s_Segment : { s_Text, s_Relro, s_Data }) {
        if (s_Segment != nullptr)
            s_Ordered.push_back(s_Segment);
    }
    for (size_t i = 0; i + 1 < s_Ordered.size(); ++i) {
        if (s_Ordered[i]->virtual_address() + s_Ordered[i]->virtual_size() > s_Ordered[i + 1]->virtual_address()) {
            s_Add("loadable segments are not ordered R E, RELRO, RW by address, or overlap");
            break;
        }
    }

    // 16 KiB alignment
    for (const auto* s_Segment : s_Ordered) {
        if (s_Segment->virtual_address() % PageSize != 0 || s_Segment->file_offset() % PageSize != s_Segment->virtual_address() % PageSize) {
            s_Add(std::format("loadable segment at 0x{:x} (file offset 0x{:x}) is not 16 KiB aligned", s_Segment->virtual_address(), s_Segment->file_offset()));
            break;
        }
    }

    // Param header: at most one, of the right type, inside RW
    const bool s_IsPrx = p_Type == Config::ExecutableType::Prx;
    const auto s_ParamType = static_cast<Segment::TYPE>(s_IsPrx ? PT_SCE_MODULE_PARAM : PT_SCE_PROC_PARAM);
    const auto* s_ParamName = s_IsPrx ? "PT_SCE_MODULE_PARAM" : "PT_SCE_PROC_PARAM";
    size_t s_ParamCount = 0;
    for (const auto& s_Segment : p_Elf.segments()) {
        if (s_Segment.type() != s_ParamType)
            continue;

        ++s_ParamCount;
        const bool s_Inside = s_Data != nullptr &&
            s_Segment.virtual_address() >= s_Data->virtual_address() &&
            s_Segment.virtual_address() + s_Segment.virtual_size() <= s_Data->virtual_address() + s_Data->virtual_size();
        if (!s_Inside)
            s_Add(std::format("{} at 0x{:x} is not inside the RW segment", s_ParamName, s_Segment.virtual_address()));
    }
    if (s_ParamCount > 1)
        s_Add(std::format("output has {} {} headers; expected one", s_ParamCount, s_ParamName));
    if (s_ParamCount == 0 && p_ExpectParam)
        s_Add(std::format("output has no {} header", s_ParamName));

    // Every input PT_LOAD keeps its address and size
    if (p_InputLoads != nullptr) {
        for (const auto& s_Input : *p_InputLoads) {
            const Segment* s_Match = nullptr;
            for (const auto* s_Segment : s_Ordered) {
                if (s_Segment->virtual_address() == s_Input.VirtualAddress)
                    s_Match = s_Segment;
            }

            const auto s_PageEnd = (s_Input.MemorySize + s_Input.Alignment - 1) / std::max<uint64_t>(s_Input.Alignment, 1) * s_Input.Alignment;
            const bool s_Kept = s_Match != nullptr && (s_Match->virtual_size() == s_Input.MemorySize ||
                (s_Input.Executable && s_Match->virtual_size() > s_Input.MemorySize && s_Match->virtual_size() <= s_PageEnd));
            if (!s_Kept)
                s_Add(std::format("input PT_LOAD at 0x{:x} (size 0x{:x}) was moved or resized", s_Input.VirtualAddress, s_Input.MemorySize));
        }
    }

    return s_Issues;
}
