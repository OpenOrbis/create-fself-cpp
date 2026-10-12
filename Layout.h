//
// Checks that an input ELF was linked into the PS4 segment layout (see PLAN_MERGE.md).
//

#ifndef CREATE_FSELF_CPP_LAYOUT_H
#define CREATE_FSELF_CPP_LAYOUT_H
#include <cstdint>
#include <string>
#include <vector>
#include <LIEF/ELF.hpp>
#include "Config.h"

struct LayoutIssue {
    // What is wrong with the input
    std::string Message;

    // How to fix it (empty for output self-check failures)
    std::string Fix;

    // Whether the problem changes the output's segment layout (as opposed to e.g. a missing
    // param section or OS/ABI); the output self-check only runs when no such issue was found
    bool AffectsLayout = false;
};

// An input PT_LOAD as linked, before create_fself_cpp modifies anything
struct LoadSnapshot {
    uint64_t VirtualAddress;
    uint64_t MemorySize;
    uint64_t Alignment;
    bool Executable;
};

namespace Layout {
    // Page size used by every real PS4 ELF
    constexpr uint64_t PageSize = 0x4000;

    // PT_SCE_DYNLIBDATA, PT_SCE_COMMENT, PT_SCE_VERSION and the param segment
    constexpr uint64_t AddedSegmentCount = 4;

    // The PT_LOAD that GNU_RELRO covers entirely (its own segment with ps4_*.ld), which becomes
    // PT_SCE_RELRO. nullptr when RELRO is only the start of the RW PT_LOAD (default lld/GNU ld).
    LIEF::ELF::Segment* FindRelroLoad(LIEF::ELF::Binary& p_Elf);
    const LIEF::ELF::Segment* FindRelroLoad(const LIEF::ELF::Binary& p_Elf);

    // Whether LIEF's SEGMENT_GAP program header relocation will succeed, with room left for the
    // segments create_fself_cpp adds. Must be called before the table is relocated.
    bool HasRoomForPhdrTable(const LIEF::ELF::Binary& p_Elf, uint64_t* p_Available = nullptr, uint64_t* p_Required = nullptr);

    // Checks run on the input right after parsing. p_ExportCount is the PRX export scan's result.
    std::vector<LayoutIssue> CheckInputLayout(const LIEF::ELF::Binary& p_Elf, Config::ExecutableType p_Type, size_t p_ExportCount);

    std::vector<LoadSnapshot> SnapshotLoads(const LIEF::ELF::Binary& p_Elf);

    // Checks a finished OELF: R E, optional PT_SCE_RELRO and RW only, in that order, 16 KiB
    // aligned, param header inside RW. With p_InputLoads, every input PT_LOAD must keep its address
    // and size (R E may grow up to its page end, where the program header table goes).
    // p_ExpectParam requires the param header to exist.
    std::vector<LayoutIssue> CheckOutputLayout(const LIEF::ELF::Binary& p_Elf, Config::ExecutableType p_Type,
        const std::vector<LoadSnapshot>* p_InputLoads, bool p_ExpectParam);

    // Run just before writing: LIEF moves .dynamic into a new PT_LOAD if the entries no longer fit
    // in the input's PT_DYNAMIC (p_OriginalDynamicSize, captured right after parsing).
    std::vector<LayoutIssue> CheckDynamicRoom(const LIEF::ELF::Binary& p_Elf, Config::ExecutableType p_Type, uint64_t p_OriginalDynamicSize);
}

#endif //CREATE_FSELF_CPP_LAYOUT_H
