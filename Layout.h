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

    // How to fix it
    std::string Fix;
};

namespace Layout {
    // Page size used by every real PS4 ELF
    constexpr uint64_t PageSize = 0x4000;

    // PT_SCE_DYNLIBDATA, PT_SCE_COMMENT, PT_SCE_VERSION and the param segment
    constexpr uint64_t AddedSegmentCount = 4;

    // Checks run on the input right after parsing. p_ExportCount is the PRX export scan's result.
    std::vector<LayoutIssue> CheckInputLayout(const LIEF::ELF::Binary& p_Elf, Config::ExecutableType p_Type, size_t p_ExportCount);

    // Run just before writing: LIEF moves .dynamic into a new PT_LOAD if the entries no longer fit
    // in the input's PT_DYNAMIC (p_OriginalDynamicSize, captured right after parsing).
    std::vector<LayoutIssue> CheckDynamicRoom(const LIEF::ELF::Binary& p_Elf, Config::ExecutableType p_Type, uint64_t p_OriginalDynamicSize);
}

#endif //CREATE_FSELF_CPP_LAYOUT_H
