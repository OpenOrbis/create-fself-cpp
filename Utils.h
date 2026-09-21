//
// Created by godiwik on 7/5/26.
//

#ifndef CREATE_FSELF_CPP_UTILS_H
#define CREATE_FSELF_CPP_UTILS_H
#include <cstdint>
#include <cstring>
#include <string>
#include <span>
#include <vector>

#include "Config.h"

namespace LIEF::ELF {
    class Binary;
}

class Utils {
public:
    // SLOP: takes the requested output type (IMPLEMENT_PRX.md work item A) because the input
    // ELF's own DYN/EXEC file_type can't distinguish "build this as an ASLR EBOOT" from "build
    // this as a PRX" - a PRX's pre-SCE input is itself DYN-shaped too, same as an ASLR EBOOT's.
    static bool GetSceElfType(const LIEF::ELF::Binary &p_Elf, Config::ExecutableType p_ExecutableType, uint16_t& p_DeterminedType);
    static std::string base64_encode(std::span<const uint8_t> in);
    static std::string EncodeName(const std::string_view& p_Name);
    static char EncodeIndex(const uint32_t p_Index);
    static std::string GenerateFingerprint();

    static inline void Align(std::vector<uint8_t>& vec, const std::size_t alignment) {
        if (alignment == 0 || (alignment & (alignment - 1)) != 0)
            return; // alignment must be a non-zero power of two

        if (const size_t remainder = vec.size() % alignment; remainder != 0)
            vec.resize(vec.size() + (alignment - remainder), 0x00);
    }

    template <typename T>
    static void WriteToBuffer(std::vector<uint8_t>& p_Data, T* p_Value, const std::size_t p_ValueSize = sizeof(*p_Value)) {
        const auto s_DataSize = p_Data.size();
        p_Data.resize(s_DataSize + p_ValueSize);
        std::memcpy(p_Data.data() + s_DataSize, p_Value, p_ValueSize);
    }
};

#endif //CREATE_FSELF_CPP_UTILS_H
