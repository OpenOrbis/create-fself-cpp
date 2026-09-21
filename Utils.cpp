//
// Created by godiwik on 7/5/26.
//

#include "Utils.h"

#include <random>
#include <openssl/sha.h>

#include "SceHeaders.h"
#include "LIEF/ELF/Binary.hpp"

bool Utils::GetSceElfType(const LIEF::ELF::Binary &p_Elf, const Config::ExecutableType p_ExecutableType, uint16_t& p_DeterminedType) {
    // SLOP: IMPLEMENT_PRX.md work item A - a PRX's own pre-SCE input is ET_DYN-shaped too, exactly
    // like an ASLR-enabled EBOOT's input (both real PRX samples confirmed DYN), so file_type()
    // alone can never distinguish "ASLR EBOOT" from "PRX" - that can only come from the user's own
    // -t prx/-t eboot choice. Short-circuit on it before falling back to the EBOOT-only logic
    // below, confirmed against two real PRX samples (both ET_SCE_DYNAMIC, 0xFE18).
    if (p_ExecutableType == Config::ExecutableType::Prx) {
        p_DeterminedType = ET_SCE_DYNAMIC;
        return true;
    }

    const auto s_FileType = p_Elf.header().file_type();

    // SLOP: ASLR vs. non-ASLR is determined by the input's file_type (DYN = base-relative,
    // loaded via ASLR; EXEC = fixed base address), not by INTERP presence -- all three real
    // reference OELFs (PS4_Project1.elf, example_oelf2.elf, example_oelf3.elf) have an INTERP
    // segment regardless of SCE type, but their LOAD segment base vaddr (0x0 vs. a fixed
    // non-zero address) tracks DYN/EXEC and, in turn, ET_SCE_EXEC_ASLR/ET_SCE_EXEC exactly.
    if (s_FileType == LIEF::ELF::Header::FILE_TYPE::DYN) {
        p_DeterminedType = ET_SCE_EXEC_ASLR;
        return true;
    }

    if (s_FileType == LIEF::ELF::Header::FILE_TYPE::EXEC) {
        p_DeterminedType = ET_SCE_EXEC;
        return true;
    }

    return false;
}

std::string Utils::base64_encode(std::span<const uint8_t> in) {
    static constexpr char t[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out; out.reserve(((in.size() + 2) / 3) * 4);

    std::size_t i = 0;
    for (; i + 2 < in.size(); i += 3) {
        std::uint32_t v = (static_cast<std::uint32_t>(in[i]) << 16) | (static_cast<std::uint32_t>(in[i + 1]) << 8) | in[i+2];
        out.push_back(t[(v >> 18) & 63]); out.push_back(t[(v >> 12) & 63]);
        out.push_back(t[(v >>  6) & 63]); out.push_back(t[(v >>  0) & 63]);
    }

    if (i < in.size()) {
        std::uint32_t v = static_cast<std::uint32_t>(in[i]) << 16;
        out.push_back(t[(v >> 18) & 63]);
        if (i + 1 < in.size()) {
            v |= static_cast<std::uint32_t>(in[i + 1]) << 8;
            out.push_back(t[(v >> 12) & 63]);
            out.push_back(t[(v >>  6) & 63]);
            out.push_back('=');
        } else {
            out.push_back(t[(v >> 12) & 63]);
            out.push_back('=');
            out.push_back('=');
        }
    }
    return out;
}

std::string Utils::EncodeName(const std::string_view& p_Name) {
    static std::array<uint8_t, 16> c_ImportKey = { 0x51, 0x8D, 0x64, 0xA6, 0x35, 0xDE, 0xD8, 0xC1, 0xE6, 0xB0, 0x39, 0xB1, 0xC3, 0xE5, 0x52, 0x30 };

    std::vector<uint8_t> s_Data;
    s_Data.resize(p_Name.size() + c_ImportKey.size());

    // Copy the name First
    std::memcpy(s_Data.data(), p_Name.data(), p_Name.size());

    // Copy the import id key suffix
    std::memcpy(s_Data.data() + p_Name.size(), c_ImportKey.data(), c_ImportKey.size());

    // Create a new SHA1 hash of the combined data
    std::array<uint8_t, 20> s_Digest {};
    SHA1(s_Data.data(), s_Data.size(), s_Digest.data());

    // Copy out the first 8 bytes
    std::array<uint8_t, 8> s_FirstBytes {};
    std::memcpy(s_FirstBytes.data(), s_Digest.data(), 8);

    // Validate we are running this on a little endian based computer, otherwise reverse the array
    if (std::endian::native == std::endian::little)
        std::ranges::reverse(s_FirstBytes);

    auto s_EncodedResult = Utils::base64_encode(s_FirstBytes);

    // Convert the result to a base64 string, replacing '/' with '-' and removing all the '=' that are usually used for padding in a base64 string
    std::ranges::replace(s_EncodedResult, '/', '-');
    if (!s_EncodedResult.empty() && s_EncodedResult.back() == '=')
        s_EncodedResult.pop_back();

    return s_EncodedResult;
}

char Utils::EncodeIndex(const uint32_t p_Index) {
    static std::string c_IndexEncodingTable("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-");

    if (p_Index >= c_IndexEncodingTable.size())
        throw std::exception();

    return c_IndexEncodingTable[p_Index];
}

std::string Utils::GenerateFingerprint() {
    static constexpr char kAlphabet[] =
    "0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz";
    static constexpr std::size_t kAlphabetLen = sizeof(kAlphabet) - 1; // exclude '\0'

    std::array<unsigned char, 20> out{};

    // Seed once per thread from OS entropy.
    thread_local std::mt19937_64 rng{ std::random_device{}() };
    std::uniform_int_distribution<std::size_t> dist(0, kAlphabetLen - 1);

    for (auto& c : out)
        c = kAlphabet[dist(rng)];

    return std::string(out.begin(), out.end());
}