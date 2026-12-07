// Fuzz SOCI's public Unicode transcoders (soci-unicode.h / core unicode.cpp). The first byte
// selects the source encoding; the rest is reinterpreted as UTF-8, UTF-16 or UTF-32 code units.
// Each conversion is run both to compute the length (null output) and into an exact-size
// buffer, then the result is round-tripped and compared.
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>
#include <exception>
#include <cstdlib>
#include "soci/soci-unicode.h"

using namespace soci::details;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0) return 0;
    const uint8_t mode = data[0] % 3;
    const uint8_t* p = data + 1;
    const size_t n = size - 1;
    try
    {
        if (mode == 0)
        {
            const char* s = reinterpret_cast<const char*>(p);
            try { ensure_valid_utf8(s, n); } catch (std::exception const&) {}
            std::size_t l16 = utf8_to_utf16(s, n, nullptr, 0);
            std::vector<char16_t> b16(l16 + 1);
            utf8_to_utf16(s, n, b16.data(), l16);
            std::size_t l32 = utf8_to_utf32(s, n, nullptr, 0);
            std::vector<char32_t> b32(l32 + 1);
            utf8_to_utf32(s, n, b32.data(), l32);
            std::string back = utf16_to_utf8(b16.data(), l16);
            if (back != std::string(s, n)) abort();
            if (utf32_to_utf8(b32.data(), l32) != back) abort();
        }
        else if (mode == 1)
        {
            std::u16string s(n / 2, u'\0');
            if (!s.empty()) std::memcpy(&s[0], p, s.size() * 2);
            try { ensure_valid_utf16(s.data(), s.size()); } catch (std::exception const&) {}
            std::size_t l8 = utf16_to_utf8(s.data(), s.size(), nullptr, 0);
            std::vector<char> b8(l8 + 1);
            utf16_to_utf8(s.data(), s.size(), b8.data(), l8);
            std::u32string s32 = utf16_to_utf32(s);
            if (utf32_to_utf16(s32) != s) abort();
            if (utf8_to_utf16(b8.data(), l8) != s) abort();
        }
        else
        {
            std::u32string s(n / 4, U'\0');
            if (!s.empty()) std::memcpy(&s[0], p, s.size() * 4);
            try { ensure_valid_utf32(s.data(), s.size()); } catch (std::exception const&) {}
            std::size_t l8 = utf32_to_utf8(s.data(), s.size(), nullptr, 0);
            std::vector<char> b8(l8 + 1);
            utf32_to_utf8(s.data(), s.size(), b8.data(), l8);
            std::size_t l16 = utf32_to_utf16(s.data(), s.size(), nullptr, 0);
            std::vector<char16_t> b16(l16 + 1);
            utf32_to_utf16(s.data(), s.size(), b16.data(), l16);
            if (utf8_to_utf32(b8.data(), l8) != s) abort();
            if (utf16_to_utf32(b16.data(), l16) != s) abort();
        }
    }
    catch (std::exception const&) {}
    return 0;
}
