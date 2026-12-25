#include "mint/base/utf8.h"

#include <algorithm>

namespace mint {
namespace {

bool isUpperHalf(u32 character) { return character >= 0xd800 && character < 0xdc00; }
bool isLowerHalf(u32 character) { return character >= 0xdc00 && character < 0xe000; }

template <typename Function>
void forEachCharacter(const std::string& text, Function&& found) {
    const u8* bytes = reinterpret_cast<const u8*>(text.data());
    for (size_t at = 0, size = 1; at < text.size(); at += size) {
        const u32 character = utf8Character(bytes + at, text.size() - at, &size);
        found(character, at, size);
    }
}

}  // namespace

u32 utf8Character(const u8* bytes, size_t left, size_t* size) {
    const u8 first = bytes[0];
    *size = 1;
    if (first < 0x80) return first;
    const unsigned more = first >= 0xc0 && first < 0xe0 ? 1 : first >= 0xe0 && first < 0xf0 ? 2 : first >= 0xf0 && first < 0xf5 ? 3 : 0;
    if (more == 0 || left <= more) return kNoCharacter;
    u32 character = first & (0x3f >> more);
    for (unsigned n = 1; n <= more; ++n) {
        if ((bytes[n] & 0xc0) != 0x80) return kNoCharacter;
        character = character << 6 | (bytes[n] & 0x3f);
    }
    // Each character has one form, the shortest. Only the zero of Java is longer.
    static constexpr u32 kFirst[] = {0, 0x80, 0x800, 0x10000};
    if ((character < kFirst[more] && !(character == 0 && more == 1)) || character > 0x10ffff) return kNoCharacter;
    *size = more + 1;
    return character;
}

void appendUtf8(u32 character, std::string* text) {
    const auto add = [&](u32 byte) { *text += static_cast<char>(byte); };
    if (character < 0x80) { add(character); return; }
    if (character < 0x800) add(0xc0 | character >> 6);
    else {
        if (character < 0x10000) add(0xe0 | character >> 12);
        else { add(0xf0 | character >> 18); add(0x80 | (character >> 12 & 0x3f)); }
        add(0x80 | (character >> 6 & 0x3f));
    }
    add(0x80 | (character & 0x3f));
}

std::string toJavaText(const std::string& text) {
    if (std::all_of(text.begin(), text.end(), [](char c) { return c != 0 && static_cast<u8>(c) < 0x80; })) return text;
    std::string result;
    result.reserve(text.size());
    forEachCharacter(text, [&](u32 character, size_t, size_t) {
        if (character == 0) result += "\xc0\x80";
        else if (character == kNoCharacter) appendUtf8(0xfffd, &result);
        else if (character < 0x10000) appendUtf8(character, &result);
        else {
            appendUtf8(0xd800 + ((character - 0x10000) >> 10), &result);
            appendUtf8(0xdc00 + (character & 0x3ff), &result);
        }
    });
    return result;
}

std::string fromJavaText(const std::string& text) {
    std::string result;
    result.reserve(text.size());
    u32 upper = 0;  // Written as it is, until the other half follows.
    forEachCharacter(text, [&](u32 character, size_t at, size_t size) {
        if (upper != 0 && isLowerHalf(character)) {
            result.resize(result.size() - 3);
            appendUtf8(0x10000 + ((upper - 0xd800) << 10) + (character - 0xdc00), &result);
        } else {
            result.append(text, at, size);
        }
        upper = isUpperHalf(character) ? character : 0;
    });
    return result;
}

}  // namespace mint
