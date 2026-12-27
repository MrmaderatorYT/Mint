#include "mint/loader/image_text.h"

#include <algorithm>
#include <cstdio>

#include "mint/base/utf8.h"

namespace mint {
namespace {

constexpr size_t kLeast = 4;
constexpr size_t kShown = 1000;    // Characters of a literal. The others are only counted.
constexpr size_t kMost = 1 << 16;  // Characters that one address is worth. Code can point at a long text many times.
constexpr u32 kEscape = 0x1b;      // In front of `[` it starts a command to a terminal, such as one for a color.

bool isAscii(u32 character) { return (character >= 0x20 && character < 0x7f) || character == '\t' || character == '\n' || character == '\r'; }
bool isWordCharacter(u32 character) {
    return character == ' ' || (character >= '0' && character <= '9') || (character >= 'a' && character <= 'z') ||
           (character >= 'A' && character <= 'Z') || character >= 0xc0;
}

/// Alphabets of a 16-bit text. The rest of the numbers belongs to no text here, such as those of Chinese, which any two
/// letters of a byte text make as well.
enum class Alphabet : u8 { kNone, kAscii, kSign, kLatin, kGreek, kCyrillic };

Alphabet alphabetOf(u32 unit) {
    if (isAscii(unit)) return Alphabet::kAscii;
    if ((unit >= 0xa0 && unit < 0xc0) || (unit >= 0x2010 && unit < 0x2040) || unit == 0x20ac || unit == 0x2116 || unit == 0x2122) return Alphabet::kSign;
    if (unit >= 0xc0 && unit < 0x180) return Alphabet::kLatin;
    if (unit >= 0x370 && unit < 0x400) return Alphabet::kGreek;
    if (unit >= 0x400 && unit < 0x500) return Alphabet::kCyrillic;
    return Alphabet::kNone;
}

/// Characters that nobody sees, or that change the order of the others. The halves of a character are none of their own.
bool isHidden(u32 character) {
    return character < 0x20 || (character >= 0x7f && character <= 0xa0) || character == 0xad || (character >= 0x200b && character < 0x2010) ||
           (character >= 0x2028 && character < 0x2030) || (character >= 0x2060 && character < 0x2070) || (character >= 0xd800 && character < 0xe000) ||
           character == 0xfeff || (character >= 0xfff9 && character <= 0xfffd);
}

class Literal {
public:
    void add(u32 character) {
        if (count_++ >= kShown) return;
        char escape[16] = {};
        switch (character) {
            case '\\': text_ += "\\\\"; return;
            case '"': text_ += "\\\""; return;
            case '\n': text_ += "\\n"; return;
            case '\r': text_ += "\\r"; return;
            case '\t': text_ += "\\t"; return;
            case kEscape: text_ += "\\033"; return;  // C has no `\u001b`.
            default: break;
        }
        if (character <= 0xffff && !isHidden(character)) { appendUtf8(character, &text_); return; }
        std::snprintf(escape, sizeof(escape), character > 0xffff ? "\\U%08x" : "\\u%04x", static_cast<unsigned>(character));
        text_ += escape;
    }
    std::string written(const char* prefix) const {
        std::string result = std::string(prefix) + '"' + text_ + '"';
        if (count_ > kShown) result += " /* and " + std::to_string(count_ - kShown) + " more characters */";
        return result;
    }

private:
    std::string text_;
    size_t count_ = 0;
};

/// Halves of a character and the control characters above ASCII stand in no text.
bool isText(u32 character) { return character < 0x80 ? isAscii(character) : character >= 0xa0 && character <= 0x10ffff && (character < 0xd800 || character >= 0xe000); }

ImageText byteText(const MemorySegment& segment, Address address, size_t least, size_t most) {
    ImageText result{{}, address + 1};
    const u8* bytes = segment.data.data() + (address - segment.start);
    const size_t length = static_cast<size_t>(segment.data.size() - (address - segment.start));
    size_t at = 0, count = 0, size = 1;
    for (; at < length && bytes[at] != 0; at += size, ++count) {
        const u32 character = utf8Character(bytes + at, length - at, &size);
        const bool command = character == kEscape && at + 1 < length && bytes[at + 1] == '[';
        if (!(isText(character) || command) || count >= most) { result.end = address + at + 1; return result; }
    }
    result.end = address + at + 1;
    // The loader fills the rest of the segment with zeros, but no text runs into it.
    if (at == length || count < least) return result;
    Literal literal;
    for (size_t from = 0; from < at; from += size) literal.add(utf8Character(bytes + from, at - from, &size));
    result.literal = literal.written("");
    return result;
}

u32 unitOf(const u8* bytes, bool big) { return big ? bytes[0] << 8 | bytes[1] : bytes[1] << 8 | bytes[0]; }

ImageText wideText(const MemorySegment& segment, Address address, bool big, size_t most) {
    ImageText result{{}, address + 2};
    if (address % 2 != 0) return result;
    const u8* bytes = segment.data.data() + (address - segment.start);
    const size_t length = static_cast<size_t>((segment.data.size() - (address - segment.start)) / 2);
    Alphabet letters = Alphabet::kNone;
    size_t at = 0, accents = 0;
    bool rises = true, falls = true, words = true;
    u32 before = 0;
    for (; at < length; ++at) {
        const u32 unit = unitOf(bytes + 2 * at, big);
        if (unit == 0) break;
        const Alphabet alphabet = alphabetOf(unit);
        const bool letter = alphabet == Alphabet::kLatin || alphabet == Alphabet::kGreek || alphabet == Alphabet::kCyrillic;
        if (alphabet == Alphabet::kNone || (letter && letters != Alphabet::kNone && letters != alphabet) || at >= most) {
            result.end = address + 2 * at + 2;
            return result;
        }
        if (letter) letters = alphabet;
        accents += alphabet == Alphabet::kLatin || alphabet == Alphabet::kSign;
        if (at != 0) { rises &= unit > before; falls &= unit < before; }
        words &= isWordCharacter(unit);
        before = unit;
    }
    result.end = address + 2 * at + 2;
    const bool table = (rises || falls) && !words;
    if (at == length || at < kLeast || 2 * accents >= at || table) return result;
    Literal literal;
    for (size_t n = 0; n < at; ++n) literal.add(unitOf(bytes + 2 * n, big));
    result.literal = literal.written("u");
    return result;
}

const MemorySegment* segmentWithBytes(const MemoryMap& memory, Address address) {
    const MemorySegment* segment = memory.segmentAt(address);
    return segment != nullptr && address - segment->start < segment->data.size() ? segment : nullptr;
}

}  // namespace

ImageText byteTextAt(const MemoryMap& memory, Address address, size_t least) {
    const MemorySegment* segment = segmentWithBytes(memory, address);
    return segment == nullptr ? ImageText{{}, address + 1} : byteText(*segment, address, least, kMost);
}

ImageText wideTextAt(const MemoryMap& memory, Address address) {
    const MemorySegment* segment = segmentWithBytes(memory, address);
    return segment == nullptr ? ImageText{{}, address + 2} : wideText(*segment, address, memory.byteOrder() == ByteOrder::kBig, kMost);
}

void forEachText(const MemoryMap& memory, const MemorySegment& segment, const std::function<void(Address, const std::string&)>& found) {
    const u8* bytes = segment.data.data();
    const size_t length = segment.data.size();
    const bool big = memory.byteOrder() == ByteOrder::kBig;
    size_t bytesFrom = 0, wideFrom = 0;  // Nothing in front of them starts a text of that kind.
    for (size_t at = 0; at < length;) {
        const Address address = segment.start + at;
        ImageText text;
        if (at >= bytesFrom && (isAscii(bytes[at]) || bytes[at] >= 0xc2)) {
            text = byteText(segment, address, kLeast, length);
            bytesFrom = static_cast<size_t>(text.end - segment.start);
        }
        if (text.literal.empty() && at >= wideFrom && address % 2 == 0 && at + 1 < length &&
            alphabetOf(unitOf(bytes + at, big)) != Alphabet::kNone) {
            text = wideText(segment, address, big, length);
            wideFrom = static_cast<size_t>(text.end - segment.start);
        }
        if (text.literal.empty()) { ++at; continue; }
        found(address, text.literal);
        at = static_cast<size_t>(text.end - segment.start);
    }
}

std::string quotedText(const std::string& text) {
    const std::string whole = fromJavaText(text);
    Literal literal;
    for (size_t at = 0, size = 1; at < whole.size(); at += size) {
        const u32 character = utf8Character(reinterpret_cast<const u8*>(whole.data()) + at, whole.size() - at, &size);
        literal.add(character == kNoCharacter ? 0xfffd : character);
    }
    return literal.written("");
}

size_t charactersOf(const std::string& literal) {
    if (literal.empty() || literal.back() != '"') return 0;
    size_t count = 0;
    for (size_t at = literal.find('"') + 1; at + 1 < literal.size(); ++at) {
        if (literal[at] == '\\') {
            const char kind = literal[++at];
            at += kind == 'u' ? 4 : kind == 'U' ? 8 : kind == '0' ? 2 : 0;
        } else if ((static_cast<u8>(literal[at]) & 0xc0) == 0x80) {
            continue;  // The rest of a character.
        }
        ++count;
    }
    return count;
}

std::string insideComment(std::string text) {
    for (size_t at = 0; (at = text.find("*/", at)) != std::string::npos; at += 2) text.insert(at + 1, " ");
    return text;
}

}  // namespace mint
