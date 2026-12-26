#pragma once

#include <functional>
#include <string>

#include "mint/loader/memory_map.h"

namespace mint {

/// What stands at an address when it is read as a text.
struct ImageText {
    /// A C literal, or nothing when the data does not read like a text. Characters that a reader could not see are
    /// escaped. A very long text is cut, and a comment behind the literal says how much is missing.
    std::string literal;
    /// Behind the end of the text, or behind the first character that says that there is none.
    Address end = 0;
};

/// A text of bytes that ends with a zero: ASCII, or any letters in UTF-8, also with commands to a terminal such as
/// `\033[0m`. It has at least `least` characters, and no more than 65,536.
///
/// Deliberately strict. Any run of bytes can be read as text, so a loose test turns pointers and small integers into
/// nonsense, which is worse than leaving them as numbers: a wrong literal reads as recovered information.
ImageText byteTextAt(const MemoryMap& memory, Address address, size_t least = 4);

/// A text of 16-bit characters that ends with a zero word, as the programs of Windows use it. The rules are stricter,
/// because small numbers look like such characters: besides ASCII there is only one more alphabet in it, and numbers that
/// only rise or only fall are a table.
ImageText wideTextAt(const MemoryMap& memory, Address address);

/// Calls `found` for every text in the bytes of a segment, in ascending order. Here a text can have any length.
void forEachText(const MemoryMap& memory, const MemorySegment& segment, const std::function<void(Address, const std::string&)>& found);

/// A text that is known to be one, such as a string of a DEX file, as a literal. What is no character reads `\ufffd`.
std::string quotedText(const std::string& text);

/// The number of characters in such a literal, or zero when it is cut.
size_t charactersOf(const std::string& literal);

/// The text for a place inside of a comment, which it must not end.
std::string insideComment(std::string text);

}  // namespace mint
