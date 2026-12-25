#pragma once

#include <string>

#include "mint/base/types.h"

namespace mint {

constexpr u32 kNoCharacter = 0xffffffff;

/// The character that starts at `bytes`, or `kNoCharacter` when they are none. `size` gets its length, and 1 without one.
/// The two forms that only Java writes are read, too: a zero of two bytes, and the halves of a character above U+FFFF.
u32 utf8Character(const u8* bytes, size_t left, size_t* size);
void appendUtf8(u32 character, std::string* text);

/// A text as Java takes it. It writes a zero with two bytes and a character above U+FFFF as two halves of three bytes. A
/// name in a file can be any bytes. Those that are no character become U+FFFD, because Android stops an app that hands
/// them to Java.
std::string toJavaText(const std::string& text);

/// A text that came from Java. The halves become one character, and a zero stays as Java writes it, because no path and no
/// name may end at one.
std::string fromJavaText(const std::string& text);

}  // namespace mint
