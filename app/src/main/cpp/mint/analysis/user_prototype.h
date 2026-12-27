#pragma once
#include <string>
#include <vector>
#include "mint/base/status.h"
#include "mint/base/types.h"
namespace mint {
struct UserParameter {
    std::string type, name;
    bool vector = false; // All of a vector register. No declared type says that, an inferred signature can.
    bool unnamed = false; // An argument behind the ellipsis, as a call passes it.
};
struct UserPrototype {
    std::string returnType;
    std::vector<UserParameter> parameters;
    bool variadic = false;
    // Empty chooses the target's default; explicit @windows64 etc are persisted.
    std::string callingConvention;
    ByteOrder byteOrder=ByteOrder::kLittle; // Target binding, not declaration text.
    bool unnamedOnStack=false; // The platform passes no unnamed argument in a register, as Apple does on AArch64.
    bool valid() const { return !returnType.empty(); }
};
// Type-only declaration, optionally prefixed by @calling-convention. Layout and
// target compatibility are validated by buildAbiModel, never guessed by parser.
Status parseUserPrototype(const std::string& text, UserPrototype* result);
bool userIdentifier(const std::string& text);
} // namespace mint
