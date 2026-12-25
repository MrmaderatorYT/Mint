#pragma once

#include <functional>
#include <memory>
#include <string>
#include <vector>
#include "mint/base/types.h"

namespace mint {
/// What one library function does to memory its caller can see.
///
/// A contract belongs to a named function of one library at a stated symbol
/// version. Whoever hands it out has checked that identity; a matching name alone
/// is never enough. `set`, `revision` and `version` travel with the contract so a
/// listing can say which statement a fact rests on.
struct MemoryContract {
    static constexpr u8 kNoArgument = 0xff;
    enum class Result : u8 {
        kUnknown,         ///< Nothing is said about the result.
        kScalar,          ///< Not a pointer.
        kArgument,        ///< Argument `resultArgument`, unchanged.
        kInsideArgument,  ///< Null or a pointer into the object of `resultArgument`.
        kFresh,           ///< Null or the start of an object no other pointer reaches.
        kErrno,           ///< The address of the calling thread's error number.
    };
    enum class Extent : u8 {
        kObject,    ///< Some bytes of the object, position unknown.
        kUpward,    ///< Upward from the pointer, length unknown.
        kFixed,     ///< `bytes` bytes from the pointer.
        kArgument,  ///< As many bytes as argument `length` says.
    };
    /// What the declaration of the function returns.
    enum class Returns : u8 { kUnknown, kNothing, kWord, kFloat, kDouble, kEightBytes };
    struct Write {
        u8 argument = 0;
        Extent extent = Extent::kObject;
        u32 bytes = 0;
        u8 length = kNoArgument;
    };

    std::string set;       ///< Contract table, such as "glibc.libc".
    u32 revision = 0;      ///< Changes when an entry of the table changes meaning.
    std::string symbol;
    std::string version;   ///< Symbol version the caller is bound to; empty where the format has none.

    u8 arguments = 0;      ///< Leading integer or pointer positions the function reads.
    u8 floating = 0;       ///< Floating-point arguments, which the positions do not count.
    u8 floatingBytes = 8;  ///< Bytes of each of them.
    bool variadic = false; ///< Reads further positions as well.
    std::vector<Write> writes;
    u16 captures = 0;      ///< Positions whose pointer can be used after the call returned.
    u16 stores = 0;        ///< Positions whose pointer can end up in the written bytes.
    bool storesNew = false; ///< The written bytes can hold the address of a new object.
    /// Bytes of the first object reach the second one, pointers included.
    u8 copiesFrom = kNoArgument, copiesTo = kNoArgument;
    bool library = false;    ///< Also writes objects the library keeps, such as stream buffers.
    bool setsErrno = false;
    bool noReturn = false;
    /// Control can come back through the call again, as with setjmp and vfork. Nothing holds
    /// behind such a call, so this statement needs no proof of who provides the function.
    bool returnsTwice = false;
    Result result = Result::kUnknown;
    Returns returns = Returns::kUnknown;
    u8 resultArgument = 0;
    /// kFresh: the object has `size argument * count argument` bytes.
    u8 sizeArgument = kNoArgument, countArgument = kNoArgument;
};
/// The contract behind a direct call target, or behind the pointer slot an indirect
/// call loads its target from. Null when the import has no proven identity.
using MemoryContractResolver = std::function<std::shared_ptr<const MemoryContract>(Address address, bool slot)>;
}  // namespace mint
