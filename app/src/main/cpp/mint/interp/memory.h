#pragma once

#include <unordered_map>

#include "mint/base/types.h"
#include "mint/interp/value.h"
#include "mint/loader/memory_map.h"

namespace mint {

/// Sparse, byte-addressed memory. Unknown bytes are different from zero: a
/// missing relocation or an uninitialised stack slot must not silently become a
/// concrete branch target.
class InterpMemory {
public:
    // A fresh interpreter has sparse scratch memory. Importing an image
    // closes its address space unless a host fixture supplies its own stack
    // and objects outside the image. Scratch is never executable.
    enum class Outside { Deny, Scratch };
    enum class Fault { None, Width, Wrap, Unmapped, Read, Write, Execute };
    ByteOrder byteOrder() const { return byteOrder_; }
    void setByteOrder(ByteOrder order) { byteOrder_=order; }
    // Forget values on an opaque effect without granting new permissions.
    void clear();
    void map(const MemoryMap& image, Outside outside = Outside::Deny);
    bool mapped() const { return mapped_; }
    Fault check(Address address, u8 width, u32 required, Address* fault = nullptr) const;

    void writeByte(Address address, u8 value);
    bool readByte(Address address, u8* value) const;
    void write(Address address, const InterpValue& value, u8 width);
    InterpValue read(Address address, u8 width) const;

    size_t knownByteCount() const { return bytes_.size(); }

private:
    std::unordered_map<Address, u8> bytes_;
    MemoryMap permissions_;
    Outside outside_ = Outside::Deny;
    bool mapped_ = false;
    ByteOrder byteOrder_=ByteOrder::kLittle;
};

}  // namespace mint
