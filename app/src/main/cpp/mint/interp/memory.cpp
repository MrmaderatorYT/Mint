#include "mint/interp/memory.h"

#include <limits>

namespace mint {

void InterpMemory::clear() { bytes_.clear(); }

void InterpMemory::map(const MemoryMap& image, Outside outside) {
    clear();
    permissions_ = {};
    mapped_ = true;
    outside_ = outside;
    byteOrder_=image.byteOrder();
    for (const MemorySegment& segment : image.segments()) {
        // The image and its backing ByteViews may die before this interpreter.
        permissions_.addSegment(segment.start, segment.size, {}, segment.flags, {});
        const u64 count = segment.data.size() < segment.size ? segment.data.size() : segment.size;
        for (u64 i = 0; i < count; ++i) {
            if (image.hasOverlaps() && image.segmentAt(segment.start + i) != &segment) continue;
            u8 byte = 0;
            if (segment.data.byteAt(i, &byte)) bytes_[segment.start + i] = byte;
        }
    }
    permissions_.finalize();
}

InterpMemory::Fault InterpMemory::check(Address address, u8 width, u32 required, Address* fault) const {
    if (fault) *fault = address;
    if (!width || width > 16) return Fault::Width;
    if (address > std::numeric_limits<Address>::max() - (width - 1)) return Fault::Wrap;
    if (!mapped_) return Fault::None;
    for (u8 i = 0; i < width; ++i) {
        const auto* segment = permissions_.segmentAt(address + i);
        if (fault) *fault = address + i;
        if (!segment) {
            if (outside_ == Outside::Scratch && !(required & kMemExec)) continue;
            return Fault::Unmapped;
        }
        const u32 denied = required & ~segment->flags;
        if (denied & kMemRead) return Fault::Read;
        if (denied & kMemWrite) return Fault::Write;
        if (denied & kMemExec) return Fault::Execute;
    }
    return Fault::None;
}

void InterpMemory::writeByte(Address address, u8 value) {
    if (check(address, 1, kMemWrite) == Fault::None) bytes_[address] = value;
}

bool InterpMemory::readByte(Address address, u8* value) const {
    if (check(address, 1, kMemRead) != Fault::None) return false;
    const auto it = bytes_.find(address);
    if (it == bytes_.end()) return false;
    *value = it->second;
    return true;
}

void InterpMemory::write(Address address, const InterpValue& value, u8 width) {
    if (check(address, width, kMemWrite) != Fault::None) return;
    for (u8 i = 0; i < width; ++i) {
        const unsigned index=byteOrder_==ByteOrder::kBig?width-1-i:i;
        if(!value.concreteLike())bytes_.erase(address+i);
        else bytes_[address + i] = static_cast<u8>(index<8 ? value.bits >> (index * 8) : value.highBits>>((index-8)*8));
    }
}

InterpValue InterpMemory::read(Address address, u8 width) const {
    if (check(address, width, kMemRead) != Fault::None) return InterpValue::unknown(width);
    u64 bits = 0,high=0;
    for (u8 i = 0; i < width; ++i) {
        const auto it = bytes_.find(address + i);
        if (it == bytes_.end()) return InterpValue::unknown(width);
        const u8 byte = it->second;
        const unsigned index=byteOrder_==ByteOrder::kBig?width-1-i:i;
        if(index<8)bits |= static_cast<u64>(byte) << (index * 8);else high|=static_cast<u64>(byte)<<((index-8)*8);
    }
    return InterpValue::wide(bits,high,width);
}

}  // namespace mint
