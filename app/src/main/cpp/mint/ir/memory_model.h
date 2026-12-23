#pragma once

#include <tuple>
#include <vector>
#include "mint/base/status.h"
#include "mint/ir/memory_analysis.h"
#include "mint/ssa/ssa_function.h"

// Primitives shared by the strict memory analysis and by the model that also
// uses the calling convention. Not a public interface.
namespace mint::memory {
bool same(const MemoryAddress& a,const MemoryAddress& b);
u8 pointerWidth(Arch arch);
u64 stackOffset(Arch arch);
i64 signedBits(u64 bits,u8 width);
bool add(i64 a,i64 b,i64* out);
inline MemoryAddress unknown() {return {};}
bool boundedGraph(const SsaFunction& function);
u64 fingerprint(const SsaFunction& function);
bool readMemory(MintOp op);
bool writeMemory(MintOp op);
bool barrier(MintOp op);
struct Slot {
    MemoryAddress address;u8 width;
    bool operator==(const Slot& other)const {return width==other.width && same(address,other.address);}
    bool operator<(const Slot& other)const {
        return std::tie(address.kind,address.base,address.absolute,address.offset,address.pointerWidth,width)<std::tie(other.address.kind,other.address.base,other.address.absolute,other.address.offset,other.address.pointerWidth,other.width);
    }
};
using Definitions=std::vector<u32>;
SsaId agreedValue(const SsaFunction& function,const Definitions& definitions);
bool directTarget(const SsaFunction& function,u32 index,Address* result);
bool internalBranch(const SsaFunction& f,const SsaInsn& insn);
// The edge leaves from the one call it names, and nothing runs in the block after that
// call. Then the pad finds the registers as the block leaves them, like any successor.
bool unwindsAtEnd(const SsaFunction& function,const SsaBlock& block,const ExceptionCfgEdge& edge);
bool displace(MemoryAddress* address,i64 offset);
// The same bits twice, also when each operand cuts its narrow view out of one register.
bool sameBits(const SsaFunction& function,SsaId a,SsaId b);
// One transfer step of the address facts; `resolved` marks values already evaluated. False while
// nothing is known about the operands. A guess made too early would have to be taken back, and
// around a loop the guess and its correction can follow each other forever.
bool evaluate(const SsaFunction& function,SsaId id,const std::vector<MemoryAddress>& facts,const std::vector<u8>& resolved,MemoryAddress* fact);
Status addressFacts(const SsaFunction& function,std::vector<MemoryAddress>* facts,size_t* sharedWork=nullptr);
} // namespace mint::memory
