#include "mint/ir/memory_model.h"

#include <algorithm>
#include <array>
#include <deque>
#include <limits>
#include "mint/ir/registers.h"
#include "mint/plugin/architecture_bridge.h"

namespace mint::memory {
bool same(const MemoryAddress& a,const MemoryAddress& b) {
    return std::tie(a.kind,a.base,a.absolute,a.offset,a.pointerWidth)==std::tie(b.kind,b.base,b.absolute,b.offset,b.pointerWidth);
}
u8 pointerWidth(Arch arch) {MintArchitectureSemanticsV2 abi{};if(architecturePluginAbi(arch,&abi))return abi.pointer_size;return arch==Arch::kX86_32||arch==Arch::kArm32||arch==Arch::kThumb||arch==Arch::kRiscV32 ? 4 : 8;}
u64 stackOffset(Arch arch) {
    MintArchitectureSemanticsV2 abi{};if(architecturePluginAbi(arch,&abi))return abi.stack_pointer_offset;
    if(arch==Arch::kAArch64)return arm64::kSp;
    if(arch==Arch::kArm32||arch==Arch::kThumb)return arm32::kSp;
    if(arch==Arch::kRiscV32||arch==Arch::kRiscV64)return riscv::kSp;
    return x86::kRsp;
}
i64 signedBits(u64 bits,u8 width) {
    if(width<8) {const unsigned n=width*8;const u64 mask=(u64{1}<<n)-1;bits&=mask;if(bits&(u64{1}<<(n-1)))bits|=~mask;}
    return bits<=u64(std::numeric_limits<i64>::max()) ? static_cast<i64>(bits) : -1-static_cast<i64>(~bits);
}
bool add(i64 a,i64 b,i64* out) {
    if((b>0&&a>std::numeric_limits<i64>::max()-b)||(b<0&&a<std::numeric_limits<i64>::min()-b))return false;
    *out=a+b;return true;
}
bool boundedGraph(const SsaFunction& function) {
    if(function.values.size()>250000 || function.insns.size()>250000 || function.phis.size()>250000 || function.blocks.size()>25000)return false;
    size_t links=0;
    auto take=[&](size_t count){if(count>4000000-links)return false;links+=count;return true;};
    for(const auto& insn:function.insns)if(insn.switchCases.size()>256||!validCallInputs(insn.op,insn.callInputs.size())||!take(insn.clobbers.size()+3+insn.switchCases.size()*2+insn.callInputs.size()))return false;
    for(const auto& phi:function.phis)if(!take(phi.args.size()))return false;
    for(const auto& block:function.blocks)if(!take(block.successors.size())||!take(block.predecessors.size())||!take(block.phis.size())||!take(block.exceptionSuccessors.size()))return false;
    return true;
}
u64 fingerprint(const SsaFunction& function) {
    // Lives as long as the facts it guards, so only speed and spread matter. Each step is
    // reversible, and a step takes fields side by side: two functions that differ in a
    // single field never get the same value.
    u64 hash=1469598103934665603ull;
    const auto mix=[&](u64 value){hash=(hash^value)*0x9e3779b97f4a7c15ull;hash^=hash>>32;};
    const auto pair=[&](u64 low,u64 high){mix(low|high<<32);};
    const auto list=[&](const std::vector<u32>& ids) {
        size_t i=0;for(;i+1<ids.size();i+=2)pair(ids[i],ids[i+1]);
        if(i<ids.size())mix(ids[i]);
    };
    mix(function.entry);pair(static_cast<u8>(function.arch),static_cast<u8>(function.byteOrder));
    pair(function.values.size(),function.insns.size());pair(function.phis.size(),function.blocks.size());
    for(const auto& value:function.values) {
        pair(static_cast<u32>(value.def)|static_cast<u32>(value.storage.space)<<8|static_cast<u32>(value.storage.size)<<16,value.defIndex);mix(value.storage.offset);
    }
    for(const auto& insn:function.insns) {
        pair(static_cast<u32>(insn.op)|static_cast<u32>(insn.dead)<<8|static_cast<u32>(insn.targetsProven)<<9|static_cast<u32>(insn.openEnded)<<10|static_cast<u32>(insn.stackBehind)<<11|static_cast<u32>(insn.laneWidth)<<16,insn.dest);
        pair(insn.use[0],insn.use[1]);pair(insn.use[2],insn.block);
        // At most 256 cases and fewer inputs: `verify` refuses more.
        pair(insn.clobbers.size(),insn.callInputs.size()|insn.switchCases.size()<<16);
        list(insn.clobbers);list(insn.callInputs);for(const auto& item:insn.switchCases){mix(item.value);mix(item.target);}
    }
    for(const auto& phi:function.phis){pair(phi.dest,phi.block);pair(phi.args.size(),phi.dead);list(phi.args);}
    for(const auto& block:function.blocks) {
        mix(block.start);pair(block.id,block.firstInsn);pair(block.insnCount,block.phis.size());pair(block.successors.size(),block.predecessors.size());mix(block.exceptionSuccessors.size());
        list(block.phis);list(block.successors);list(block.predecessors);for(const auto& edge:block.exceptionSuccessors)mix(edge.target);
    }
    return hash;
}
bool readMemory(MintOp op){return op==MintOp::kLoad||op==MintOp::kVectorLoad;}
bool writeMemory(MintOp op){return op==MintOp::kStore||op==MintOp::kVectorStore;}
bool barrier(MintOp op){return op==MintOp::kCall||op==MintOp::kCallInd||op==MintOp::kTailCall||op==MintOp::kIntrinsic||op==MintOp::kMemoryFence||isAtomicMemory(op);}
SsaId agreedValue(const SsaFunction& function,const Definitions& definitions) {
    SsaId value=kNoValue;
    for(auto definition:definitions) {
        if(definition>=function.insns.size())return kNoValue;
        const auto& store=function.insns[definition];
        if(!writeMemory(store.op)||store.use[1]>=function.values.size())return kNoValue;
        if(value==kNoValue)value=store.use[1];else if(value!=store.use[1])return kNoValue;
    }
    return value;
}
bool sameBits(const SsaFunction& f,SsaId a,SsaId b) {
    if(a>=f.values.size()||b>=f.values.size())return false;
    if(a==b)return true;
    const auto view=[&](SsaId id)->const SsaInsn* {
        const auto& value=f.values[id];
        const auto* insn=value.def==SsaDef::kInsn&&value.defIndex<f.insns.size()?&f.insns[value.defIndex]:nullptr;
        return insn&&insn->dest==id&&insn->op==MintOp::kTrunc?insn:nullptr;
    };
    const auto* x=view(a);const auto* y=view(b);
    return x&&y&&x->use[0]==y->use[0]&&f.values[a].storage.size==f.values[b].storage.size;
}
bool evaluate(const SsaFunction& function,SsaId id,const std::vector<MemoryAddress>& facts,const std::vector<u8>& resolved,MemoryAddress* fact) {
    const auto& value=function.values[id];const u8 width=pointerWidth(function.arch);
    const auto is=[&](const MemoryAddress& address){*fact=address;return true;};
    // The common fact of the ways that are known so far.
    const auto meet=[&](const auto& ids) {
        bool any=false;
        for(auto n:ids) {
            if(n>=facts.size())return is(unknown());if(!resolved[n])continue;
            if(!any){*fact=facts[n];any=true;}else if(!same(*fact,facts[n]))return is(unknown());
        }
        return any;
    };
    if(value.def==SsaDef::kConstant && value.storage.size<=8)return is({MemoryBaseKind::kAbsolute,kNoValue,value.storage.offset & (value.storage.size<8 ? ((u64{1}<<(value.storage.size*8))-1) : ~u64{0}),0,width});
    if(value.def==SsaDef::kEntry) {
        if(value.storage.size!=width)return is(unknown());
        return is({value.storage.isRegister()&&value.storage.offset==stackOffset(function.arch) ? MemoryBaseKind::kEntryStack : MemoryBaseKind::kSymbolic,id,0,0,width});
    }
    if(value.def==SsaDef::kPhi) {
        if(value.defIndex>=function.phis.size() || function.phis[value.defIndex].dead)return is(unknown());
        return meet(function.phis[value.defIndex].args);
    }
    if(value.defIndex>=function.insns.size())return is(unknown());
    const auto& insn=function.insns[value.defIndex];if(insn.dead)return is(unknown());
    // Results of loads/calls are distinct symbolic SSA pointer roots when used
    // as addresses. Different roots remain possible aliases, never heap objects.
    if(insn.op==MintOp::kLoad || insn.op==MintOp::kAtomicLoad || isAtomicRmw(insn.op) || insn.op==MintOp::kCall || insn.op==MintOp::kCallInd) {
        if(value.storage.size!=width)return is(unknown());
        return is({MemoryBaseKind::kSymbolic,id,0,0,width});
    }
    if(insn.dest!=id || insn.use[0]>=facts.size())return is(unknown());
    // The usual way to write zero.
    if((insn.op==MintOp::kXor||insn.op==MintOp::kSub)&&value.storage.size<=8&&sameBits(function,insn.use[0],insn.use[1]))
        return is({MemoryBaseKind::kAbsolute,kNoValue,0,0,width});
    if(!resolved[insn.use[0]])return false;
    const auto a=facts[insn.use[0]];
    if(insn.op==MintOp::kCopy)return is(value.storage.size==function.values[insn.use[0]].storage.size ? a : unknown());
    // A constant written to a part of a register.
    if(insn.op==MintOp::kZeroExt||insn.op==MintOp::kTrunc) {
        if(a.kind!=MemoryBaseKind::kAbsolute||value.storage.size>8)return is(unknown());
        auto narrow=a;if(value.storage.size<8)narrow.absolute&=(u64{1}<<(value.storage.size*8))-1;
        return is(narrow);
    }
    if(insn.op==MintOp::kSelect && insn.use[1]<facts.size() && insn.use[2]<facts.size()) {
        if(a.kind==MemoryBaseKind::kAbsolute)return meet(std::array<SsaId,1>{insn.use[a.absolute ? 1 : 2]});
        return meet(std::array<SsaId,2>{insn.use[1],insn.use[2]});
    }
    if((insn.op!=MintOp::kAdd && insn.op!=MintOp::kSub)||insn.use[1]>=facts.size() || value.storage.size!=width)return is(unknown());
    if(!resolved[insn.use[1]])return false;
    const auto b=facts[insn.use[1]];auto base=a,delta=b;
    if(insn.op==MintOp::kAdd && a.kind==MemoryBaseKind::kAbsolute && b.kind!=MemoryBaseKind::kAbsolute){base=b;delta=a;}
    if(delta.kind!=MemoryBaseKind::kAbsolute || !base.exact())return is(unknown());
    if(base.kind==MemoryBaseKind::kAbsolute) {
        base.absolute=insn.op==MintOp::kSub ? base.absolute-delta.absolute : base.absolute+delta.absolute;
        if(width==4)base.absolute&=0xffffffffu;return is(base);
    }
    i64 displacement=signedBits(delta.absolute,width);
    if(insn.op==MintOp::kSub) {if(displacement==std::numeric_limits<i64>::min())return is(unknown());displacement=-displacement;}
    if(!add(base.offset,displacement,&base.offset) || base.offset < -16*1024*1024 || base.offset > 16*1024*1024)return is(unknown());
    return is(base);
}
Status addressFacts(const SsaFunction& function,std::vector<MemoryAddress>* facts,size_t* sharedWork) {
    facts->assign(function.values.size(),{});
    std::vector<u8> resolved(function.values.size(),0),queued(function.values.size(),1);
    std::vector<std::vector<SsaId>> users(function.values.size());std::deque<SsaId> queue;
    for(SsaId id=0;id<function.values.size();++id) {
        const auto& v=function.values[id];if(!v.storage.size || v.storage.size>16)return Status::error(ErrorCode::kBadFormat,"invalid general memory value width");
        queue.push_back(id);
        if(v.def==SsaDef::kInsn && v.defIndex<function.insns.size())for(auto use:function.insns[v.defIndex].use)if(use<users.size())users[use].push_back(id);
        if(v.def==SsaDef::kPhi && v.defIndex<function.phis.size())for(auto use:function.phis[v.defIndex].args)if(use<users.size())users[use].push_back(id);
    }
    size_t work=0;
    while(!queue.empty()) {
        if(++work>4000000 || (sharedWork&&++*sharedWork>2000000))return Status::error(ErrorCode::kTooLarge,"general memory address convergence limit");
        auto id=queue.front();queue.pop_front();queued[id]=0;
        MemoryAddress next;
        if(!evaluate(function,id,*facts,resolved,&next)||(resolved[id] && same(next,(*facts)[id])))continue;
        (*facts)[id]=next;resolved[id]=1;
        for(auto user:users[id])if(!queued[user]){queue.push_back(user);queued[user]=1;}
    }
    return Status::success();
}
bool directTarget(const SsaFunction& function,u32 index,Address* result) {
    const auto& insn=function.insns[index];
    if(insn.op!=MintOp::kCall || insn.use[0]>=function.values.size())return false;
    const auto& target=function.values[insn.use[0]];
    if(target.def!=SsaDef::kConstant || !target.storage.isConstant() || target.storage.size>8)return false;
    if((function.arch==Arch::kX86_32||function.arch==Arch::kX86_64)&&target.storage.size!=pointerWidth(function.arch))return false;
    *result=target.storage.offset;return true;
}
bool internalBranch(const SsaFunction& f,const SsaInsn& insn) {
    const unsigned operand=insn.op==MintOp::kCondBranch?1:0;
    if(insn.use[operand]>=f.values.size())return false;
    const auto& target=f.values[insn.use[operand]];
    if(target.def!=SsaDef::kConstant)return false;
    for(auto successor:f.blocks[insn.block].successors)if(f.blocks[successor].start==target.storage.offset)return true;
    return false;
}
bool unwindsAtEnd(const SsaFunction& f,const SsaBlock& block,const ExceptionCfgEdge& edge) {
    const auto* first=f.insns.data()+block.firstInsn;const auto* last=first+block.insnCount;
    const auto* call=first+unwindPosition(first,block.insnCount,edge);
    // Even a dead copy behind the call names a register that was written there.
    return call!=last&&edge.names(call->address)&&
        std::all_of(call+1,last,[](const SsaInsn& insn){return insn.op==MintOp::kTrap;});
}
bool displace(MemoryAddress* address,i64 offset) {
    if(!address->exact())return false;
    if(address->kind==MemoryBaseKind::kAbsolute){address->absolute+=static_cast<u64>(offset);if(address->pointerWidth==4)address->absolute&=0xffffffffu;return true;}
    return add(address->offset,offset,&address->offset)&&address->offset>=-16*1024*1024&&address->offset<=16*1024*1024;
}
} // namespace mint::memory
