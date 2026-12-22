#include "mint/analysis/interprocedural_prototypes.h"
#include "mint/analysis/abi_model.h"
#include "mint/plugin/architecture_bridge.h"
#include "mint/disasm/disassembler.h"
#include "mint/ir/dominance.h"
#include "mint/ir/memory_analysis.h"
#include "mint/ir/registers.h"

#include <algorithm>
#include <limits>
#include <set>
#include <unordered_map>

namespace mint {
namespace {
struct Abi {u8 width=0;u64 result=0,secondResult=~u64{0},floatingResult=~u64{0};std::string convention;std::vector<AbiSlotLayout> slots;};
u64 stackPointer(Arch arch){
    if(arch==Arch::kX86_64 || arch==Arch::kX86_32)return x86::kRsp;
    if(arch==Arch::kArm32 || arch==Arch::kThumb)return arm32::kSp;
    if(arch==Arch::kRiscV32 || arch==Arch::kRiscV64)return riscv::kSp;
    return arm64::kSp;
}
// Slots come from the ABI model, not from a second register list, so a binding
// can never be proven against a table the placement does not use.
Abi abiFor(Arch arch,bool windowsAbi,const std::string& declared){
    Abi abi;ArchitectureDescription description;if(!architectureDescription(arch,&description))return abi;abi.width=description.pointerSize;
    if(!defaultAbiConvention(arch,&abi.convention).ok())return abi;
    if(windowsAbi&&arch==Arch::kX86_64)abi.convention="windows64";
    if(!declared.empty() && abiArgumentSlots(arch,declared,&abi.slots).ok())abi.convention=declared;
    if(!abiArgumentSlots(arch,abi.convention,&abi.slots).ok())return abi;
    std::vector<AbiSlotLayout> floating;
    if(abiFloatingSlots(arch,abi.convention,&floating).ok())abi.slots.insert(abi.slots.end(),floating.begin(),floating.end());
    if(abi.slots.size()>32)abi.slots.resize(32);
    for(const auto& slot:abi.slots)if(slot.floating){abi.floatingResult=slot.offset;break;}
    if(arch==Arch::kAArch64)abi.secondResult=arm64::kXn(1);
    else if(arch==Arch::kArm32 || arch==Arch::kThumb)abi.secondResult=arm32::kRn(1);
    else if(arch==Arch::kRiscV32 || arch==Arch::kRiscV64)abi.secondResult=riscv::kXn(11);
    else if(arch==Arch::kX86_32 || (arch==Arch::kX86_64 && !windowsAbi))abi.secondResult=x86::kRdx;
    if(arch==Arch::kAArch64)abi.result=arm64::kXn(0);
    else if(arch==Arch::kArm32 || arch==Arch::kThumb)abi.result=arm32::kRn(0);
    else if(arch==Arch::kRiscV32 || arch==Arch::kRiscV64)abi.result=riscv::kXn(10);
    else if(arch==Arch::kX86_64 || arch==Arch::kX86_32)abi.result=x86::kRax;
    else {MintArchitectureSemanticsV2 custom{};if(architecturePluginAbi(arch,&custom)){abi.result=custom.return_register_offset;abi.width=custom.pointer_size;}else abi.width=0;}
    return abi;
}
bool scalar(u8 width){return width==1 || width==2 || width==4 || width==8;}
bool join(PrototypeScalarEvidence* destination,u8 width,bool pointer,const char* provenance){
    if(!scalar(width) && !pointer)return false;bool changed=false;
    if(scalar(width) && destination->width<width){destination->width=width;changed=true;}
    if(pointer && !destination->pointer){destination->pointer=true;changed=true;}
    if(provenance && std::find(destination->provenance.begin(),destination->provenance.end(),provenance)==destination->provenance.end()){destination->provenance.emplace_back(provenance);std::sort(destination->provenance.begin(),destination->provenance.end());changed=true;}
    return changed;
}
u8 typeWidth(const std::string& type,u8 pointerWidth){
    if(type.find('*')!=std::string::npos)return pointerWidth;
    if(type=="char" || type.find("int8_t")!=std::string::npos)return 1;
    if(type.find("int16_t")!=std::string::npos)return 2;
    if(type.find("int32_t")!=std::string::npos)return 4;
    if(type.find("int64_t")!=std::string::npos)return 8;return 0;
}
bool transparent(MintOp op){return op==MintOp::kCopy || op==MintOp::kTrunc || op==MintOp::kSignExt || op==MintOp::kZeroExt;}
struct Context {
    const SsaFunction* f=nullptr;Abi abi;Dominance dominance;
    std::vector<u32> origins; // Entry parameter bits, not alias guesses.
    std::map<u64,std::vector<std::pair<u32,SsaId>>> definitions; // Register offset -> (instruction, value).
    std::map<u64,SsaId> entries;
    std::vector<u32> barriers;   // Intrinsics that may write anything.
    std::vector<unsigned __int128> demanded;
    MemoryAnalysis memory;
    std::vector<SsaId> carried;  // Per instruction: the spilled value a load reads back.
    std::vector<u32> incoming;   // Per instruction: the parameter bit of the stack slot a load reads.
    std::vector<std::vector<std::pair<u32,u8>>> uses;
};
/// `value` is set when one definition reaches; `all` holds every one of them.
struct Reach {SsaId value=kNoValue;bool touched=false;std::vector<SsaId> all;};
struct Call {
    Address caller=0,site=0;u32 instruction=0;std::vector<Address> targets;bool complete=false;
    std::vector<PrototypeArgumentBinding> arguments;
    // Parameter width the argument was last audited against. Re-binding is only
    // needed when it changes; the caller body itself does not change.
    std::vector<u8> auditedWidths;
    SsaId result=kNoValue,secondResult=kNoValue,floatingResult=kNoValue;
};
// `Call::result` is the clobber of the default result register. A declaration that
// returns elsewhere, or that this target cannot map, says nothing about it.
bool resultInDefaultRegister(const FunctionPrototypeEvidence& callee,Arch arch) {
    return !callee.authoritative || prototypeUsesSimpleIntegerRegisters(callee.declaration,arch);
}
class Inference {
public:
    Inference(const std::map<Address,UserPrototype>& declarations,const InterproceduralPrototypeOptions& options):declarations_(declarations),options_(options){}
    Status run(const std::vector<const SsaFunction*>& functions,const std::vector<IndirectFlowReport>& indirect,InterproceduralPrototypeReport* output);
private:
    const std::map<Address,UserPrototype>& declarations_;const InterproceduralPrototypeOptions& options_;
    std::map<Address,Context> contexts_;std::map<Address,FunctionPrototypeEvidence> evidence_;std::vector<Call> calls_;size_t work_=0;bool workLimit_=false;
    bool work(){if(work_>=options_.maxWork){workLimit_=true;return false;}++work_;return true;}
    Reach reaching(const Context&,u32 block,u32 limit,u64 registerOffset);
    bool outgoingSlot(const Context&,u32 block,u32 limit,const AbiSlotLayout&,i64* offset);
    bool stackInput(const Context&,u32 block,u32 limit,const AbiSlotLayout&,u8 expected,PrototypeArgumentBinding*);
    void entryStorage(Context&);
    void demand(Context&);
    u8 demandedWidth(const Context&,SsaId) const;
    u8 argumentWidth(const Context&,SsaId,const std::map<Address,FunctionPrototypeEvidence>&);
    void bindArgument(const Context&,u32 block,u32 limit,size_t slot,const std::map<Address,FunctionPrototypeEvidence>&,u8 expected,PrototypeArgumentBinding*);
    u8 definitionWidth(const Context&,SsaId,const std::map<Address,FunctionPrototypeEvidence>&,std::set<SsaId>* visiting);
    bool definitionPointer(const Context&,SsaId,const std::map<Address,FunctionPrototypeEvidence>&,std::set<SsaId>* visiting);
    bool constrain(Context&,SsaId,u8,bool,const char*);
    bool constrainSlot(Context&,size_t,u8,bool,const char*);
    bool observed(Context&);
};
/// The definitions of one register that reach a point, over every path. Call arguments are not operands, so a
/// join of two definitions has no phi here; the walk finds both instead of climbing to the entry value.
Reach Inference::reaching(const Context& c,u32 block,u32 limit,u64 offset){
    const auto& f=*c.f;Reach result;const auto found=c.definitions.find(offset);
    std::vector<u32> pending{block};std::set<u32> seen;bool first=true,entry=false;
    while(!pending.empty()) {
        const u32 at=pending.back();pending.pop_back();if(at>=f.blocks.size() || !work())return {kNoValue,true,{}};
        const auto& current=f.blocks[at];const u32 end=first ? limit : current.firstInsn+current.insnCount;first=false;
        SsaId value=kNoValue;bool barrier=false;
        if(found!=c.definitions.end()) {
            const auto& list=found->second;
            auto next=std::lower_bound(list.begin(),list.end(),std::make_pair(end,SsaId{0}));
            if(next!=list.begin() && (--next)->first>=current.firstInsn)value=next->second;
            const auto stop=std::lower_bound(c.barriers.begin(),c.barriers.end(),end);
            barrier=stop!=c.barriers.begin() && *std::prev(stop)>=current.firstInsn && (value==kNoValue || *std::prev(stop)>next->first);
        } else {
            const auto stop=std::lower_bound(c.barriers.begin(),c.barriers.end(),end);
            barrier=stop!=c.barriers.begin() && *std::prev(stop)>=current.firstInsn;
        }
        if(barrier)return {kNoValue,true,{}};
        if(value==kNoValue)for(u32 index:current.phis){const auto& phi=f.phis[index];if(!phi.dead && phi.dest<f.values.size() && f.values[phi.dest].storage.isRegister() && f.values[phi.dest].storage.offset==offset)value=phi.dest;}
        if(value!=kNoValue) {
            if(std::find(result.all.begin(),result.all.end(),value)==result.all.end())result.all.push_back(value);
            continue;
        }
        entry|=current.predecessors.empty();
        for(u32 previous:current.predecessors)if(seen.insert(previous).second)pending.push_back(previous);
    }
    if(entry) {
        // The caller's own register still holds whatever the ABI handed it, so the position is real even
        // before a definition exists for it.
        const auto own=c.entries.find(offset);
        if(own!=c.entries.end())result.all.push_back(own->second);
        else if(result.all.empty())return {kNoValue,false,{}};
        else return {kNoValue,true,{}};
    }
    std::sort(result.all.begin(),result.all.end());
    result.touched=true;if(result.all.size()==1)result.value=result.all.front();return result;
}
/// Which bits of each value the function uses. A 32-bit argument read through a 64-bit address computation,
/// or a register merged for a narrow write, needs only part of its register.
void Inference::demand(Context& c) {
    const auto& f=*c.f;using Bits=unsigned __int128;
    const auto full=[&](SsaId id){const unsigned bits=f.values[id].storage.size*8u;return bits>=128 ? ~Bits{0} : (Bits{1}<<bits)-1;};
    const auto low=[](Bits bits){for(unsigned step=1;step<128;step*=2)bits|=bits>>step;return bits;};
    c.demanded.assign(f.values.size(),0);auto& wanted=c.demanded;
    const auto need=[&](SsaId id,Bits bits){if(id>=wanted.size())return false;bits&=full(id);if((wanted[id]|bits)==wanted[id])return false;wanted[id]|=bits;return true;};
    const auto literal=[&](SsaId id,Bits* value){if(id>=f.values.size() || f.values[id].def!=SsaDef::kConstant || f.values[id].storage.size>8)return false;*value=Bits{f.values[id].storage.offset}&full(id);return true;};
    // A result register that still holds its entry value may just be untouched: that is no use of a parameter.
    const auto source=[&](SsaId id) {
        for(unsigned step=0;step<8 && id<f.values.size() && f.values[id].def==SsaDef::kInsn && f.values[id].defIndex<f.insns.size();++step) {
            const auto& insn=f.insns[f.values[id].defIndex];if(insn.dest!=id || (insn.op!=MintOp::kCopy && insn.op!=MintOp::kTrunc))break;id=insn.use[0];
        }
        return id;
    };
    std::vector<std::pair<SsaId,Bits>> returned;std::set<SsaId> visited;
    for(const auto& item:f.returnValues)returned.push_back({item.second,~Bits{0}});
    // The other result registers: optimized code computes a value there only to return it.
    for(u32 n=0;n<f.insns.size();++n)if(f.insns[n].op==MintOp::kReturn && !f.insns[n].dead)for(u64 offset:{c.abi.floatingResult,c.abi.secondResult})
        if(offset!=~u64{0})for(SsaId id:reaching(c,f.insns[n].block,n,offset).all)returned.push_back({id,~u64{0}}); // Scalars: x86 keeps old upper bytes.
    while(!returned.empty()) {
        const auto [id,bits]=returned.back();returned.pop_back();if(id>=f.values.size() || !visited.insert(id).second)continue;
        const auto& value=f.values[id];
        if(value.def==SsaDef::kPhi && value.defIndex<f.phis.size()){const auto& args=f.phis[value.defIndex].args;for(SsaId argument:args)returned.push_back({argument,bits});}
        else if(value.def!=SsaDef::kEntry)need(id,bits);
    }
    for(size_t round=0;round<options_.maxIterations;++round) {
        bool changed=false;
        for(const auto& phi:f.phis)if(!phi.dead)for(SsaId id:phi.args)changed|=need(id,wanted[phi.dest]);
        for(size_t n=f.insns.size();n--;) {
            const auto& insn=f.insns[n];if(insn.dead)continue;if(!work())return;
            const Bits result=insn.dest<wanted.size() ? wanted[insn.dest] : 0;Bits value=0;
            const SsaId a=insn.use[0],b=insn.use[1];
            switch(insn.op) {
                case MintOp::kCopy: case MintOp::kNot: changed|=need(a,result);break;
                case MintOp::kTrunc: case MintOp::kZeroExt: changed|=need(a,result);break;
                case MintOp::kSignExt: if(a<f.values.size())changed|=need(a,result&~full(a) ? ~Bits{0} : result);break;
                case MintOp::kAnd: if(literal(b,&value))changed|=need(a,result&value);else if(literal(a,&value))changed|=need(b,result&value);else {changed|=need(a,result);changed|=need(b,result);}break;
                case MintOp::kOr: if(literal(b,&value))changed|=need(a,result&~value);else if(literal(a,&value))changed|=need(b,result&~value);else {changed|=need(a,result);changed|=need(b,result);}break;
                case MintOp::kXor:
                    if(source(a)==source(b) && a<f.values.size() && b<f.values.size() && f.values[a].storage.size==f.values[b].storage.size)break; // Clears a register.
                    changed|=need(a,result);changed|=need(b,result);break;
                case MintOp::kAdd: case MintOp::kSub: case MintOp::kMul: changed|=need(a,low(result));changed|=need(b,low(result));break;
                case MintOp::kVectorInsert: {
                    // The lane comes from the second operand, everything around it from the first.
                    if(b>=f.values.size() || !literal(insn.use[2],&value) || value*f.values[b].storage.size>=16){for(SsaId id:insn.use)changed|=need(id,result?~Bits{0}:0);break;}
                    const unsigned shift=static_cast<unsigned>(value)*f.values[b].storage.size*8u;
                    changed|=need(a,result&~(full(b)<<shift));changed|=need(b,result>>shift);break;
                }
                case MintOp::kNeg: changed|=need(a,low(result));break;
                case MintOp::kShl: if(literal(b,&value)){if(value<128)changed|=need(a,result>>static_cast<unsigned>(value));}else {changed|=need(a,low(result));if(result)changed|=need(b,~Bits{0});}break;
                case MintOp::kShrU: if(literal(b,&value)){if(value<128)changed|=need(a,result<<static_cast<unsigned>(value));}else if(result){changed|=need(a,~Bits{0});changed|=need(b,~Bits{0});}break;
                case MintOp::kSelect: if(result)changed|=need(a,~Bits{0});changed|=need(b,result);changed|=need(insn.use[2],result);break;
                case MintOp::kCall: case MintOp::kCallInd: changed|=need(a,~Bits{0});break;
                case MintOp::kLoad:
                    if(c.carried[n]!=kNoValue)changed|=need(c.carried[n],result);
                    changed|=need(a,~Bits{0});break;
                case MintOp::kStore: case MintOp::kVectorStore: {
                    changed|=need(a,~Bits{0});
                    // A saved register is not used until something reads it back.
                    const u32 access=n<c.memory.accessByInstruction.size() ? c.memory.accessByInstruction[n] : kNoValue;
                    if(access>=c.memory.accesses.size() || c.memory.accesses[access].address.kind!=MemoryBaseKind::kEntryStack)changed|=need(b,~Bits{0});
                    break;
                }
                default:
                    // Without a result nothing but the effect needs the operands.
                    if(insn.dest>=f.values.size() || result)for(SsaId id:insn.use)changed|=need(id,~Bits{0});
            }
        }
        if(!changed)break;
    }
}
u8 Inference::demandedWidth(const Context& c,SsaId id) const {
    if(id>=c.demanded.size())return 0;
    for(u8 bytes:{1,2,4,8})if(!(c.demanded[id]>>(bytes*8)))return c.demanded[id] ? bytes : 0;
    return 16;
}
/// Offset of an argument slot from the caller's entry stack pointer. The convention counts from the stack
/// pointer at the call, which is below the entry value by the whole frame.
bool Inference::outgoingSlot(const Context& c,u32 block,u32 limit,const AbiSlotLayout& slot,i64* offset) {
    const auto sp=reaching(c,block,limit,stackPointer(c.f->arch));
    if(sp.value>=c.memory.values.size() || c.memory.values[sp.value].kind!=MemoryBaseKind::kEntryStack)return false;
    // The return address is pushed by the call itself.
    const i64 pushed=c.f->arch==Arch::kX86_64 || c.f->arch==Arch::kX86_32 ? c.abi.width : 0;
    *offset=c.memory.values[sp.value].offset+static_cast<i64>(slot.offset)-pushed;return true;
}
/// A stack slot is proven by a store into it on every path since the last call. An earlier callee owns the
/// same area and may have overwritten it.
bool Inference::stackInput(const Context& c,u32 block,u32 limit,const AbiSlotLayout& slot,u8 expected,PrototypeArgumentBinding* out) {
    const auto& f=*c.f;
    if(block>=f.blocks.size() || limit>f.insns.size()){out->reason="call block is not modeled";return false;}
    i64 wanted=0;
    if(!outgoingSlot(c,block,limit,slot,&wanted)){out->reason="stack pointer at the call is not known";return false;}
    std::vector<u32> pending{block};std::set<u32> seen;std::set<SsaId> values;u8 width=0;bool first=true;
    while(!pending.empty()) {
        const u32 at=pending.back();pending.pop_back();const auto& current=f.blocks[at];
        u32 n=first ? limit : current.firstInsn+current.insnCount;bool stored=false;first=false;
        while(!stored && n>current.firstInsn) {
            if(!work()){out->reason="stack slot scan hit the work limit";return false;}
            const auto& instruction=f.insns[--n];if(instruction.dead)continue;
            if(instruction.op==MintOp::kCall || instruction.op==MintOp::kCallInd || instruction.op==MintOp::kIntrinsic) {
                out->reason="an earlier call may have overwritten the stack argument slot";return false;
            }
            const u32 index=n<c.memory.accessByInstruction.size() ? c.memory.accessByInstruction[n] : kNoValue;
            if(index>=c.memory.accesses.size() || !c.memory.accesses[index].store)continue;
            const auto& access=c.memory.accesses[index];
            if(access.address.kind!=MemoryBaseKind::kEntryStack || access.address.offset+access.width<=wanted ||
               access.address.offset>=wanted+slot.width)continue;
            if(access.address.offset<=wanted && access.address.offset+access.width>=wanted+slot.width && access.width>slot.width) {
                if(width && width!=slot.width){out->reason="store covers the stack argument slot only in part";return false;}
                width=slot.width;values.insert(kNoValue);stored=true;continue; // Part of a wider value.
            }
            const i64 start=wanted+(f.byteOrder==ByteOrder::kBig && access.width<slot.width ? slot.width-access.width : 0);
            if(access.address.offset!=start || (width && width!=access.width)){out->reason="store covers the stack argument slot only in part";return false;}
            width=access.width;values.insert(instruction.use[1]);stored=true;
        }
        if(stored)continue;
        if(current.predecessors.empty()){out->reason="no store into the stack argument slot on every path to the call";return false;}
        for(u32 previous:current.predecessors)if(previous<f.blocks.size() && seen.insert(previous).second)pending.push_back(previous);
    }
    if(values.empty()){out->reason="no store into the stack argument slot on every path to the call";return false;}
    if(values.size()==1 && *values.begin()<f.values.size())out->value=*values.begin();
    out->width=std::min(width,slot.width);
    if(width<slot.width && !(expected && width>=expected)) {
        out->reason=std::to_string(width*8)+"-bit store in a "+std::to_string(unsigned(slot.width)*8)+"-bit stack slot";return false;
    }
    out->reason=values.size()==1 ? "stored into the stack argument slot" : "stored into the stack argument slot on every path";return true;
}
/// Marks what the entry state says about the parameters: stack slots the body loads, values it reloads from a
/// spill, and the register save area of a variadic body.
void Inference::entryStorage(Context& c) {
    const auto& f=*c.f;auto& prototype=evidence_[f.entry];
    c.carried.assign(f.insns.size(),kNoValue);c.incoming.assign(f.insns.size(),0);
    const u64 vector=f.arch==Arch::kAArch64 ? arm64::kVn(0) : x86::kXmmN(0);
    const bool vectorSave=f.arch==Arch::kAArch64 || (f.arch==Arch::kX86_64 && !f.windowsAbi);
    const AbiSlotLayout* last=nullptr;const AbiSlotLayout* stack=nullptr;
    for(const auto& slot:c.abi.slots) {
        if(slot.kind!=AbiStorageKind::kRegister){if(!stack)stack=&slot;}
        else if(!slot.floating)last=&slot;
    }
    // The one entry register a stored value is made of; a big-endian body reorders the bytes first.
    const auto entryValue=[&](SsaId root)->const Varnode* {
        std::vector<SsaId> pending{root};const Varnode* result=nullptr;
        for(unsigned step=0;step<128 && !pending.empty();++step) {
            const SsaId id=pending.back();pending.pop_back();if(id>=f.values.size())continue;
            const auto& value=f.values[id];
            if(value.def==SsaDef::kConstant)continue;
            if(value.def==SsaDef::kEntry && value.storage.isRegister() && (!result || *result==value.storage)){result=&value.storage;continue;}
            if(value.def!=SsaDef::kInsn || value.defIndex>=f.insns.size() || f.insns[value.defIndex].op==MintOp::kLoad || f.insns[value.defIndex].dest!=id)return nullptr;
            for(SsaId use:f.insns[value.defIndex].use)if(use!=kNoValue)pending.push_back(use);
        }
        return pending.empty() ? result : nullptr;
    };
    for(const auto& access:c.memory.accesses) {
        if(!access.store || access.address.kind!=MemoryBaseKind::kEntryStack)continue;
        const Varnode* saved=entryValue(f.insns[access.instruction].use[1]);if(!saved)continue;
        if(vectorSave && access.width==16 && saved->offset>=vector && saved->offset<vector+8*16)prototype.variadic=true;
        if(!vectorSave && last && stack && saved->offset==last->offset && access.width==last->width &&
           access.address.offset+last->width==static_cast<i64>(stack->offset))prototype.variadic=true;
    }
    if(f.arch==Arch::kAArch64)for(const auto& access:c.memory.accesses) {
        if(access.address.kind!=MemoryBaseKind::kSymbolic || access.address.base>=f.values.size())continue;
        const auto& base=f.values[access.address.base];
        prototype.indirectResult|=base.def==SsaDef::kEntry && base.storage==Varnode::reg(arm64::kXn(8),8);
    }
    if(prototype.variadic)return;
    // An incoming address that is kept or iterated over is an aggregate or an argument list, not scalar slots.
    i64 open=std::numeric_limits<i64>::max();
    const auto address=[&](SsaId id){return id<c.memory.values.size() && c.memory.values[id].kind==MemoryBaseKind::kEntryStack ? &c.memory.values[id] : nullptr;};
    const auto keep=[&](SsaId id){if(const auto* fact=address(id))if(stack && fact->offset>=static_cast<i64>(stack->offset))open=std::min(open,fact->offset);};
    for(const auto& phi:f.phis)if(!phi.dead && !address(phi.dest))for(SsaId id:phi.args)keep(id);
    for(const auto& instruction:f.insns) {
        if(instruction.dead)continue;
        const bool memory=instruction.op==MintOp::kLoad || instruction.op==MintOp::kStore || instruction.op==MintOp::kVectorLoad || instruction.op==MintOp::kVectorStore;
        const bool moves=instruction.dest<f.values.size() && address(instruction.dest);
        for(unsigned operand=0;operand<3;++operand)if(!(memory && operand==0) && !moves)keep(instruction.use[operand]);
    }
    std::vector<std::pair<i64,i64>> written;
    for(const auto& access:c.memory.accesses)if(access.store && access.address.kind==MemoryBaseKind::kEntryStack)
        written.push_back({access.address.offset,access.address.offset+access.width});
    for(const auto& access:c.memory.accesses) {
        const auto& load=f.insns[access.instruction];
        if(access.store || load.dead || load.dest>=f.values.size() || !access.width || c.uses[load.dest].empty())continue;
        if(access.reachingValue!=kNoValue && f.values[load.dest].storage.size==access.width &&
           f.values[access.reachingValue].storage.size==access.width)c.carried[access.instruction]=access.reachingValue;
        if(access.address.kind!=MemoryBaseKind::kEntryStack || access.address.offset>=open)continue;
        const i64 begin=access.address.offset,end=begin+access.width;
        if(std::any_of(written.begin(),written.end(),[&](const auto& range){return range.first<end && begin<range.second;}))continue;
        for(size_t n=0;n<c.abi.slots.size();++n) {
            const auto& slot=c.abi.slots[n];const i64 at=static_cast<i64>(slot.offset);
            if(slot.kind==AbiStorageKind::kRegister || end<=at || begin>=at+slot.width)continue;
            const i64 used=f.byteOrder==ByteOrder::kBig ? at+slot.width-std::max(begin,at) : std::min<i64>(end,at+slot.width)-at;
            constrainSlot(c,n,scalar(static_cast<u8>(used)) ? static_cast<u8>(used) : slot.width,false,"loaded from its stack argument slot");
            if(begin==at && access.width<=slot.width)c.incoming[access.instruction]|=1u<<n;
        }
    }
}
u8 Inference::argumentWidth(const Context& c,SsaId id,const std::map<Address,FunctionPrototypeEvidence>& known) {
    if(id>=c.f->values.size())return 0;
    // A caller entry value is written by our caller for the whole container, so
    // its width is the register width rather than anything this body proved.
    if(c.f->values[id].def==SsaDef::kEntry)return c.f->values[id].storage.size;
    std::set<SsaId> visiting;return definitionWidth(c,id,known,&visiting);
}
void Inference::bindArgument(const Context& c,u32 block,u32 index,size_t slot,const std::map<Address,FunctionPrototypeEvidence>& known,u8 expected,PrototypeArgumentBinding* out) {
    *out=PrototypeArgumentBinding{};out->slot=static_cast<u32>(slot);
    if(slot>=c.abi.slots.size()){out->reason="ABI position is not modeled for this convention";return;}
    const auto& position=c.abi.slots[slot];out->storage=position.offset;out->stack=position.kind!=AbiStorageKind::kRegister;out->floating=position.floating;
    if(out->stack){out->state=stackInput(c,block,index,position,expected,out)?PrototypeBindingState::kProven:PrototypeBindingState::kUnproven;return;}
    const auto reach=reaching(c,block,index,position.offset);
    if(reach.value!=kNoValue)out->value=reach.value;
    if(!reach.touched){out->state=PrototypeBindingState::kProven;out->width=position.width;out->reason="slot untouched, the value is still at its ABI storage";return;}
    if(reach.all.empty()){out->reason="reaching register write has no SSA definition";return;}
    if(reach.value==kNoValue) {
        // Different values on different paths. Each has to supply the bytes the parameter demands.
        u8 least=position.width;
        for(SsaId id:reach.all){const u8 width=std::min(argumentWidth(c,id,known),position.width);if(!width){out->reason="a reaching definition has no proven width";return;}least=std::min(least,width);}
        out->width=least;
        if(least!=position.width && !(expected && least>=expected)){out->reason=std::to_string(least*8)+"-bit value in a "+std::to_string(unsigned(position.width)*8)+"-bit ABI slot";return;}
        out->state=PrototypeBindingState::kProven;out->joined=reach.all;out->reason="every reaching value, its width and the ABI slot agree";return;
    }
    const u8 width=std::min(argumentWidth(c,reach.value,known),position.width);
    if(!width){out->reason="reaching definition has no proven width";return;}
    out->width=width;
    // A narrow value is only fine when the callee itself only demands that many
    // bytes (a byte argument). Otherwise the upper bytes of the slot are simply
    // not written and the binding cannot be called proven.
    if(width!=position.width && !(expected && width>=expected)){out->reason=std::to_string(width*8)+"-bit value in a "+std::to_string(unsigned(position.width)*8)+"-bit ABI slot";return;}
    out->state=PrototypeBindingState::kProven;out->reason="value, width and ABI slot agree";
}
bool Inference::constrain(Context& c,SsaId value,u8 width,bool pointer,const char* provenance){
    if(value>=c.origins.size())return false;auto& prototype=evidence_[c.f->entry];if(prototype.authoritative)return false;bool changed=false;
    for(size_t slot=0;slot<prototype.parameters.size();++slot)if(c.origins[value]&(1u<<slot))changed|=join(&prototype.parameters[slot],std::min(width,slot<c.abi.slots.size()?c.abi.slots[slot].width:width),pointer,provenance);
    return changed;
}
// An untouched argument slot has no SSA value to carry an origin, but it still
// is that parameter position of this function.
bool Inference::constrainSlot(Context& c,size_t slot,u8 width,bool pointer,const char* provenance){
    auto& prototype=evidence_[c.f->entry];if(prototype.authoritative || slot>=prototype.parameters.size())return false;
    return join(&prototype.parameters[slot],width,pointer,provenance);
}
bool Inference::observed(Context& c){
    const auto& f=*c.f;bool changed=false;
    for(SsaId id=0;id<f.values.size();++id) {
        const auto& value=f.values[id];if(!c.origins[id])continue;
        const bool parameter=value.def==SsaDef::kEntry || (value.def==SsaDef::kInsn && value.defIndex<f.insns.size() && c.incoming[value.defIndex]);
        if(parameter)if(const u8 width=demandedWidth(c,id);width && width<=8)changed|=constrain(c,id,width,false,"local scalar use");
    }
    for(const auto& instruction:f.insns){if(!work())break;if(instruction.dead)continue;
        if(instruction.op==MintOp::kLoad || instruction.op==MintOp::kStore)changed|=constrain(c,instruction.use[0],c.abi.width,true,"used as memory address");
    }
    return changed;
}
u8 Inference::definitionWidth(const Context& c,SsaId id,const std::map<Address,FunctionPrototypeEvidence>& known,std::set<SsaId>* visiting){
    if(id>=c.f->values.size() || !work() || visiting->size()>=128 || !visiting->insert(id).second)return 0;
    const auto& f=*c.f;const auto& value=f.values[id];u8 width=0;
    if(value.def==SsaDef::kConstant)width=value.storage.size;
    else if(value.def==SsaDef::kEntry){
        const auto found=known.find(f.entry);if(found!=known.end() && (!found->second.authoritative || prototypeUsesSimpleIntegerRegisters(found->second.declaration,f.arch)))for(size_t n=0;n<std::min<size_t>(32,found->second.parameters.size());++n)if(c.origins[id]&(1u<<n))width=std::max(width,found->second.parameters[n].width);
    }else if(value.def==SsaDef::kPhi && value.defIndex<f.phis.size()){
        bool all=true;for(SsaId argument:f.phis[value.defIndex].args){const u8 current=definitionWidth(c,argument,known,visiting);if(!current)all=false;width=std::max(width,current);}if(!all)width=0;
    }else if(value.def==SsaDef::kInsn && value.defIndex<f.insns.size()){
        const auto& instruction=f.insns[value.defIndex];
        if(instruction.op==MintOp::kCall || instruction.op==MintOp::kCallInd){
            for(const auto& call:calls_)if(call.caller==f.entry && call.instruction==value.defIndex && call.result==id && call.complete){
                bool all=!call.targets.empty();for(Address target:call.targets){const auto found=known.find(target);if(found==known.end() || !resultInDefaultRegister(found->second,f.arch) || (!found->second.result.width && !found->second.result.pointer)){all=false;break;}width=std::max(width,found->second.result.width?found->second.result.width:c.abi.width);}if(!all)width=0;break;
            }
        }else if(instruction.dest!=id || instruction.dead || instruction.op==MintOp::kIntrinsic || instruction.op==MintOp::kUndefined)width=0;
        else if(instruction.op==MintOp::kCopy || instruction.op==MintOp::kSignExt || instruction.op==MintOp::kZeroExt)width=definitionWidth(c,instruction.use[0],known,visiting);
        else width=value.storage.size;
    }
    visiting->erase(id);return scalar(width)?width:0;
}
bool Inference::definitionPointer(const Context& c,SsaId id,const std::map<Address,FunctionPrototypeEvidence>& known,std::set<SsaId>* visiting){
    if(id>=c.f->values.size() || !work() || visiting->size()>=128 || !visiting->insert(id).second)return false;
    const auto& f=*c.f;const auto& value=f.values[id];bool pointer=false;
    if(value.def==SsaDef::kEntry){
        const auto found=known.find(f.entry);if(found!=known.end() && (!found->second.authoritative || prototypeUsesSimpleIntegerRegisters(found->second.declaration,f.arch)))for(size_t n=0;n<std::min<size_t>(32,found->second.parameters.size());++n)if(c.origins[id]&(1u<<n))pointer|=found->second.parameters[n].pointer;
    }else if(value.def==SsaDef::kPhi && value.defIndex<f.phis.size()){
        pointer=!f.phis[value.defIndex].args.empty();for(SsaId argument:f.phis[value.defIndex].args)pointer&=definitionPointer(c,argument,known,visiting);
    }else if(value.def==SsaDef::kInsn && value.defIndex<f.insns.size()){
        const auto& instruction=f.insns[value.defIndex];
        if(instruction.op==MintOp::kCall || instruction.op==MintOp::kCallInd){
            for(const auto& call:calls_)if(call.caller==f.entry && call.instruction==value.defIndex && call.result==id && call.complete){pointer=!call.targets.empty();for(Address target:call.targets){const auto found=known.find(target);if(found==known.end() || !resultInDefaultRegister(found->second,f.arch) || !found->second.result.pointer){pointer=false;break;}}break;}
        }else if(instruction.dest==id && !instruction.dead && value.storage.size==c.abi.width){
            if(transparent(instruction.op))pointer=definitionPointer(c,instruction.use[0],known,visiting);
            else if(instruction.op==MintOp::kAdd || instruction.op==MintOp::kSub){
                const auto a=instruction.use[0],b=instruction.use[1];
                if(b<f.values.size() && f.values[b].def==SsaDef::kConstant)pointer=definitionPointer(c,a,known,visiting);
                else if(instruction.op==MintOp::kAdd && a<f.values.size() && f.values[a].def==SsaDef::kConstant)pointer=definitionPointer(c,b,known,visiting);
            }
        }
    }
    visiting->erase(id);return pointer;
}

Status Inference::run(const std::vector<const SsaFunction*>& functions,const std::vector<IndirectFlowReport>& indirect,InterproceduralPrototypeReport* output){
    size_t values=0,instructions=0;
    for(const auto* f:functions){
        if(!f || contexts_.count(f->entry))return Status::error(ErrorCode::kBadFormat,"duplicate or null prototype function");
        values+=f->values.size();instructions+=f->insns.size();if(values>options_.maxValues || instructions>options_.maxInstructions || f->blocks.size()>options_.maxInstructions || f->phis.size()>options_.maxValues)return Status::error(ErrorCode::kTooLarge,"prototype SSA bounds exceeded");
        Context c;c.f=f;c.abi=abiFor(f->arch,f->windowsAbi,options_.convention);if(!c.abi.width)return Status::error(ErrorCode::kUnsupported,"prototype ABI is unsupported");c.origins.resize(f->values.size());c.uses.resize(f->values.size());
        std::vector<std::vector<u32>> successors;
        for(const auto& block:f->blocks){if(block.id!=successors.size() || block.firstInsn>f->insns.size() || block.insnCount>f->insns.size()-block.firstInsn)return Status::error(ErrorCode::kBadFormat,"prototype SSA block is invalid");for(u32 successor:block.successors)if(successor>=f->blocks.size())return Status::error(ErrorCode::kBadFormat,"prototype SSA edge is invalid");for(u32 phi:block.phis)if(phi>=f->phis.size())return Status::error(ErrorCode::kBadFormat,"prototype SSA phi is invalid");successors.push_back(block.successors);}
        c.dominance=computeDominance(successors);
        for(SsaId id=0;id<f->values.size();++id)if(f->values[id].def==SsaDef::kEntry && f->values[id].storage.isRegister())for(size_t n=0;n<c.abi.slots.size();++n)if(c.abi.slots[n].kind==AbiStorageKind::kRegister && f->values[id].storage.offset==c.abi.slots[n].offset)c.origins[id]|=1u<<n;
        for(u32 n=0;n<f->insns.size();++n){const auto& instruction=f->insns[n];if(instruction.block>=f->blocks.size())return Status::error(ErrorCode::kBadFormat,"prototype SSA instruction block is invalid");for(unsigned operand=0;operand<3;++operand){SsaId id=instruction.use[operand];if(id!=kNoValue && id>=f->values.size())return Status::error(ErrorCode::kBadFormat,"prototype SSA operand is invalid");if(id<f->values.size() && !instruction.dead)c.uses[id].push_back({n,operand});}for(SsaId id:instruction.clobbers)if(id>=f->values.size())return Status::error(ErrorCode::kBadFormat,"prototype SSA clobber is invalid");}
        for(const auto& phi:f->phis){if(phi.dest>=f->values.size() || phi.block>=f->blocks.size())return Status::error(ErrorCode::kBadFormat,"prototype SSA phi is invalid");for(SsaId id:phi.args)if(id>=f->values.size())return Status::error(ErrorCode::kBadFormat,"prototype SSA phi operand is invalid");}
        FunctionPrototypeEvidence prototype;prototype.entry=f->entry;prototype.architecture=f->arch;prototype.parameters.resize(c.abi.slots.size());for(size_t n=0;n<c.abi.slots.size();++n){prototype.parameters[n].floating=c.abi.slots[n].floating;prototype.parameters[n].stack=c.abi.slots[n].kind!=AbiStorageKind::kRegister;}evidence_.emplace(f->entry,std::move(prototype));contexts_.emplace(f->entry,std::move(c));
    }
    for(const auto& declaration:declarations_){if(!declaration.second.valid() || declaration.second.returnType.size()>256 || declaration.second.parameters.size()>64)return Status::error(ErrorCode::kBadFormat,"authoritative prototype is empty or unbounded");for(const auto& parameter:declaration.second.parameters)if(parameter.type.size()>256 || parameter.name.size()>128)return Status::error(ErrorCode::kBadFormat,"authoritative parameter is unbounded");auto& result=evidence_[declaration.first];result.entry=declaration.first;result.authoritative=true;result.parameterCountKnown=!declaration.second.variadic;result.declaration=declaration.second;result.returnsVoid=result.declaration.returnType=="void";
        const auto context=contexts_.find(declaration.first);const u8 width=context==contexts_.end()?0:context->second.abi.width;result.parameters.resize(result.declaration.parameters.size());
        join(&result.result,typeWidth(result.declaration.returnType,width),result.declaration.returnType.find('*')!=std::string::npos,"authoritative declaration");
        for(size_t n=0;n<result.parameters.size();++n)join(&result.parameters[n],typeWidth(result.declaration.parameters[n].type,width),result.declaration.parameters[n].type.find('*')!=std::string::npos,"authoritative declaration");
    }
    std::map<std::pair<Address,Address>,const IndirectFlowSite*> indirectSites;
    for(const auto& report:indirect)for(const auto& site:report.sites)if(site.call){if(!indirectSites.emplace(std::make_pair(report.functionEntry,site.address),&site).second)return Status::error(ErrorCode::kBadFormat,"duplicate indirect call evidence");}
    for(auto& pair:contexts_){auto& c=pair.second;const auto& f=*c.f;
        if(!analyzeMemory(f,&c.memory).ok())c.memory={};
        const auto define=[&](u32 at,SsaId id,SsaId value){if(id<f.values.size() && value<f.values.size() && f.values[id].storage.isRegister())c.definitions[f.values[id].storage.offset].push_back({at,value});};
        for(u32 n=0;n<f.insns.size();++n) {
            // SSA drops register copies once their uses name the source, but the machine write stays: it is
            // what puts an argument into its register.
            const auto& instruction=f.insns[n];
            if(instruction.op==MintOp::kIntrinsic)c.barriers.push_back(n);
            for(SsaId id:instruction.clobbers)define(n,id,id);
            define(n,instruction.dest,instruction.op==MintOp::kCopy && instruction.dead ? instruction.use[0] : instruction.dest);
        }
        for(SsaId id=0;id<f.values.size();++id)if(f.values[id].def==SsaDef::kEntry && f.values[id].storage.isRegister())c.entries.emplace(f.values[id].storage.offset,id);
        entryStorage(c);
        demand(c);
        // Entry-origin aliases propagate only through value-preserving carriers,
        // not arbitrary arithmetic. The latter gets its own observed use.
        bool changed=true;for(size_t iteration=0;changed && iteration<options_.maxIterations;++iteration){changed=false;for(SsaId id=0;id<f.values.size();++id){if(!work())break;const auto& value=f.values[id];u32 origin=c.origins[id];if(value.def==SsaDef::kPhi && value.defIndex<f.phis.size())for(SsaId argument:f.phis[value.defIndex].args)origin|=c.origins[argument];else if(value.def==SsaDef::kInsn && value.defIndex<f.insns.size() && f.insns[value.defIndex].dest==id){const auto& instruction=f.insns[value.defIndex];origin|=c.incoming[value.defIndex];if(c.carried[value.defIndex]<c.origins.size())origin|=c.origins[c.carried[value.defIndex]];if(transparent(instruction.op) && instruction.use[0]<c.origins.size())origin|=c.origins[instruction.use[0]];else if(instruction.op==MintOp::kAdd || instruction.op==MintOp::kSub){const auto a=instruction.use[0],b=instruction.use[1];if(b<f.values.size() && f.values[b].def==SsaDef::kConstant && a<c.origins.size())origin|=c.origins[a];else if(instruction.op==MintOp::kAdd && a<f.values.size() && f.values[a].def==SsaDef::kConstant && b<c.origins.size())origin|=c.origins[b];}}if(origin!=c.origins[id]){c.origins[id]=origin;changed=true;}}if(workLimit_)break;}
        observed(c);
        for(u32 index=0;index<f.insns.size();++index){const auto& instruction=f.insns[index];if(instruction.dead || (instruction.op!=MintOp::kCall && instruction.op!=MintOp::kCallInd))continue;if(calls_.size()>=options_.maxCalls)return Status::error(ErrorCode::kTooLarge,"prototype call bounds exceeded");
            Call call;call.caller=f.entry;call.site=instruction.address;call.instruction=index;
            if(instruction.op==MintOp::kCall && instruction.use[0]<f.values.size() && f.values[instruction.use[0]].def==SsaDef::kConstant){Address target=f.values[instruction.use[0]].storage.offset;if(f.arch==Arch::kArm32 || f.arch==Arch::kThumb)target&=~Address{1};call.targets={target};call.complete=true;}
            else {const auto found=indirectSites.find({f.entry,instruction.address});if(found!=indirectSites.end()){call.complete=found->second->complete;for(const auto& target:found->second->targets)call.targets.push_back(target.address);}}
            std::sort(call.targets.begin(),call.targets.end());call.targets.erase(std::unique(call.targets.begin(),call.targets.end()),call.targets.end());
            call.arguments.resize(c.abi.slots.size());call.auditedWidths.assign(c.abi.slots.size(),0xff);
            for(SsaId id:instruction.clobbers)if(f.values[id].storage.isRegister()) {
                const u64 offset=f.values[id].storage.offset;
                if(offset==c.abi.result)call.result=id;
                else if(offset==c.abi.secondResult)call.secondResult=id;
                else if(!c.abi.slots.empty() && c.abi.slots.back().floating && offset==c.abi.floatingResult)call.floatingResult=id;
            }
            calls_.push_back(std::move(call));
        }
    }
    InterproceduralPrototypeReport report;bool changed=true;
    for(size_t iteration=0;changed && !workLimit_ && iteration<options_.maxIterations;++iteration){changed=false;
        for(auto& pair:contexts_){auto& c=pair.second;auto& prototype=evidence_[pair.first];if(prototype.authoritative)continue;
            for(const auto& returned:c.f->returnValues){std::set<SsaId> visiting;const u8 width=definitionWidth(c,returned.second,evidence_,&visiting);visiting.clear();const bool pointer=definitionPointer(c,returned.second,evidence_,&visiting);changed|=join(&prototype.result,width,pointer,"observed return definition");}
        }
        for(auto& call:calls_){if(!work())break;if(!call.complete)continue;auto& caller=contexts_.at(call.caller);
            for(Address target:call.targets){auto callee=evidence_.find(target);if(callee==evidence_.end())continue;auto& signature=callee->second;
                if(signature.authoritative && !prototypeUsesSimpleIntegerRegisters(signature.declaration,caller.f->arch))continue;
                for(size_t n=0;n<std::min(call.arguments.size(),signature.parameters.size());++n){
                    auto& parameter=signature.parameters[n];auto& binding=call.arguments[n];
                    // The callee's current width is the only thing that can make a
                    // narrow value sufficient, so the audit is re-run when it moves.
                    if(call.auditedWidths[n]!=parameter.width){bindArgument(caller,caller.f->insns[call.instruction].block,call.instruction,n,evidence_,parameter.width,&binding);call.auditedWidths[n]=parameter.width;}
                    const bool proven=binding.state==PrototypeBindingState::kProven;
                    if(signature.authoritative)parameter.binding=PrototypeBindingState::kProven;
                    else if(!proven)parameter.binding=PrototypeBindingState::kUnproven;
                    else if(parameter.binding!=PrototypeBindingState::kUnproven)parameter.binding=PrototypeBindingState::kProven;
                    // An unproven input keeps its position but must not widen the
                    // parameter or constrain the caller's own signature.
                    if(!proven)continue;
                    u8 width=parameter.width;if(parameter.pointer && !width)width=caller.abi.width;
                    if(binding.value!=kNoValue)changed|=constrain(caller,binding.value,width,parameter.pointer,"callee parameter constraint");
                    else if(!binding.joined.empty())for(SsaId id:binding.joined)changed|=constrain(caller,id,width,parameter.pointer,"callee parameter constraint");
                    else if(!binding.stack)changed|=constrainSlot(caller,n,width,parameter.pointer,"callee parameter constraint");
                    // What a caller happened to compute for the slot is not evidence about the parameter: the
                    // bytes above the declared type are unspecified, and callers disagree about them.
                }
            }
            if(call.result<caller.uses.size())for(const auto& use:caller.uses[call.result]){const auto& instruction=caller.f->insns[use.first];if(instruction.dead || instruction.op==MintOp::kCopy || instruction.op==MintOp::kReturn)continue;const u8 demanded=demandedWidth(caller,call.result);if(!demanded)break;const u8 width=std::min(demanded,instruction.op==MintOp::kTrunc && instruction.dest<caller.f->values.size()?caller.f->values[instruction.dest].storage.size:caller.f->values[call.result].storage.size);const bool pointer=(instruction.op==MintOp::kLoad || instruction.op==MintOp::kStore) && use.second==0;for(Address target:call.targets){auto found=evidence_.find(target);if(found!=evidence_.end() && !found->second.authoritative){changed|=join(&found->second.result,pointer?caller.abi.width:width,pointer,"caller result-use constraint");found->second.result.binding=PrototypeBindingState::kProven;}}}
        }
        for(const auto& call:calls_) {
            if(!call.complete)continue;const auto& caller=contexts_.at(call.caller);const auto& f=*caller.f;
            const auto read=[&](SsaId id,PrototypeScalarEvidence FunctionPrototypeEvidence::*part) {
                if(id>=caller.uses.size())return;
                const u8 demanded=demandedWidth(caller,id);if(!demanded || demanded>8)return;
                for(const auto& use:caller.uses[id]) {
                    const auto& instruction=f.insns[use.first];
                    if(instruction.op==MintOp::kCopy || instruction.op==MintOp::kReturn)continue;
                    const u8 width=std::min(demanded,instruction.op==MintOp::kTrunc && instruction.dest<f.values.size() ? f.values[instruction.dest].storage.size : f.values[id].storage.size);
                    for(Address target:call.targets) {
                        const auto found=evidence_.find(target);if(found==evidence_.end() || found->second.authoritative)continue;
                        auto& result=found->second.*part;changed|=join(&result,width,false,"read by a caller after the call");
                        if(result.width)result.binding=PrototypeBindingState::kProven;
                    }
                }
            };
            read(call.secondResult,&FunctionPrototypeEvidence::secondResult);
            read(call.floatingResult,&FunctionPrototypeEvidence::floatingResult);
        }
        report.iterations=iteration+1;
    }
    report.converged=!changed && !workLimit_;
    for(auto& pair:evidence_)report.functions.push_back(std::move(pair.second));
    for(const auto& call:calls_)report.calls.push_back({call.caller,call.site,call.targets,call.complete,call.arguments});
    std::sort(report.calls.begin(),report.calls.end(),[](const auto& a,const auto& b){return a.caller<b.caller || (a.caller==b.caller && a.site<b.site);});
    *output=std::move(report);return Status::success();
}
}
Status inferInterproceduralPrototypes(const std::vector<const SsaFunction*>& functions,const std::map<Address,UserPrototype>& authoritative,const std::vector<IndirectFlowReport>& indirect,InterproceduralPrototypeReport* output,const InterproceduralPrototypeOptions& options){
    if(!output)return Status::error(ErrorCode::kBadFormat,"prototype output is missing");
    if(functions.size()>options.maxFunctions || authoritative.size()>options.maxFunctions || options.maxFunctions>200000 || options.maxIterations==0 || options.maxIterations>4096 || options.maxWork==0 || options.maxValues>4000000 || options.maxInstructions>4000000 || options.maxCalls>1000000)return Status::error(ErrorCode::kTooLarge,"prototype analysis bounds exceeded");
    return Inference(authoritative,options).run(functions,indirect,output);
}
}
