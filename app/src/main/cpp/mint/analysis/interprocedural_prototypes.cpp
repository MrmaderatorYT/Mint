#include "mint/analysis/interprocedural_prototypes.h"
#include "mint/analysis/abi_model.h"
#include "mint/plugin/architecture_bridge.h"
#include "mint/disasm/disassembler.h"
#include "mint/ir/dominance.h"
#include "mint/ir/memory_analysis.h"
#include "mint/ir/registers.h"
#include "mint/ir/stack_analysis.h"
#include "mint/ssa/operand_bits.h"
#include "mint/ssa/path_conditions.h"
#include "mint/ssa/ssa_reduce.h"

#include <algorithm>
#include <limits>
#include <memory>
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
/// The position bits of a register. `aapcs32-vfp` lists no floating-point ones, because q0 to q3 hold several
/// arguments each. They count behind the last position.
u32 positionOf(const Abi& abi,u64 offset) {
    for(size_t n=0;n<abi.slots.size();++n)if(abi.slots[n].kind==AbiStorageKind::kRegister && abi.slots[n].offset==offset)return 1u<<n;
    const bool packed=abi.convention=="aapcs32-vfp" && abi.slots.size()<=28 && offset>=arm32::kV0 && offset<arm32::kV0+64;
    return packed ? 1u<<(abi.slots.size()+(offset-arm32::kV0)/16) : 0;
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
    std::vector<u32> stops;      // Those and the calls, for a register that calls destroy.
    std::set<u64> destroyed;     // Offsets of the registers a call destroys.
    std::vector<unsigned __int128> demanded;
    MemoryAnalysis memory;
    std::vector<SsaId> carried;  // Per instruction: the spilled value a load reads back.
    std::vector<bool> upper;     // Per instruction: it puts 16 bytes into the frame, and something else than `carried` reads the upper half.
    std::vector<u32> incoming;   // Per instruction: the parameter bit of the stack slot a load reads.
    std::vector<u8> spills;      // Per instruction: it stores a value of the body in its frame.
    bool captures=false;         // Saves the registers of its caller in memory, as getcontext does.
    std::vector<std::vector<std::pair<u32,u8>>> uses;
    struct Returned {SsaId id;u32 block;u64 in;};
    std::vector<Returned> returned; // Values in result registers, with the block of the return.
    std::vector<u8> flows;       // Per value: it is only passed on, to the result or to a bit scan that finds nothing.
    u32 unread=0;                // Parameter bits whose entry value gets to no use.
    u32 kept=0;                  // Parameter bits whose entry value is put into the frame.
    u32 back=0;                  // Parameter bits whose entry value can be left in the register of a result.
    struct Passed {SsaId id;u32 call;u8 width;};
    std::vector<Passed> passed;  // The unnamed arguments of calls with a known format.
    struct Shared {SsaId id;u32 call;u64 storage;};
    std::vector<Shared> shared;  // What several calls can get in this register, and nothing else reads.
    std::set<u32> formatted;     // Those calls.
};
/// The uses of a value that are no operands.
struct OtherUses {
    std::map<SsaId,std::vector<std::pair<u32,u32>>> joins; // Phi and the edge the value comes in on.
    std::map<SsaId,std::vector<u32>> inputs;               // Blocks of the calls that take it.
    std::map<SsaId,std::vector<SsaId>> reloads;            // What loads of its spill slot define.
};
/// `value` is set when one definition reaches; `all` holds every one of them.
/// `beside`: what the other ways put there when one of them leaves the register as the caller did. Nothing else is known then.
struct Reach {SsaId value=kNoValue;bool touched=false;std::vector<SsaId> all;std::vector<SsaId> beside;};
/// Where four bytes of a value come from: the parts s0 to s15 that the caller left, one bit each.
struct PartOrigin {u16 entry=0;bool other=false;}; // `other`: something else can be there, too.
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
    bool storedArgument(const Context&,u32 block,u32 limit,const AbiStoragePiece&,std::vector<SsaId>*);
    void formatCalls(Context&);
    void sharedInputs(Context&);
    void demand(Context&);
    void unreadEntries(Context&);
    PartOrigin partOrigin(const Context&,SsaId,unsigned part) const;
    void handedParts(Context&);
    void usedParts(const Context&,FunctionPrototypeEvidence*) const;
    void pushedEntries(Context&);
    bool reachesUse(Context&,const PathConditions&,const OtherUses&,SsaId entry);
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
    // A register the body never names has no definition at the calls that destroy it.
    const auto& barriers=found==c.definitions.end() && c.destroyed.count(offset) ? c.stops : c.barriers;
    std::vector<u32> pending{block};std::set<u32> seen;bool first=true,entry=false;
    while(!pending.empty()) {
        const u32 at=pending.back();pending.pop_back();if(at>=f.blocks.size() || !work())return {kNoValue,true,{},{}};
        const auto& current=f.blocks[at];const u32 end=first ? limit : current.firstInsn+current.insnCount;first=false;
        SsaId value=kNoValue;bool barrier=false;
        if(found!=c.definitions.end()) {
            const auto& list=found->second;
            auto next=std::lower_bound(list.begin(),list.end(),std::make_pair(end,SsaId{0}));
            if(next!=list.begin() && (--next)->first>=current.firstInsn)value=next->second;
            const auto stop=std::lower_bound(barriers.begin(),barriers.end(),end);
            barrier=stop!=barriers.begin() && *std::prev(stop)>=current.firstInsn && (value==kNoValue || *std::prev(stop)>next->first);
        } else {
            const auto stop=std::lower_bound(barriers.begin(),barriers.end(),end);
            barrier=stop!=barriers.begin() && *std::prev(stop)>=current.firstInsn;
        }
        if(barrier)return {kNoValue,true,{},{}};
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
        else if(result.all.empty())return {kNoValue,false,{},{}};
        else return {kNoValue,true,{},std::move(result.all)};
    }
    std::sort(result.all.begin(),result.all.end());
    result.touched=true;if(result.all.size()==1)result.value=result.all.front();return result;
}
/// Every value that is stored into an argument on the stack. False when a way to the call does not fill all of it.
bool Inference::storedArgument(const Context& c,u32 block,u32 limit,const AbiStoragePiece& piece,std::vector<SsaId>* values) {
    const auto& f=*c.f;AbiSlotLayout slot;slot.offset=static_cast<u64>(piece.stackOffset);slot.width=piece.width;i64 start=0;
    if(piece.width>16 || !outgoingSlot(c,block,limit,slot,&start))return false;
    struct Way {u32 block,limit,missing;};
    std::vector<Way> pending{{block,limit,(u32{1}<<piece.width)-1}};std::set<std::pair<u32,u32>> seen;
    while(!pending.empty()) {
        Way way=pending.back();pending.pop_back();const auto& current=f.blocks[way.block];
        for(u32 n=way.limit;way.missing && n>current.firstInsn;) {
            const auto& insn=f.insns[--n];if(!work())return false;
            // An earlier callee owns the same area.
            if(!insn.dead && (insn.op==MintOp::kCall || insn.op==MintOp::kCallInd || insn.op==MintOp::kIntrinsic))return false;
            const u32 index=n<c.memory.accessByInstruction.size() ? c.memory.accessByInstruction[n] : kNoValue;
            if(insn.dead || index>=c.memory.accesses.size())continue;
            const auto& access=c.memory.accesses[index];if(!access.store || access.address.kind!=MemoryBaseKind::kEntryStack)continue;
            const i64 from=std::max<i64>(access.address.offset-start,0),to=std::min<i64>(access.address.offset+access.width-start,piece.width);
            const u32 filled=from<to ? ((u32{1}<<to)-1)&~((u32{1}<<from)-1) : 0;
            if(filled&way.missing)values->push_back(insn.use[1]);
            way.missing&=~filled;
        }
        if(!way.missing)continue;
        if(current.predecessors.empty())return false;
        for(u32 previous:current.predecessors)if(previous<f.blocks.size() && seen.insert({previous,way.missing}).second)
            pending.push_back({previous,f.blocks[previous].firstInsn+f.blocks[previous].insnCount,way.missing});
    }
    return true;
}
/// Finds the calls whose format is a constant, and the values that it names.
void Inference::formatCalls(Context& c) {
    const auto& f=*c.f;auto& prototype=evidence_[f.entry];if(!options_.formats.arguments || prototype.authoritative)return;
    constexpr size_t kMaxFormats=8;
    const auto same=[](const AbiModel& a,const AbiModel& b) {
        return std::equal(a.parameters.begin(),a.parameters.end(),b.parameters.begin(),b.parameters.end(),[](const AbiValue& x,const AbiValue& y){return x.type==y.type;});
    };
    std::map<Address,bool> calls; // One machine call can stand in several copies of its block.
    for(u32 n=0;n<f.insns.size();++n) {
        const auto& insn=f.insns[n];
        if(insn.dead || insn.op!=MintOp::kCall || insn.use[0]>=f.values.size() || f.values[insn.use[0]].def!=SsaDef::kConstant)continue;
        const Address target=f.values[insn.use[0]].storage.offset;
        auto model=options_.formats.arguments(target,nullptr);
        if(!model || model->parameters.empty() || model->parameters.back().pieces.size()!=1)continue;
        const size_t named=model->parameters.size();
        std::vector<Context::Passed> passed;std::vector<std::pair<size_t,u8>> untouched;
        const auto gets=[&](const AbiStoragePiece& piece) {
            std::vector<SsaId> values;
            if(!piece.storage.valid()) {if(!storedArgument(c,insn.block,n,piece,&values))return false;}
            else if(const Reach reach=reaching(c,insn.block,n,piece.storage.offset);!reach.touched || !reach.beside.empty()) {
                // The register can be as the caller of this function left it.
                size_t slot=0;
                while(slot<c.abi.slots.size() && (c.abi.slots[slot].kind!=AbiStorageKind::kRegister || c.abi.slots[slot].offset!=piece.storage.offset))++slot;
                if(slot==c.abi.slots.size())return false;
                untouched.push_back({slot,piece.width});values=reach.beside;
                if(values.empty())return true;
            } else values=reach.all;
            for(SsaId id:values)passed.push_back({id,n,piece.width});
            return !values.empty();
        };
        bool known=gets(model->parameters.back().pieces[0]) && untouched.empty();
        std::set<Address> addresses;
        for(const auto& item:passed)if(known) {
            const auto found=possibleNumbers(f,item.id,options_.formats.fixedWord,[&](u32 load){return c.carried[load]==kNoValue ? std::vector<SsaId>{} : std::vector<SsaId>{c.carried[load]};},kMaxFormats);
            known=!found.empty();addresses.insert(found.begin(),found.end());
        }
        passed.clear();known&=addresses.size()<=kMaxFormats;
        // One of several is as good as a single one when they all ask for the same.
        for(const Address& address:addresses)if(known) {
            auto next=options_.formats.arguments(target,&address);
            known=next && next->parameters.size()>=named && (&address==&*addresses.begin() || same(*model,*next));
            if(known)model=std::move(next);
        }
        for(size_t at=named;known && at<model->parameters.size();++at)for(const auto& piece:model->parameters[at].pieces)known=known && gets(piece);
        calls.emplace(insn.address,true).first->second&=known;
        if(!known)continue;
        c.formatted.insert(n);c.passed.insert(c.passed.end(),passed.begin(),passed.end());
        for(const auto& [slot,width]:untouched)constrainSlot(c,slot,width,false,"unnamed argument");
    }
    for(const auto& [address,known]:calls)if(known)prototype.formatted.push_back(address);
}
/// Finds the values of InterproceduralPrototypeOptions::shared.
void Inference::sharedInputs(Context& c) {
    const auto& f=*c.f;if(options_.shared.empty() || evidence_[f.entry].authoritative)return;
    std::map<std::pair<u64,Address>,std::vector<SsaId>> values;std::map<Address,std::vector<u32>> calls;
    for(const auto& item:options_.shared){values[{item.storage,item.write}];calls[item.call];}
    for(auto& [place,found]:values)if(const auto known=c.definitions.find(place.first);known!=c.definitions.end())
        for(auto at=known->second.begin();at!=known->second.end();++at) {
            // Only what the instruction leaves there in the end.
            const auto& insn=f.insns[at->first];const auto next=std::next(at);if(!work())return;
            if(insn.address==place.second && (next==known->second.end() || f.insns[next->first].address!=insn.address || f.insns[next->first].block!=insn.block))found.push_back(at->second);
        }
    for(u32 n=0;n<f.insns.size();++n)if(const auto& insn=f.insns[n];!insn.dead && (insn.op==MintOp::kCall || insn.op==MintOp::kCallInd))
        if(const auto found=calls.find(insn.address);found!=calls.end())found->second.push_back(n);
    for(const auto& item:options_.shared)for(SsaId id:values[{item.storage,item.write}])for(u32 call:calls[item.call])c.shared.push_back({id,call,item.storage});
}
/// Goes back through copies, joins and the frame.
PartOrigin Inference::partOrigin(const Context& c,SsaId root,unsigned part) const {
    const auto& f=*c.f;const OperandBits operands(f);PartOrigin found;
    std::vector<std::pair<SsaId,unsigned>> pending{{root,part}};std::set<std::pair<SsaId,unsigned>> seen;
    while(!pending.empty()) {
        const auto [id,at]=pending.back();pending.pop_back();
        if(!seen.insert({id,at}).second)continue;
        if(id>=f.values.size() || seen.size()>64 || at*4u>=f.values[id].storage.size){found.other=true;continue;}
        const auto& value=f.values[id];const unsigned size=value.storage.size;OperandBits::Bits index=0;
        if(value.def==SsaDef::kPhi && value.defIndex<f.phis.size()){for(SsaId argument:f.phis[value.defIndex].args)pending.push_back({argument,at});continue;}
        if(value.def==SsaDef::kEntry && value.storage.isRegister() && value.storage.offset>=arm32::kV0 && value.storage.offset<arm32::kV0+64) {
            found.entry|=static_cast<u16>(1u<<((value.storage.offset-arm32::kV0)/4+at));continue;
        }
        if(value.def!=SsaDef::kInsn || value.defIndex>=f.insns.size() || f.insns[value.defIndex].dest!=id){found.other=true;continue;}
        const auto& insn=f.insns[value.defIndex];const SsaId a=insn.use[0],b=insn.use[1];
        if(insn.op==MintOp::kCopy || insn.op==MintOp::kTrunc)pending.push_back({a,at});
        else if(insn.op==MintOp::kVectorExtract && operands.literal(b,&index) && index*size<16)pending.push_back({a,static_cast<unsigned>(index)*size/4+at});
        else if(insn.op==MintOp::kShrU && operands.literal(b,&index) && index<128 && index%32==0)pending.push_back({a,at+static_cast<unsigned>(index)/32});
        else if(insn.op==MintOp::kVectorInsert && b<f.values.size() && operands.literal(insn.use[2],&index) && index<16) {
            const unsigned bytes=f.values[b].storage.size,first=static_cast<unsigned>(index)*bytes;
            if(at*4+4<=first || first+bytes<=at*4)pending.push_back({a,at});
            else if(bytes>=4)pending.push_back({b,at-first/4});
            else found.other=true;
        }
        else if(c.carried[value.defIndex]!=kNoValue)pending.push_back({c.carried[value.defIndex],at});
        else found.other=true;
    }
    return found;
}
/// The parts of q0 to q3 that a call gets as the caller left them, in registers that the body names. In the others
/// nothing moves. The callee says which of them it reads.
void Inference::handedParts(Context& c) {
    const auto& f=*c.f;auto& handed=evidence_[f.entry].handedParts;
    const auto first=c.entries.lower_bound(arm32::kV0);
    if(first==c.entries.end() || first->first>=arm32::kV0+64)return;
    std::map<SsaId,std::vector<u16>> known;
    for(u32 n=0;n<f.insns.size();++n) {
        const auto& insn=f.insns[n];
        if(insn.dead || insn.op!=MintOp::kCall || insn.use[0]>=f.values.size() || f.values[insn.use[0]].def!=SsaDef::kConstant)continue;
        for(unsigned unit=0;unit<4;++unit) {
            const Reach reach=reaching(c,insn.block,n,arm32::kV0+unit*16);
            for(const auto* values:{&reach.all,&reach.beside})for(SsaId id:*values) {
                const auto [parts,added]=known.try_emplace(id);
                if(added)for(unsigned part=0;part<4;++part)parts->second.push_back(partOrigin(c,id,part).entry);
                for(unsigned part=0;part<4;++part)for(unsigned from=0;from<16;++from)if(parts->second[part]>>from&1)
                    handed.push_back({f.values[insn.use[0]].storage.offset,static_cast<u8>(from),static_cast<u8>(unit*4+part)});
            }
        }
    }
    const auto order=[](const auto& a,const auto& b){return std::tie(a.target,a.from,a.to)<std::tie(b.target,b.from,b.to);};
    std::sort(handed.begin(),handed.end(),order);
    handed.erase(std::unique(handed.begin(),handed.end(),[&](const auto& a,const auto& b){return !order(a,b) && !order(b,a);}),handed.end());
}
/// What the body uses of the parts s0 to s15 that its caller left there, and how wide the values in them are.
void Inference::usedParts(const Context& c,FunctionPrototypeEvidence* prototype) const {
    const auto& f=*c.f;const OperandBits operands(f);using Bits=OperandBits::Bits;auto& parts=prototype->parts;u32 registers=0;
    for(unsigned unit=0;unit<4;++unit)if(const auto found=c.entries.find(arm32::kV0+unit*16);found!=c.entries.end() && c.demanded[found->second]) {
        registers|=1u<<unit;
        for(unsigned part=0;part<4;++part)if(c.demanded[found->second]>>(part*32)&~u32{0})parts.read|=static_cast<u16>(1u<<(unit*4+part));
    }
    if(!parts.read)return;
    prototype->partsKept=(registers&~(c.kept>>c.abi.slots.size()))==0;
    // Marks `count` parts that are used together. They came together, too.
    const auto together=[&](SsaId id,unsigned first,unsigned count,u16* mask) {
        std::vector<u16> from;for(unsigned n=0;n<count;++n)from.push_back(partOrigin(c,id,first+n).entry);
        for(unsigned start=0;start<16;start+=count) {
            const u16 all=static_cast<u16>(((1u<<count)-1)<<start);bool whole=(parts.read&all)!=0;
            for(unsigned n=0;n<count;++n)whole=whole && (from[n]>>(start+n)&1);
            if(whole)*mask|=all;
        }
    };
    for(const auto& insn:f.insns) {
        if(insn.dead)continue;
        const Bits result=insn.dest<c.demanded.size() ? c.demanded[insn.dest] : 0;Bits index=0;
        switch(insn.op) {
            case MintOp::kTrunc: case MintOp::kVectorExtract:
                // Behind eight bytes with an unused half there can be a float that was moved with its neighbour.
                if(result>>32 && static_cast<u32>(result) && f.values[insn.dest].storage.size==8 && (insn.op==MintOp::kTrunc || (operands.literal(insn.use[1],&index) && index<2)))
                    together(insn.use[0],static_cast<unsigned>(index)*2,2,&parts.wide);
                break;
            case MintOp::kStore: case MintOp::kVectorStore:
                if(insn.use[1]<f.values.size() && f.values[insn.use[1]].storage.size==16)together(insn.use[1],0,4,&parts.whole);
                break;
            case MintOp::kCopy: case MintOp::kShrU: case MintOp::kVectorInsert: case MintOp::kSelect: case MintOp::kCall: case MintOp::kCallInd: case MintOp::kLoad: case MintOp::kVectorLoad: break;
            default: operands.read(insn,result,[&](SsaId id,Bits bits) {
                if(id<f.values.size() && f.values[id].storage.size==16 && bits>>64 && static_cast<u64>(bits))together(id,0,4,&parts.whole);
            });
        }
    }
    parts.read|=parts.wide|parts.whole;
}
/// Which bits of each value the function uses. A 32-bit argument read through a 64-bit address computation,
/// or a register merged for a narrow write, needs only part of its register.
void Inference::demand(Context& c) {
    const auto& f=*c.f;using Bits=unsigned __int128;
    const OperandBits operands(f);
    const auto full=[&](SsaId id){return operands.full(id);};
    c.demanded.assign(f.values.size(),0);c.flows.assign(f.values.size(),0);auto& wanted=c.demanded;
    const auto need=[&](SsaId id,Bits bits){if(id>=wanted.size())return false;bits&=full(id);if((wanted[id]|bits)==wanted[id])return false;wanted[id]|=bits;return true;};
    const auto literal=[&](SsaId id,Bits* value){return operands.literal(id,value);};
    // The floating-point parameters whose bits a value holds, also when they were in the frame meanwhile.
    // `over` counts the lower bytes that something else was written to, as x86 does with a scalar.
    struct Held {u64 storage;u8 over;bool whole;u8 most;};
    const auto held=[&](SsaId root)->std::vector<Held> {
        using Step=std::tuple<SsaId,u8,bool,u8>;std::vector<Step> pending{{root,0,false,16}};std::set<Step> seen;std::vector<Held> found;
        while(!pending.empty() && seen.size()<64) {
            auto [id,over,whole,most]=pending.back();pending.pop_back();
            if(id>=f.values.size() || !seen.insert({id,over,whole,most}).second)continue;
            const auto& value=f.values[id];Bits lane=1;most=std::min(most,value.storage.size);
            if(value.def==SsaDef::kEntry && std::any_of(c.abi.slots.begin(),c.abi.slots.end(),[&,at=value.storage.offset](const auto& slot){return slot.floating && slot.kind==AbiStorageKind::kRegister && slot.offset==at;}))found.push_back({value.storage.offset,over,whole,most});
            if(value.def==SsaDef::kPhi && value.defIndex<f.phis.size())for(SsaId argument:f.phis[value.defIndex].args)pending.push_back({argument,over,whole,most});
            if(value.def!=SsaDef::kInsn || value.defIndex>=f.insns.size() || f.insns[value.defIndex].dest!=id)continue;
            const auto& insn=f.insns[value.defIndex];const SsaId a=insn.use[0],b=insn.use[1];
            if(insn.op==MintOp::kCopy || insn.op==MintOp::kTrunc || insn.op==MintOp::kZeroExt || (insn.op==MintOp::kVectorExtract && literal(b,&lane) && lane==0))pending.push_back({a,over,whole,most});
            else if(insn.op==MintOp::kAnd || insn.op==MintOp::kOr || insn.op==MintOp::kXor)for(SsaId part:{a,b})pending.push_back({part,over,whole,most});
            else if(insn.op==MintOp::kSelect && operands.looksAtFloat(insn))pending.push_back({b,over,whole,most});
            else if(insn.op==MintOp::kVectorInsert && b<f.values.size() && literal(insn.use[2],&lane) && lane==0) {
                pending.push_back({b,over,whole,most});pending.push_back({a,std::max(over,f.values[b].storage.size),whole,most});
            }
            else if(c.carried[value.defIndex]!=kNoValue)pending.push_back({c.carried[value.defIndex],over,whole || (f.arch==Arch::kAArch64 && value.storage.size==16),most});
        }
        return found;
    };
    const std::set<SsaId> reloaded(c.carried.begin(),c.carried.end());
    // The entry values a value consists of: one, or both halves of a double that came in two registers.
    const auto entries=[&](SsaId root)->std::vector<SsaId> {
        if(root>=f.values.size())return {};
        std::vector<std::pair<SsaId,Bits>> parts{{root,full(root)}};std::vector<SsaId> found;
        for(unsigned step=0;step<32 && !parts.empty();++step) {
            const SsaId id=parts.back().first;Bits bits=parts.back().second;parts.pop_back();
            if(id>=f.values.size())return {};
            bits&=full(id);if(!bits)continue;
            const auto& value=f.values[id];
            if(value.def==SsaDef::kEntry){found.push_back(id);continue;}
            if(value.def!=SsaDef::kInsn || value.defIndex>=f.insns.size() || f.insns[value.defIndex].dest!=id)return {};
            const auto& insn=f.insns[value.defIndex];const SsaId a=insn.use[0],b=insn.use[1];Bits amount=0;
            const auto lane=[&](SsaId index,unsigned bytes){return bytes && literal(index,&amount) && amount*bytes<16;};
            if(insn.op==MintOp::kCopy || insn.op==MintOp::kTrunc || insn.op==MintOp::kZeroExt)parts.push_back({a,bits});
            else if(insn.op==MintOp::kOr){parts.push_back({a,bits});parts.push_back({b,bits});}
            else if((insn.op==MintOp::kShl || insn.op==MintOp::kShrU) && literal(b,&amount) && amount<128)
                parts.push_back({a,insn.op==MintOp::kShl ? bits>>static_cast<unsigned>(amount) : bits<<static_cast<unsigned>(amount)});
            else if(insn.op==MintOp::kVectorInsert && b<f.values.size() && lane(insn.use[2],f.values[b].storage.size)) {
                const unsigned shift=static_cast<unsigned>(amount)*f.values[b].storage.size*8u;
                parts.push_back({a,bits&~(full(b)<<shift)});parts.push_back({b,bits>>shift});
            }
            else if(insn.op==MintOp::kVectorExtract && lane(b,value.storage.size))parts.push_back({a,bits<<(static_cast<unsigned>(amount)*value.storage.size*8u)});
            else return {};
        }
        return parts.empty() ? found : std::vector<SsaId>{};
    };
    // Neither is the part of a register that a narrow write left alone (`sete cl; mov eax, ecx`).
    // An instruction that extends its own register on purpose (`uxtb w0, w0`) is one.
    constexpr u64 merged=~u64{0}-1,extended=~u64{0}-2;struct Returned {SsaId id;Bits bits;u64 in;}; // `in`: the register it is left in, or one of these.
    using Visited=std::map<std::pair<SsaId,u64>,Bits>;
    const auto follow=[&](std::vector<Returned> pending,Visited* visited) {
        bool changed=false;
        while(!pending.empty()) {
            auto [id,bits,in]=pending.back();pending.pop_back();if(id>=f.values.size())continue;
            auto& seen=(*visited)[{id,in}];bits&=full(id)&~seen;if(!bits)continue;seen|=bits;c.flows[id]=1;
            const auto& value=f.values[id];Bits mask=0;
            if(value.def==SsaDef::kPhi && value.defIndex<f.phis.size()){for(SsaId argument:f.phis[value.defIndex].args)pending.push_back({argument,bits,in});continue;}
            if(value.def==SsaDef::kEntry) {
                if(in==merged ? (seen&0xff)!=0 : value.storage.offset!=in)changed|=need(id,seen);else if(in!=merged)c.back|=c.origins[id];
                continue;
            }
            if(value.def==SsaDef::kInsn && value.defIndex<f.insns.size() && f.insns[value.defIndex].dest==id) {
                const auto& insn=f.insns[value.defIndex];const SsaId a=insn.use[0],b=insn.use[1];
                if(insn.op==MintOp::kCopy){pending.push_back({a,bits,in});continue;}
                if(insn.op==MintOp::kTrunc || insn.op==MintOp::kZeroExt){pending.push_back({a,bits,in==merged ? merged : extended});continue;}
                if(insn.op==MintOp::kOr){pending.push_back({a,bits,merged});pending.push_back({b,bits,merged});continue;}
                if(in==merged && insn.op==MintOp::kAnd && literal(b,&mask)){pending.push_back({a,bits&mask,in});continue;}
            }
            changed|=need(id,bits);
        }
        return changed;
    };
    // A bit scan leaves its register alone when it finds no bit. Code relies on that only after it put a value there.
    // For the select of a scan: the old value, and the register it is left in.
    const auto scanned=[&](size_t n) {
        const auto& insn=f.insns[n];Returned kept{insn.use[1],wanted[insn.dest],~u64{0}};
        const auto here=[&](SsaId id,MintOp op){return id<f.values.size() && f.values[id].def==SsaDef::kInsn && f.values[id].defIndex<f.insns.size() &&
            f.insns[f.values[id].defIndex].op==op && f.insns[f.values[id].defIndex].address==insn.address;};
        if(!here(insn.use[0],MintOp::kEqual) || !(here(insn.use[2],MintOp::kCtz) || here(insn.use[2],MintOp::kSub)))return kept;
        while(kept.in==~u64{0} && ++n<f.insns.size() && f.insns[n].address==insn.address)
            if(const SsaId id=f.insns[n].dest;id<f.values.size() && f.values[id].storage.isRegister() && f.values[id].storage.size>1)kept.in=f.values[id].storage.offset;
        if(here(kept.id,MintOp::kTrunc)){c.flows[kept.id]=1;kept.id=f.insns[f.values[kept.id].defIndex].use[0];}
        return kept;
    };
    std::vector<Returned> returned;Visited visited,scans;
    const auto returns=[&](u32 at,SsaId id,Bits bits,u64 in){returned.push_back({id,bits,in});c.returned.push_back({id,f.insns[at].block,in});};
    for(const auto& item:f.returnValues)returns(item.first,item.second,~Bits{0},c.abi.result);
    // The other result registers: optimized code computes a value there only to return it.
    const bool packed=c.abi.convention=="aapcs32-vfp";
    const ResultKind kind=options_.returned ? options_.returned(f.entry) : ResultKind::kUnknown;
    for(u32 n=0;n<f.insns.size();++n)if(f.insns[n].op==MintOp::kReturn && !f.insns[n].dead)
        for(u64 offset:{c.abi.result,packed ? u64{arm32::kV0} : c.abi.floatingResult,c.abi.secondResult})if(offset!=~u64{0}) {
            const Reach result=reaching(c,f.insns[n].block,n,offset);
            // A register the body never names comes back as it was.
            if(!result.touched)c.back|=positionOf(c.abi,offset);
            // Scalars: x86 keeps old upper bytes, and a float leaves half of a double alone.
            if(offset==c.abi.result)continue;
            const bool real=offset!=c.abi.secondResult;
            // Next to an integer result only something else can say that a number left there has more than four bytes.
            const bool single=packed ? kind!=ResultKind::kDouble : kind==ResultKind::kFloat || integerResult(kind);
            for(SsaId id:result.all)returns(n,id,real && kind==ResultKind::kVector ? ~Bits{0} : real && single ? Bits{~u32{0}} : Bits{~u64{0}},offset);
        }
    follow(std::move(returned),&visited);
    std::set<SsaId> given; // Call inputs that hold such a parameter. The callee says how much of it is used.
    const auto targetOf=[&](const SsaInsn& call) {
        const bool direct=call.op==MintOp::kCall && call.use[0]<f.values.size() && f.values[call.use[0]].def==SsaDef::kConstant;
        return direct ? f.values[call.use[0]].storage.offset : kNoAddress;
    };
    // `lies`: the call finds the value in this register.
    const auto gives=[&](SsaId id,Address target,const std::function<bool(u64)>& lies) {
        const auto parameters=held(id);if(parameters.empty())return;
        const auto there=[&](const AbiSlotLayout& slot,bool floating){return slot.floating==floating && slot.kind==AbiStorageKind::kRegister && lies(slot.offset);};
        // An integer register took all of it: a float is moved there as a word.
        const bool whole=std::any_of(c.abi.slots.begin(),c.abi.slots.end(),[&](const auto& slot){return there(slot,false);});
        for(const auto& slot:c.abi.slots)if(there(slot,true)) {
            if(!whole)given.insert(id);
            for(const auto& from:parameters)evidence_[f.entry].handed.push_back({from.storage,target,slot.offset,from.over,from.whole,from.most});
        }
    };
    if(options_.handed)for(u32 n=0;n<f.insns.size();++n) {
        const auto& insn=f.insns[n];if(insn.dead || (insn.op!=MintOp::kCall && insn.op!=MintOp::kCallInd))continue;
        for(SsaId id:insn.callInputs)gives(id,targetOf(insn),[&](u64 offset) {
            const Reach reach=reaching(c,insn.block,n,offset);
            return std::find(reach.all.begin(),reach.all.end(),id)!=reach.all.end();
        });
    }
    if(options_.handed)for(const auto& item:c.shared)gives(item.id,targetOf(f.insns[item.call]),[&](u64 offset){return offset==item.storage;});
    // A call takes the whole of q0 to q3. The callee says what it reads of the parts that the caller of this function left,
    // also when that is so on some of the ways only.
    std::map<SsaId,Bits> written;std::map<SsaId,std::array<PartOrigin,4>> origins;
    const auto writes=[&](SsaId id,bool direct) {
        if(!packed || id>=f.values.size() || f.values[id].storage.size!=16)return;
        const auto [from,added]=origins.try_emplace(id);
        if(added)for(unsigned part=0;part<4;++part)from->second[part]=partOrigin(c,id,part);
        Bits& own=written[id];
        for(unsigned part=0;part<4;++part)if(from->second[part].other && !(direct && from->second[part].entry))own|=Bits{~u32{0}}<<(part*32);
    };
    if(packed)for(const auto& insn:f.insns)if(!insn.dead)for(SsaId id:insn.callInputs)writes(id,targetOf(insn)!=kNoAddress);
    for(const auto& item:c.shared)writes(item.id,targetOf(f.insns[item.call])!=kNoAddress);
    // The inputs a call is known to read. Arguments are scalars, whatever else the register holds.
    const auto input=[&](SsaId id){return given.count(id) ? Bits{~u32{0}} : written.count(id) ? written[id] : Bits{~u64{0}};};
    for(const auto& item:c.passed)need(item.id,item.width>=16 ? ~Bits{0} : (Bits{1}<<(item.width*8))-1);
    for(const auto& item:c.shared)need(item.id,input(item.id));
    for(size_t round=0;round<options_.maxIterations;++round) {
        bool changed=false;
        for(const auto& phi:f.phis)if(!phi.dead)for(SsaId id:phi.args)changed|=need(id,wanted[phi.dest]);
        for(size_t n=f.insns.size();n--;) {
            const auto& insn=f.insns[n];if(insn.dead)continue;if(!work())return;
            for(SsaId id:insn.callInputs)changed|=need(id,input(id));
            const Bits result=insn.dest<wanted.size() ? wanted[insn.dest] : 0;
            const SsaId a=insn.use[0],b=insn.use[1];
            switch(insn.op) {
                case MintOp::kSelect:
                    if(!result)break;
                    if(const Returned kept=scanned(n);kept.in!=~u64{0})changed|=follow({kept},&scans);else changed|=need(b,result);
                    if(!operands.looksAtFloat(insn))changed|=need(a,~Bits{0});
                    changed|=need(insn.use[2],result);break;
                case MintOp::kCall: case MintOp::kCallInd: changed|=need(a,~Bits{0});break;
                case MintOp::kLoad: case MintOp::kVectorLoad:
                    if(c.carried[n]!=kNoValue)changed|=need(c.carried[n],result);
                    changed|=need(a,~Bits{0});break;
                case MintOp::kStore: case MintOp::kVectorStore: {
                    changed|=need(a,~Bits{0});
                    // A saved register is not used until something reads it back.
                    const u32 access=n<c.memory.accessByInstruction.size() ? c.memory.accessByInstruction[n] : kNoValue;
                    const bool frame=access<c.memory.accesses.size() && c.memory.accesses[access].address.kind==MemoryBaseKind::kEntryStack;
                    const SsaId stored=operands.source(b);
                    const auto left=[&]{for(unsigned part=0;part*4<f.values[b].storage.size;++part)if(partOrigin(c,b,part).other)return false;return true;};
                    const bool entry=stored<f.values.size() && (f.values[stored].def==SsaDef::kEntry || (c.captures && packed && left()));
                    // Nothing says how much of a computed value is read back.
                    if(frame) {
                        if(!c.spills[n])break;
                        const auto parts=entries(b);
                        const bool wide=access<c.memory.accesses.size() && c.memory.accesses[access].width==16;
                        changed|=need(b,c.upper[n] ? ~Bits{0} : parts.empty() || (wide && reloaded.count(b)) ? 0xff : Bits{~u64{0}});
                        for(SsaId part:parts)c.kept|=c.origins[part];
                    }
                    else if(!(c.captures && entry))changed|=need(b,~Bits{0});
                    break;
                }
                default:
                    // It reads its address and its values also when nobody wants what was there before.
                    if(isAtomicMemory(insn.op)){for(SsaId id:insn.use)changed|=need(id,~Bits{0});break;}
                    operands.read(insn,result,[&](SsaId id,Bits bits){changed|=need(id,bits);});
            }
        }
        if(!changed)break;
    }
}
/// Whether the entry value is still there at any of its uses. It may get to a join only when a condition holds and be
/// read after the join only when it does not: the register was free on that way, and no caller passes anything in it.
bool Inference::reachesUse(Context& c,const PathConditions& conditions,const OtherUses& others,SsaId entry) {
    const auto& f=*c.f;using Facts=std::vector<PathFact>;
    // `same`: it is still the entry value, not something computed from it.
    struct Step {SsaId value;bool same;Facts facts;bool operator<(const Step& other) const {return std::tie(value,same,facts)<std::tie(other.value,other.same,other.facts);}};
    std::set<Step> seen;std::vector<Step> pending{{entry,true,{}}};
    const auto wanted=[&](SsaId id){return id<c.demanded.size() && (c.demanded[id]!=0 || c.flows[id]!=0);};
    while(!pending.empty()) {
        const Step step=std::move(pending.back());pending.pop_back();
        if(!seen.insert(step).second)continue;
        const SsaId value=step.value;const Facts& facts=step.facts;
        if(seen.size()>512 || !work())return true;
        const auto here=[&](u32 block){auto all=facts;conditions.at(block,&all);return !PathConditions::contradictory(&all);};
        if(const auto found=others.joins.find(value);found!=others.joins.end())for(const auto& [index,edge]:found->second) {
            const auto& phi=f.phis[index];if(!wanted(phi.dest))continue;
            Facts next=facts;conditions.between(f.blocks[phi.block].predecessors[edge],phi.block,&next);
            if(PathConditions::contradictory(&next))continue;
            next.erase(std::remove_if(next.begin(),next.end(),[&](const PathFact& fact){return !conditions.settledBefore(fact.condition,phi.block);}),next.end());
            pending.push_back({phi.dest,step.same,std::move(next)});
        }
        // Left alone in the register of the result, it is a leftover until a caller reads that.
        for(const auto& result:c.returned)if(result.id==value && here(result.block)) {
            if(!step.same || result.in!=f.values[entry].storage.offset)return true;
            c.back|=c.origins[entry];
        }
        for(const auto& [n,operand]:c.uses[value]) {
            const auto& insn=f.insns[n];const bool memory=insn.op==MintOp::kLoad || insn.op==MintOp::kStore || insn.op==MintOp::kVectorLoad || insn.op==MintOp::kVectorStore || isAtomicMemory(insn.op);
            if((insn.op==MintOp::kStore || insn.op==MintOp::kVectorStore) && operand==1 && !c.spills[n]) {
                const u32 access=n<c.memory.accessByInstruction.size() ? c.memory.accessByInstruction[n] : kNoValue;
                if(access<c.memory.accesses.size() && c.memory.accesses[access].address.kind==MemoryBaseKind::kEntryStack)continue;
            }
            if(memory || insn.dest>=f.values.size() || insn.op==MintOp::kCall || insn.op==MintOp::kCallInd || insn.op==MintOp::kIntrinsic) {
                if(here(insn.block))return true;
                continue;
            }
            if(!wanted(insn.dest))continue;
            Facts next=facts;
            if(insn.op==MintOp::kSelect && operand!=0){auto fact=conditions.factOf(insn.use[0]);fact.holds^=operand==2;next.push_back(fact);}
            // An ARM instruction with a condition names no old value. Everywhere else the choice reads it.
            const bool conditional=(f.arch==Arch::kArm32 || f.arch==Arch::kThumb) && insn.op==MintOp::kSelect && operand!=0;
            const bool same=step.same && (insn.op==MintOp::kCopy || conditional);
            if(!PathConditions::contradictory(&next))pending.push_back({insn.dest,same,std::move(next)});
        }
        if(const auto found=others.inputs.find(value);found!=others.inputs.end())for(u32 block:found->second)if(here(block))return true;
        if(const auto found=others.reloads.find(value);found!=others.reloads.end())for(SsaId id:found->second)if(wanted(id))pending.push_back({id,step.same,facts});
    }
    return false;
}
void Inference::unreadEntries(Context& c) {
    const auto& f=*c.f;std::unique_ptr<PathConditions> conditions;OtherUses others;
    for(SsaId id=0;id<f.values.size();++id) {
        if(f.values[id].def!=SsaDef::kEntry || !c.origins[id] || !c.demanded[id])continue;
        // Most parameters are read without any condition.
        if(!conditions) {
            conditions=std::make_unique<PathConditions>(f,c.dominance);
            for(u32 n=0;n<f.phis.size();++n)if(!f.phis[n].dead)for(u32 edge=0;edge<f.phis[n].args.size() && edge<f.blocks[f.phis[n].block].predecessors.size();++edge)others.joins[f.phis[n].args[edge]].push_back({n,edge});
            for(u32 n=0;n<f.insns.size();++n)if(!f.insns[n].dead) {
                for(SsaId input:f.insns[n].callInputs)others.inputs[input].push_back(f.insns[n].block);
                if(c.carried[n]!=kNoValue)others.reloads[c.carried[n]].push_back(f.insns[n].dest);
            }
            for(const auto& item:c.passed)others.inputs[item.id].push_back(f.insns[item.call].block);
            for(const auto& item:c.shared)others.inputs[item.id].push_back(f.insns[item.call].block);
        }
        if(reachesUse(c,*conditions,others,id))continue;
        c.unread|=c.origins[id];c.demanded[id]=0;
    }
}
/// The entry registers a push puts into an argument slot of the next call, or that the pushed value is computed from.
void Inference::pushedEntries(Context& c) {
    const auto& f=*c.f;
    // The parameters in the bits of a pushed value. What a load or a call takes is a use of its own.
    const OperandBits operands(f);using Bits=OperandBits::Bits;
    const auto behind=[&](SsaId root) {
        std::vector<std::pair<SsaId,Bits>> pending{{root,~Bits{0}}};std::map<SsaId,Bits> seen;u32 found=0;
        while(!pending.empty() && seen.size()<256) {
            auto [id,bits]=pending.back();pending.pop_back();if(id>=f.values.size())continue;
            Bits& known=seen[id];bits&=operands.full(id)&~known;if(!bits)continue;
            known|=bits;
            const auto& value=f.values[id];if(value.def==SsaDef::kEntry)found|=c.origins[id];
            if(value.def==SsaDef::kPhi && value.defIndex<f.phis.size())for(SsaId argument:f.phis[value.defIndex].args)pending.push_back({argument,bits});
            if(value.def!=SsaDef::kInsn || value.defIndex>=f.insns.size() || f.insns[value.defIndex].dest!=id)continue;
            const auto& insn=f.insns[value.defIndex];
            if(c.carried[value.defIndex]!=kNoValue)pending.push_back({c.carried[value.defIndex],bits});
            else if(insn.op!=MintOp::kLoad && insn.op!=MintOp::kVectorLoad && !isAtomicMemory(insn.op) && insn.op!=MintOp::kCall && insn.op!=MintOp::kCallInd && insn.op!=MintOp::kIntrinsic)
                operands.read(insn,bits,[&](SsaId operand,Bits read){pending.push_back({operand,read});});
        }
        return found;
    };
    for(const auto& access:c.memory.accesses) {
        if(!access.store || access.address.kind!=MemoryBaseKind::kEntryStack || access.width!=c.abi.width || c.spills[access.instruction])continue;
        const u32 positions=behind(f.insns[access.instruction].use[1]);if(!positions)continue;
        const auto& block=f.blocks[f.insns[access.instruction].block];
        for(u32 n=access.instruction+1;n<block.firstInsn+block.insnCount;++n) {
            const auto& call=f.insns[n];if(call.op==MintOp::kIntrinsic)break;
            if((call.op!=MintOp::kCall && call.op!=MintOp::kCallInd) || call.dead || call.use[0]>=f.values.size())continue;
            if(c.formatted.count(n))break;  // Its format has named the arguments.
            const bool direct=call.op==MintOp::kCall && f.values[call.use[0]].def==SsaDef::kConstant;
            // It may have been room only, which the argument is then written to.
            if(std::any_of(c.memory.accesses.begin(),c.memory.accesses.end(),[&](const auto& later){return later.store && later.instruction>access.instruction && later.instruction<n &&
                later.address.kind==MemoryBaseKind::kEntryStack && later.address.offset<access.address.offset+access.width && access.address.offset<later.address.offset+later.width;}))break;
            const auto first=std::find_if(c.abi.slots.begin(),c.abi.slots.end(),[](const auto& slot){return slot.kind!=AbiStorageKind::kRegister;});
            i64 offset=0;if(first==c.abi.slots.end() || !outgoingSlot(c,call.block,n,*first,&offset))break;
            offset=access.address.offset-offset;if(offset<0 || offset%first->width!=0)break;
            for(u32 position=0;position<c.abi.slots.size();++position)if(positions>>position&1)
                evidence_[f.entry].pushed.push_back({position,direct ? f.values[call.use[0]].storage.offset : kNoAddress,static_cast<u32>(offset/first->width)});
            break;
        }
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
    c.carried.assign(f.insns.size(),kNoValue);c.incoming.assign(f.insns.size(),0);c.spills.assign(f.insns.size(),0);c.upper.assign(f.insns.size(),false);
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
            const auto& insn=f.insns[value.defIndex];
            // A lane that was written is no longer what the caller left there.
            if(insn.op==MintOp::kVectorInsert && insn.use[1]<f.values.size() && f.values[insn.use[1]].def==SsaDef::kConstant)return nullptr;
            for(SsaId use:insn.use)if(use!=kNoValue)pending.push_back(use);
        }
        return pending.empty() ? result : nullptr;
    };
    // A push makes room for something else as often as it stores a value, and a pop gives room back.
    const auto pushes=[&](u32 at) {
        for(const int step:{-1,1})for(i64 n=i64{at}+step;n>=0 && n<static_cast<i64>(f.insns.size()) && f.insns[n].address==f.insns[at].address;n+=step)
            if(f.insns[n].dest<f.values.size() && f.values[f.insns[n].dest].storage.isRegister() && f.values[f.insns[n].dest].storage.offset==stackPointer(f.arch))return true;
        return false;
    };
    struct Saved {size_t slot;i64 offset;u32 instruction;};
    std::vector<Saved> area,vectors;std::set<u64> captured;bool listed=false;
    for(const auto& access:c.memory.accesses) {
        if(!access.store)continue;
        if(access.address.kind==MemoryBaseKind::kEntryStack)c.spills[access.instruction]=!pushes(access.instruction);
        const Varnode* saved=entryValue(f.insns[access.instruction].use[1]);if(!saved)continue;
        if(access.address.kind!=MemoryBaseKind::kEntryStack) {
            if(!c.destroyed.count(saved->offset) && saved->offset!=stackPointer(f.arch) && saved->size==c.abi.width)captured.insert(saved->offset);
            c.captures|=c.abi.convention=="aapcs32-vfp" && saved->offset>=arm32::kV0+64 && saved->offset<arm32::kV0+128; // d8 to d15 are the caller's.
            continue;
        }
        if(access.width==c.abi.width)for(size_t n=0;n<c.abi.slots.size();++n)
            if(c.abi.slots[n].kind==AbiStorageKind::kRegister && c.abi.slots[n].offset==saved->offset)area.push_back({n,access.address.offset,access.instruction});
        // The save area ends with the last register, whatever the named arguments took.
        if(vectorSave && access.width==16 && saved->offset>=vector && saved->offset<vector+8*16)
            vectors.push_back({static_cast<size_t>((saved->offset-vector)/16),access.address.offset,access.instruction});
        listed|=last && stack && saved->offset==last->offset && access.width==last->width &&
            access.address.offset+last->width==static_cast<i64>(stack->offset);
    }
    c.captures|=captured.size()>=3; // No other function stores registers its caller keeps for itself.
    if(f.arch==Arch::kAArch64)for(const auto& access:c.memory.accesses) {
        if(access.address.kind!=MemoryBaseKind::kSymbolic || access.address.base>=f.values.size())continue;
        const auto& base=f.values[access.address.base];
        prototype.indirectResult|=base.def==SsaDef::kEntry && base.storage==Varnode::reg(arm64::kXn(8),8);
    }
    const auto address=[&](SsaId id){return id<c.memory.values.size() && c.memory.values[id].kind==MemoryBaseKind::kEntryStack ? &c.memory.values[id] : nullptr;};
    std::set<i64> told;  // The addresses that are kept or that a callee can get.
    const auto keep=[&](SsaId id){if(const auto* fact=address(id))told.insert(fact->offset);};
    // An instruction without a model leaves nothing of a register, such as the frame pointer. That is no other address.
    std::vector<bool> lost(f.values.size());
    for(const auto& instruction:f.insns)if(instruction.op==MintOp::kIntrinsic)for(SsaId id:instruction.clobbers)lost[id]=true;
    for(bool changed=true;changed;) {
        changed=false;
        for(const auto& phi:f.phis)if(!phi.dead && !lost[phi.dest] && !address(phi.dest) && std::any_of(phi.args.begin(),phi.args.end(),[&](SsaId id){return lost[id];}) &&
            std::all_of(phi.args.begin(),phi.args.end(),[&](SsaId id){return lost[id] || address(id);}))changed=lost[phi.dest]=true;
    }
    // The flags of `sub rsp, 32` tell nobody the address, and neither does what is calculated only for them.
    std::vector<bool> untold(f.values.size());
    for(size_t n=f.insns.size();n--;) {
        const auto& instruction=f.insns[n];const SsaId id=instruction.dest;const auto op=instruction.op;
        if(instruction.dead || id>=f.values.size() || op==MintOp::kCall || op==MintOp::kCallInd || op==MintOp::kIntrinsic || isAtomicMemory(op))continue;
        const auto& uses=c.uses[id];
        untold[id]=f.values[id].storage.size<c.abi.width || (f.values[id].uses==uses.size() &&
            std::all_of(uses.begin(),uses.end(),[&](const auto& use){const SsaId to=f.insns[use.first].dest;return to<f.values.size() && untold[to];}));
    }
    const auto restoring=storesOfOldStack(f);
    // A callee that finds the arguments of this function where its own have to be gets them. That is no address that is kept.
    const auto handsStack=[&](u32 at) {
        const auto& call=f.insns[at];i64 offset=0;
        if(!stack || (call.op!=MintOp::kCall && call.op!=MintOp::kCallInd) || !outgoingSlot(c,call.block,at,*stack,&offset))return kNoValue;
        offset-=static_cast<i64>(stack->offset);
        if(offset<0 || offset%stack->width!=0)return kNoValue;
        const bool direct=call.op==MintOp::kCall && call.use[0]<f.values.size() && f.values[call.use[0]].def==SsaDef::kConstant;
        prototype.handedStack.push_back({direct ? f.values[call.use[0]].storage.offset : kNoAddress,static_cast<u32>(offset/stack->width)});
        const SsaId pointer=reaching(c,call.block,at,stackPointer(f.arch)).value;
        const bool given=std::any_of(c.abi.slots.begin(),c.abi.slots.end(),[&](const auto& slot){return slot.kind==AbiStorageKind::kRegister && reaching(c,call.block,at,slot.offset).value==pointer;});
        return given ? kNoValue : pointer;
    };
    for(const auto& phi:f.phis)if(!phi.dead && !lost[phi.dest] && !address(phi.dest))for(SsaId id:phi.args)keep(id);
    for(const auto& instruction:f.insns) {
        if(instruction.dead || restoring.count(static_cast<u32>(&instruction-f.insns.data())))continue;
        const bool memory=instruction.op==MintOp::kLoad || instruction.op==MintOp::kStore || instruction.op==MintOp::kVectorLoad || instruction.op==MintOp::kVectorStore;
        const bool moves=instruction.dest<f.values.size() && (address(instruction.dest) || untold[instruction.dest]);
        for(unsigned operand=0;operand<3;++operand)if(!(memory && operand==0) && !moves)keep(instruction.use[operand]);
        const SsaId handed=handsStack(static_cast<u32>(&instruction-f.insns.data()));
        for(SsaId id:instruction.callInputs)if(id!=handed)keep(id);
    }
    auto& onward=prototype.handedStack;
    std::sort(onward.begin(),onward.end(),[](const auto& a,const auto& b){return std::tie(a.target,a.word)<std::tie(b.target,b.word);});
    onward.erase(std::unique(onward.begin(),onward.end(),[](const auto& a,const auto& b){return a.target==b.target && a.word==b.word;}),onward.end());
    const auto used=[&](bool store,i64 begin,i64 end) {
        return std::any_of(c.memory.accesses.begin(),c.memory.accesses.end(),[&](const auto& access) {
            return bool(access.store)==store && !f.insns[access.instruction].dead && access.address.kind==MemoryBaseKind::kEntryStack && access.address.offset<end && begin<access.address.offset+access.width;});
    };
    // An argument that only waits in the frame is read back from there.
    const auto readBack=[&](i64 begin,i64 end){return used(false,begin,end);};
    const auto saved=[&](const std::vector<Saved>& all,size_t slot,i64 offset){return std::any_of(all.begin(),all.end(),[&](const auto& item){return item.slot==slot && item.offset==offset;});};
    const size_t lastSlot=last ? static_cast<size_t>(last-c.abi.slots.data()) : 0;
    for(const auto& item:vectors)if(last && item.slot==7 && !readBack(item.offset,item.offset+16))
        prototype.variadic|=saved(vectors,6,item.offset-16) || (f.arch==Arch::kX86_64 ? saved(area,lastSlot,item.offset-120) :
            std::any_of(area.begin(),area.end(),[&](const auto& other){return other.slot==lastSlot && !readBack(other.offset,other.offset+last->width);}));
    if(listed && (f.arch==Arch::kX86_64 || f.arch==Arch::kAArch64)) {
        const i64 end=static_cast<i64>(stack->offset),begin=end-last->width,first=end-4*last->width;const bool read=readBack(begin,end);
        // Windows for ARM64 keeps no floating-point registers. On x86-64 every function has room for its four registers
        // there, and may store them without a list of arguments.
        listed=f.arch==Arch::kAArch64 ? !read && saved(area,lastSlot-1,begin-last->width) :
            read ? told.count(begin) && told.count(end) : told.lower_bound(first)!=told.lower_bound(end) || !used(true,first,first+1);
    }
    prototype.variadic|=listed;
    if(prototype.variadic) {
        // It lies in the order of the registers, so the named arguments are the ones stored elsewhere.
        for(const auto& end:area)if(last==&c.abi.slots[end.slot])for(const auto& item:area)
            if(item.offset==end.offset-static_cast<i64>((end.slot-item.slot)*c.abi.width))c.spills[item.instruction]=0;
        for(const auto& item:vectors)c.spills[item.instruction]=0;
        return;
    }
    // An incoming address that is kept or iterated over is an aggregate or an argument list, not scalar slots.
    const auto incoming=stack ? told.lower_bound(static_cast<i64>(stack->offset)) : told.end();
    const i64 open=incoming!=told.end() ? *incoming : std::numeric_limits<i64>::max();
    // Behind the lowest of all these addresses something else can write to the frame.
    i64 shown=told.empty() ? std::numeric_limits<i64>::max() : *told.begin();
    prototype.stackKept=open!=std::numeric_limits<i64>::max();
    for(const auto& slot:c.abi.slots)if(const auto found=c.definitions.find(slot.offset);slot.kind==AbiStorageKind::kRegister && found!=c.definitions.end())
        for(const auto& definition:found->second)if(const auto* fact=address(definition.second))shown=std::min(shown,fact->offset);
    struct Written {i64 begin,end;u32 instruction;};std::vector<Written> written;
    for(const auto& access:c.memory.accesses)if(access.store && access.address.kind==MemoryBaseKind::kEntryStack) {
        const i64 begin=access.address.offset;
        written.push_back({begin,begin+access.width,access.instruction});
        c.upper[access.instruction]=access.width==16 && told.count(begin);
    }
    // A parameter can get another value later on.
    std::map<u32,std::set<u32>> behind;
    const auto precedes=[&](u32 store,u32 load) {
        const u32 from=f.insns[store].block,to=f.insns[load].block;if(from==to && store<load)return true;
        std::vector<u32> pending;if(!behind.count(from))pending.push_back(from);
        auto& reached=behind[from];
        while(!pending.empty()) {
            const auto& block=f.blocks[pending.back()];pending.pop_back();
            const auto go=[&](u32 next){if(next<f.blocks.size() && reached.insert(next).second)pending.push_back(next);};
            for(u32 next:block.successors)go(next);
            for(const auto& edge:block.exceptionSuccessors)go(edge.target);
        }
        return reached.count(to)!=0;
    };
    bool behindList=false;
    for(const auto& access:c.memory.accesses) {
        const auto& load=f.insns[access.instruction];
        behindList|=access.address.kind==MemoryBaseKind::kEntryStack && access.address.offset+access.width>open;
        if(access.store || load.dead || load.dest>=f.values.size() || !access.width || (c.uses[load.dest].empty() && !f.values[load.dest].uses))continue;
        if(access.reachingValue!=kNoValue && f.values[load.dest].storage.size==access.width &&
           f.values[access.reachingValue].storage.size==access.width)c.carried[access.instruction]=access.reachingValue;
        if(access.address.kind!=MemoryBaseKind::kEntryStack || access.address.offset>=open)continue;
        const i64 begin=access.address.offset,end=begin+access.width;
        const auto over=[&](const Written& range){return range.begin<end && begin<range.end;};
        std::vector<const Written*> earlier;
        for(const auto& range:written)if(over(range) && precedes(range.instruction,access.instruction))earlier.push_back(&range);
        if(!earlier.empty()) {
            // What a store put there is still there behind a call, and reading it back is a use, also of a part of it. A push
            // can be that store. A pop reads only what an instruction uses then.
            const bool pops=c.uses[load.dest].empty() && pushes(access.instruction),safe=end<shown;
            // Nobody else writes to sixteen bytes that hold a register, unless they are given away themselves.
            if(c.carried[access.instruction]==kNoValue && !pops && earlier.size()==1 && earlier[0]->begin==begin && earlier[0]->end==end &&
               (safe || (access.width==16 && !told.count(begin))))c.carried[access.instruction]=f.insns[earlier[0]->instruction].use[1];
            if(c.carried[access.instruction]!=kNoValue || pops)continue;
            for(const auto* store:earlier) {
                if(store->end-store->begin==16 && end>store->begin+8)c.upper[store->instruction]=true;
                for(i64 at=std::max(begin,store->begin);safe && at<std::min(end,store->end);++at)
                    if(std::none_of(earlier.begin(),earlier.end(),[&](const auto* other){return other!=store && other->begin<=at && at<other->end;})){c.spills[store->instruction]=1;break;}
            }
            continue;
        }
        if(stack && end>static_cast<i64>(stack->offset))prototype.stackWords=std::max(prototype.stackWords,static_cast<u32>((end-static_cast<i64>(stack->offset)+stack->width-1)/stack->width));
        for(size_t n=0;n<c.abi.slots.size();++n) {
            const auto& slot=c.abi.slots[n];const i64 at=static_cast<i64>(slot.offset);
            if(slot.kind==AbiStorageKind::kRegister || end<=at || begin>=at+slot.width)continue;
            const i64 used=f.byteOrder==ByteOrder::kBig ? at+slot.width-std::max(begin,at) : std::min<i64>(end,at+slot.width)-at;
            constrainSlot(c,n,scalar(static_cast<u8>(used)) ? static_cast<u8>(used) : slot.width,false,"loaded from its stack argument slot");
            if(begin==at && access.width<=slot.width)c.incoming[access.instruction]|=1u<<n;
        }
    }
    prototype.stackList=prototype.stackKept && !behindList && open==static_cast<i64>(stack->offset)+static_cast<i64>(prototype.stackWords)*stack->width;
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
    if(!evidence_[f.entry].authoritative)for(size_t slot=0;slot<c.abi.slots.size();++slot)evidence_[f.entry].parameters[slot].kept=(c.kept>>slot&1)!=0;
    for(SsaId id=0;id<f.values.size();++id) {
        const auto& value=f.values[id];if(!c.origins[id])continue;
        const bool parameter=value.def==SsaDef::kEntry || (value.def==SsaDef::kInsn && value.defIndex<f.insns.size() && c.incoming[value.defIndex]);
        if(!parameter)continue;
        const u8 width=demandedWidth(c,id);auto& prototype=evidence_[f.entry];
        if(width && width<=8)changed|=constrain(c,id,width,false,"local scalar use");
        else if(width && !prototype.authoritative)for(size_t slot=0;slot<c.abi.slots.size();++slot)
            if(c.abi.slots[slot].floating && (c.origins[id]&(1u<<slot)))prototype.parameters[slot].vector=true;
    }
    for(const auto& instruction:f.insns){if(!work())break;if(instruction.dead)continue;
        if((instruction.op==MintOp::kLoad || instruction.op==MintOp::kStore || isAtomicMemory(instruction.op)) && instruction.use[0]<c.origins.size() && !evidence_[f.entry].authoritative)
            for(size_t slot=0;slot<c.abi.slots.size();++slot)if(c.origins[instruction.use[0]]&~c.unread&(1u<<slot))
                changed|=constrainSlot(c,slot,c.abi.slots[slot].width,true,"used as memory address");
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
        for(SsaId id=0;id<f->values.size();++id)if(f->values[id].def==SsaDef::kEntry && f->values[id].storage.isRegister())c.origins[id]=positionOf(c.abi,f->values[id].storage.offset);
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
        for(const auto& unit:abiCallerSavedRegisters(f.arch,f.windowsAbi))c.destroyed.insert(unit.offset);
        const auto define=[&](u32 at,SsaId id,SsaId value){if(id<f.values.size() && value<f.values.size() && f.values[id].storage.isRegister())c.definitions[f.values[id].storage.offset].push_back({at,value});};
        for(u32 n=0;n<f.insns.size();++n) {
            // SSA drops register copies once their uses name the source, but the machine write stays: it is
            // what puts an argument into its register.
            const auto& instruction=f.insns[n];
            if(instruction.op==MintOp::kIntrinsic)c.barriers.push_back(n);
            if(instruction.op==MintOp::kIntrinsic || instruction.op==MintOp::kCall || instruction.op==MintOp::kCallInd)c.stops.push_back(n);
            for(SsaId id:instruction.clobbers)define(n,id,id);
            define(n,instruction.dest,instruction.op==MintOp::kCopy && instruction.dead ? instruction.use[0] : instruction.dest);
        }
        for(SsaId id=0;id<f.values.size();++id)if(f.values[id].def==SsaDef::kEntry && f.values[id].storage.isRegister())c.entries.emplace(f.values[id].storage.offset,id);
        entryStorage(c);
        formatCalls(c);
        sharedInputs(c);
        demand(c);
        unreadEntries(c);
        if(!evidence_[f.entry].authoritative) {
            evidence_[f.entry].passedBack=c.back;
            if(c.abi.convention=="aapcs32-vfp") {
                usedParts(c,&evidence_[f.entry]);
                if(options_.handed)handedParts(c);
            }
        }
        // Entry-origin aliases propagate only through value-preserving carriers,
        // not arbitrary arithmetic. The latter gets its own observed use.
        bool changed=true;for(size_t iteration=0;changed && iteration<options_.maxIterations;++iteration){changed=false;for(SsaId id=0;id<f.values.size();++id){if(!work())break;const auto& value=f.values[id];u32 origin=c.origins[id];if(value.def==SsaDef::kPhi && value.defIndex<f.phis.size())for(SsaId argument:f.phis[value.defIndex].args)origin|=c.origins[argument];else if(value.def==SsaDef::kInsn && value.defIndex<f.insns.size() && f.insns[value.defIndex].dest==id){const auto& instruction=f.insns[value.defIndex];origin|=c.incoming[value.defIndex];if(c.carried[value.defIndex]<c.origins.size())origin|=c.origins[c.carried[value.defIndex]];if(transparent(instruction.op) && instruction.use[0]<c.origins.size())origin|=c.origins[instruction.use[0]];else if(instruction.op==MintOp::kAdd || instruction.op==MintOp::kSub){const auto a=instruction.use[0],b=instruction.use[1];if(b<f.values.size() && f.values[b].def==SsaDef::kConstant && a<c.origins.size())origin|=c.origins[a];else if(instruction.op==MintOp::kAdd && a<f.values.size() && f.values[a].def==SsaDef::kConstant && b<c.origins.size())origin|=c.origins[b];}}if(origin!=c.origins[id]){c.origins[id]=origin;changed=true;}}if(workLimit_)break;}
        observed(c);
        if(!evidence_[f.entry].authoritative)pushedEntries(c);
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
    if(options_.returned)for(const auto& context:contexts_)if(auto& prototype=evidence_[context.first];!prototype.authoritative)prototype.returned=options_.returned(context.first);
    InterproceduralPrototypeReport report;bool changed=true;
    for(size_t iteration=0;changed && !workLimit_ && iteration<options_.maxIterations;++iteration){changed=false;
        for(auto& pair:contexts_){auto& c=pair.second;auto& prototype=evidence_[pair.first];if(prototype.authoritative)continue;
            if(prototype.returned==ResultKind::kUnknown || integerResult(prototype.returned))for(const auto& returned:c.f->returnValues){std::set<SsaId> visiting;const u8 width=definitionWidth(c,returned.second,evidence_,&visiting);visiting.clear();const bool pointer=definitionPointer(c,returned.second,evidence_,&visiting);changed|=join(&prototype.result,width,pointer,"observed return definition");}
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
