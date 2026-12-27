#include "mint/ir/memory_effects.h"

#include <algorithm>
#include <array>
#include <deque>
#include <iterator>
#include <limits>
#include <map>
#include <numeric>
#include <set>
#include "mint/analysis/abi_model.h"
#include "mint/ir/dominance.h"
#include "mint/ir/memory_model.h"
#include "mint/ir/registers.h"

namespace mint {
namespace {
using namespace memory;

// Which objects a pointer may point into. One bit per origin. Private objects are
// reachable for other code only after their address was given out ("exposed").
using Mask=u64;
constexpr Mask kBefore=1;       // Existed before entry: globals, callee-saved inputs.
constexpr Mask kLater=2;        // Read from memory or returned by a call: any foreign or exposed object.
constexpr Mask kStackInput=4;   // Handed over in the incoming stack area.
constexpr Mask kHidden=8;       // An input register no convention passes arguments in.
constexpr unsigned kFrameBit=4,kErrnoBit=5,kFirstArgument=6,kMaxArguments=11,kFirstSite=kFirstArgument+kMaxArguments;
constexpr unsigned kMaxSites=64-kFirstSite;
constexpr Mask kFrame=Mask{1}<<kFrameBit,kErrno=Mask{1}<<kErrnoBit;
constexpr Mask kArguments=((Mask{1}<<kMaxArguments)-1)<<kFirstArgument;
constexpr Mask kForeign=kBefore|kLater|kStackInput|kHidden|kArguments;
constexpr Mask kPrivate=~kForeign;
constexpr Mask kAnything=~Mask{0};
constexpr Mask argumentBit(unsigned position){return Mask{1}<<(kFirstArgument+position);}
constexpr Mask siteBit(unsigned site){return Mask{1}<<(kFirstSite+site);}
// Argument positions in effect masks; the last one stands for the rest of the stack.
constexpr unsigned kStackPosition=15;
constexpr u32 kEveryPosition=0xffff;
constexpr u8 kNoPosition=0xff;
constexpr i64 kNoReturn=-1;
constexpr i64 kOpenReturn=i64{1}<<62; // Above any number of bytes, so that a join keeps it.
// Pointers that code with an unknown body can put into memory or return.
constexpr Mask kCallerPointers=kBefore|kLater|kStackInput|kArguments;
constexpr i64 kOpenTop=i64{1}<<40;
// Distance between the two parts of a frame whose stack pointer was rounded down. Nothing
// is known about the bytes lost there, so the lower part gets offsets of its own.
constexpr i64 kRealigned=8*1024*1024; // Offsets are limited to 16 MiB either way.

constexpr i64 kHandedBytes=256;
constexpr size_t kMaxBodies=64,kMaxDepth=16,kMaxRanges=64,kMaxDefinitions=32,kMaxSlots=4096;
constexpr unsigned kStackSteps=256,kMaxChanges=8;
constexpr size_t kBodyWork=6000000,kRootWork=24000000;
constexpr size_t kKeptSolutions=8,kKeptNumbers=32,kKeptValues=200000; // Of one callee, and of all together.

// Bytes upward from a pointer with no known end.
u64 openWidth(u8 pointer){return pointer==4?0x7fffffffu:u64{1}<<62;}

struct Convention {
    u8 width=0;
    bool x86=false;
    u64 shadow=0;                    // Callee-owned bytes in front of the stack arguments.
    Varnode sp;
    std::vector<Varnode> arguments;  // Positions held in registers.
    unsigned stackArguments=0;       // x86-32: positions in words from SP at the call. Those in registers follow.
    std::vector<Varnode> results,scratch,neutral;
    std::vector<Varnode> modes;        // Of the whole thread, like the rounding mode. Calls pass nothing in them.
    std::vector<Varnode> preserved;    // What the caller finds again after a call, and the return address.
    std::vector<Varnode> halves;       // Vector registers with 8 preserved bytes; on ARM both halves are.
    u64 floatingStart=0,floatingEnd=0; // Floating-point registers as wide as a pointer.
    size_t positions() const {return stackArguments+arguments.size();}
    // The positions of a function that is declared like any other.
    size_t declared() const {return stackArguments?stackArguments:arguments.size();}
    unsigned held(size_t n) const {return stackArguments+static_cast<unsigned>(n);}
    Mask stack() const {return kStackInput|((Mask{1}<<stackArguments)-1)<<kFirstArgument;}
};
bool conventionFor(const SsaFunction& f,Convention* out) {
    if(static_cast<u8>(f.arch)>=128)return false;
    std::string name;
    if(f.arch==Arch::kX86_64&&f.windowsAbi)name="windows64";
    else if(!defaultAbiConvention(f.arch,&name).ok())return false;
    std::vector<AbiSlotLayout> slots;
    if(!abiArgumentSlots(f.arch,name,&slots).ok())return false;
    out->width=pointerWidth(f.arch);
    out->x86=f.arch==Arch::kX86_32||f.arch==Arch::kX86_64;
    out->shadow=name=="windows64"?32:0;
    out->sp=Varnode::reg(stackOffset(f.arch),out->width);
    for(const auto& slot:slots)
        if(slot.kind==AbiStorageKind::kRegister&&!slot.floating&&slot.width==out->width&&out->arguments.size()<8)
            out->arguments.push_back(Varnode::reg(slot.offset,out->width));
    // The address of an indirect result travels in its own register.
    if(f.arch==Arch::kAArch64)out->arguments.push_back(Varnode::reg(arm64::kXn(8),8));
    // Compilers hand arguments to functions of the same file in registers, and on Windows to any other.
    if(f.arch==Arch::kX86_32){out->stackArguments=8;for(const u64 name:{x86::kRcx,x86::kRdx,x86::kRax})out->arguments.push_back(Varnode::reg(name,4));}
    if(!out->positions())return false;
    for(const auto& result:abiResultRegisters(f.arch))if(result.size==out->width)out->results.push_back(result);
    if(out->results.empty())return false;
    out->scratch=abiCallerSavedRegisters(f.arch,f.windowsAbi);
    // Registers with a fixed role: their content at entry is never a hidden argument.
    if(f.arch==Arch::kAArch64)out->neutral={Varnode::reg(arm64::kXn(18),8),Varnode::reg(arm64::kXn(30),8),Varnode::reg(arm64::kTpidr,8)};
    else if(out->x86)out->neutral={Varnode::reg(x86::kFsBase,out->width),Varnode::reg(x86::kGsBase,out->width)};
    else if(f.arch==Arch::kArm32||f.arch==Arch::kThumb)out->neutral={Varnode::reg(arm32::kLr,4),Varnode::reg(arm32::kPc,4)};
    else if(f.arch==Arch::kRiscV32||f.arch==Arch::kRiscV64) {
        out->neutral={Varnode::reg(riscv::kXn(1),out->width),Varnode::reg(riscv::kXn(3),out->width),Varnode::reg(riscv::kXn(4),out->width)};
        out->modes={Varnode::reg(riscv::kFrm,8)};
        out->floatingStart=riscv::kF0;out->floatingEnd=riscv::kF0+32*8;
    }
    const auto keep=[&](u64(*name)(unsigned),std::initializer_list<unsigned> numbers){for(unsigned n:numbers)out->preserved.push_back(Varnode::reg(name(n),out->width));};
    if(f.arch==Arch::kAArch64) {
        keep(arm64::kXn,{19,20,21,22,23,24,25,26,27,28,29,30});
        for(unsigned n=8;n<16;++n)out->halves.push_back(Varnode::reg(arm64::kVn(n),16));
    } else if(out->x86) {
        keep(x86::kGpr,{3,5});
        if(out->stackArguments||out->shadow)keep(x86::kGpr,{6,7});
        if(!out->stackArguments)keep(x86::kGpr,{12,13,14,15});
        if(out->shadow)for(unsigned n=6;n<16;++n)out->preserved.push_back(Varnode::reg(x86::kXmmN(n),16));
    } else if(f.arch==Arch::kArm32||f.arch==Arch::kThumb) {
        keep(arm32::kRn,{4,5,6,7,8,9,10,11,14});
        for(unsigned n=4;n<8;++n)out->halves.push_back(Varnode::reg(arm32::kV0+n*16,16));
    } else for(unsigned n:{1,8,9,18,19,20,21,22,23,24,25,26,27}) {
        out->preserved.push_back(Varnode::reg(riscv::kXn(n),out->width));
        if(n>1)out->preserved.push_back(Varnode::reg(riscv::kF0+n*8,8));
    }
    return true;
}
bool contains(const std::vector<Varnode>& registers,const Varnode& storage) {
    return std::find(registers.begin(),registers.end(),storage)!=registers.end();
}

// Bytes a callee can write, in terms of its own inputs.
struct Range {
    enum class Root:u8{kAbsolute,kArgument,kStackInput} root=Root::kAbsolute;
    u8 argument=0,length=kNoPosition; // `length`: position of the argument with the byte count.
    u64 address=0;i64 offset=0;u64 width=0;
    bool operator<(const Range& o) const {return std::tie(root,argument,length,address,offset,width)<std::tie(o.root,o.argument,o.length,o.address,o.offset,o.width);}
    bool operator==(const Range& o) const {return !(*this<o)&&!(o<*this);}
};
struct Summary {
    MemorySummaryState state=MemorySummaryState::kUnknown;
    MemorySummaryReason reason=MemorySummaryReason::kNoBody;
    std::set<Range> writes;
    u32 whole=0;        // Arguments whose object is written at an unknown position.
    u32 captured=0;     // Arguments whose pointer can be used after the call.
    u32 reads=0;        // Argument positions the callee looks at.
    u32 named=0;        // Those among them that it reads at their own place, not through a pointer to the stack.
    bool foreign=false; // Writes memory it found through other pointers.
    bool errnoWrite=false;
    bool leaks=false;   // Stores pointers read from memory where others find them.
    bool assumed=false;
    bool framed=false;  // Writes a frame of its own. Only the convention says that no global lies there.
    bool conventional=false; // `reads` is what the convention allows, not what a body looks at.
    i64 stackTop=0;     // End of the incoming stack bytes a body looks at, from its entry stack pointer.
    i64 removed=kNoReturn; // Bytes of its stack arguments a 32-bit x86 body takes with it when it returns. kOpenReturn: nothing says how many.
    Mask stored=0;      // Pointers left in memory the caller sees, in terms of the inputs.
    u8 copiesFrom=kNoPosition,copiesTo=kNoPosition;
    enum class Result:u8{kNever,kArgument,kFresh,kMask} result=Result::kNever;
    u8 resultArgument=0;i64 resultOffset=0;
    u8 sizeArgument=kNoPosition,countArgument=kNoPosition;bool sized=false;u64 size=0;
    Mask resultMask=0;     // kMask: origins in terms of the callee's inputs.
    Mask freshContents=0;  // kFresh: pointers already stored in the object.
    std::vector<Varnode> borrowed; // kUnknown: registers of its caller the body works through all the same.
    std::shared_ptr<const MemoryContract> contract;
    // Something is there, and no argument.
    void forget(unsigned position){const u32 others=~(u32{1}<<position);reads&=others;named&=others;whole&=others;captured&=others;}
    bool operator==(const Summary& o) const {
        return std::tie(state,reason,writes,whole,captured,reads,named,foreign,errnoWrite,leaks,assumed,framed,conventional,stackTop,removed,stored,result,resultArgument,resultOffset,sized,size,resultMask,freshContents)==
            std::tie(o.state,o.reason,o.writes,o.whole,o.captured,o.reads,o.named,o.foreign,o.errnoWrite,o.leaks,o.assumed,o.framed,o.conventional,o.stackTop,o.removed,o.stored,o.result,o.resultArgument,o.resultOffset,o.sized,o.size,o.resultMask,o.freshContents);
    }
};
// A function that follows its convention but says nothing else about itself.
Summary reachable(MemorySummaryReason reason) {
    Summary s;s.state=MemorySummaryState::kReachable;s.reason=reason;s.whole=s.captured=s.reads=kEveryPosition;
    s.foreign=s.errnoWrite=s.leaks=s.assumed=s.conventional=true;s.stored=kCallerPointers;s.result=Summary::Result::kMask;s.resultMask=kLater;return s;
}
Summary contradicts(MemorySummaryReason reason){Summary s;s.reason=reason;return s;}
Summary fromContract(const std::shared_ptr<const MemoryContract>& contract,const Convention& convention) {
    const auto& c=*contract;Summary s;const u32 every=convention.stackArguments?kEveryPosition&~(((u32{1}<<convention.arguments.size())-1)<<convention.stackArguments):kEveryPosition;
    if(c.returnsTwice){s.reason=MemorySummaryReason::kUnmodeledEffect;s.contract=contract;return s;}
    s.reason=MemorySummaryReason::kNone;s.contract=contract;s.assumed=true;s.foreign=c.library;s.errnoWrite=c.setsErrno;s.removed=0;
    if(c.arguments>convention.declared())return reachable(MemorySummaryReason::kNoBody);
    s.reads=c.variadic?every:(u32{1}<<c.arguments)-1;s.named=(u32{1}<<c.arguments)-1;s.captured=c.captures&s.reads;s.conventional=c.variadic;
    // Further arguments can name objects the function fills in, as scanf and %n do.
    if(c.variadic)s.whole=every&~((u32{1}<<c.arguments)-1);
    s.copiesFrom=c.copiesFrom;s.copiesTo=c.copiesTo;s.leaks=c.library;
    s.stored=c.library||c.variadic?kCallerPointers:c.storesNew?Mask{kLater}:Mask{0};
    for(unsigned n=0;n<c.arguments;++n)if(c.stores>>n&1){s.stored|=argumentBit(n);s.captured|=u32{1}<<n;}
    for(const auto& write:c.writes) {
        if(write.extent==MemoryContract::Extent::kObject){s.whole|=u32{1}<<write.argument;continue;}
        Range range;range.root=Range::Root::kArgument;range.argument=write.argument;range.width=write.extent==MemoryContract::Extent::kFixed?write.bytes:openWidth(convention.width);
        if(write.extent==MemoryContract::Extent::kArgument)range.length=write.length;
        s.writes.insert(range);
    }
    s.state=s.foreign?MemorySummaryState::kReachable:s.writes.empty()&&!s.whole?MemorySummaryState::kClean:MemorySummaryState::kWrites;
    if(c.noReturn)return s;
    s.result=Summary::Result::kMask;
    switch(c.result) {
    case MemoryContract::Result::kUnknown:s.resultMask=kCallerPointers;break;
    case MemoryContract::Result::kScalar:s.resultMask=0;break;
    case MemoryContract::Result::kInsideArgument:s.resultMask=argumentBit(c.resultArgument);break;
    case MemoryContract::Result::kErrno:s.resultMask=kErrno;break;
    case MemoryContract::Result::kArgument:s.result=Summary::Result::kArgument;s.resultArgument=c.resultArgument;break;
    case MemoryContract::Result::kFresh:s.result=Summary::Result::kFresh;s.sizeArgument=c.sizeArgument;s.countArgument=c.countArgument;break;
    }
    return s;
}
// Least upper bound of two approximants of one recursive member.
void join(Summary* into,const Summary& next) {
    const auto rank=[](MemorySummaryState state){return state==MemorySummaryState::kReachable?2:state==MemorySummaryState::kWrites?1:0;};
    if(rank(next.state)>rank(into->state)){into->state=next.state;into->reason=next.reason;}
    into->writes.insert(next.writes.begin(),next.writes.end());
    into->whole|=next.whole;into->captured|=next.captured;into->reads|=next.reads;into->named|=next.named;into->foreign|=next.foreign;
    into->errnoWrite|=next.errnoWrite;into->leaks|=next.leaks;into->assumed|=next.assumed;into->framed|=next.framed;into->freshContents|=next.freshContents;
    into->conventional|=next.conventional;into->stackTop=std::max(into->stackTop,next.stackTop);into->stored|=next.stored;into->removed=std::max(into->removed,next.removed);
    if(next.result==Summary::Result::kNever)return;
    if(into->result==Summary::Result::kNever) {
        into->result=next.result;into->resultArgument=next.resultArgument;into->resultOffset=next.resultOffset;into->sized=next.sized;into->size=next.size;into->resultMask=next.resultMask;return;
    }
    const auto widen=[](const Summary& s) {
        return s.result==Summary::Result::kArgument?argumentBit(s.resultArgument):s.result==Summary::Result::kFresh?Mask{kLater}:s.resultMask;
    };
    if(into->result==next.result&&into->resultArgument==next.resultArgument&&into->resultOffset==next.resultOffset&&into->result!=Summary::Result::kMask) {
        if(into->sized!=next.sized||into->size!=next.size)into->sized=false,into->size=0;return;
    }
    into->resultMask=widen(*into)|widen(next);into->result=Summary::Result::kMask;into->resultArgument=0;into->resultOffset=0;into->sized=false;into->size=0;
}

// Writing a byte or a half of an x86 register reads the rest of it, but only to keep it.
bool keepsRest(const SsaFunction& f,const SsaInsn& insn) {
    if(insn.op!=MintOp::kAnd||insn.use[1]>=f.values.size())return false;
    const auto& mask=f.values[insn.use[1]];if(mask.def!=SsaDef::kConstant||mask.storage.size>8)return false;
    const u64 field=~mask.storage.offset&(mask.storage.size<8?(u64{1}<<(mask.storage.size*8))-1:~u64{0});
    return field==0xff||field==0xff00||field==0xffff;
}
// Does more than to compute a value.
bool hasEffect(const SsaInsn& insn) {
    return insn.dest==kNoValue||insn.op==MintOp::kIntrinsic||insn.op==MintOp::kCall||insn.op==MintOp::kCallInd||isAtomicMemory(insn.op);
}
// Identities beyond the SSA values: an implicit input register at a join, a
// register after a call, the first content of an incoming stack slot.
struct Node {
    enum class Kind:u8{kRegister,kMerge,kGarbage,kOpaque,kSlot} kind=Kind::kOpaque;
    u32 index=0;
    std::vector<u32> arguments;
};
struct Traced {bool known=false,assumed=false;std::vector<u32> values;};
struct CallSite {
    u32 instruction=0,block=0;
    Address target=kNoAddress,slot=kNoAddress;
    bool tail=false;
    bool irregular=false;  // A register outside the convention is read back afterwards.
    i64 removed=0;         // Bytes the code moves the stack pointer up for a callee that removes its arguments.
    StackBehindCall stackBehind=StackBehindCall::kKnown; // Whether the code shows that number.
    std::vector<u32> registers;
    SsaId result=kNoValue;
    std::vector<Traced> stack;  // x86-32 positions.
    std::vector<MemoryHandedWord> handed;
    int site=-1;
    Mask visible=0,inner=0,outgoing=0; // Pointers handed over, those found behind them, those on the stack.
    std::shared_ptr<const MemoryContract> contract;
    const Summary* effect=nullptr;
};
struct ReturnSite {
    u32 instruction=0;std::vector<u32> registers;
    bool forCallee=false; // Behind a jump to a callee that returns for this body, and nothing says how many bytes that one removes.
};
struct Write {
    MemoryAddress address;u64 width=0;Mask mask=kAnything;bool assumed=false;
    bool own=false; // Words that belong to the callee: nobody reads them after the call.
};
// A callee that is no function of this convention, or that leaves the stack pointer
// somewhere else than its caller goes on with.
bool contradicted(const CallSite& site) {
    const Summary& s=*site.effect;
    if(s.state==MemorySummaryState::kUnknown)return true;
    return s.removed==kOpenReturn?site.stackBehind==StackBehindCall::kOpen:s.removed!=kNoReturn&&s.removed!=site.removed;
}
// A callee effect in terms of its caller.
struct Applied {
    bool everything=false,foreign=false,errnoWrite=false,assumed=false,framed=false,leaks=false,copies=false,floorKnown=false;
    i64 floor=0;     // The frames of the callee lie below.
    std::vector<Write> writes;
    Mask exposes=0,visible=0,stored=0,copyFrom=0,copyTo=0;
    Mask obscured=0; // Origins of handed over integers that are not pointers as they are.
};
// What the last stores to one slot left there. States are copied and compared at every join, so
// slots and sets of definitions have numbers here: see `slots_` and `sets_`.
struct Entry {
    u32 slot=0,definitions=0;
    Mask mask=kAnything; // Objects the store can have hit.
    bool assumed=false;
    bool operator==(const Entry& o) const {return slot==o.slot&&definitions==o.definitions&&mask==o.mask&&assumed==o.assumed;}
};
struct State {
    std::vector<Entry> slots;Mask exposed=0; // In the order of the slots.
    bool operator==(const State& o) const {return exposed==o.exposed&&slots==o.slots;}
};
constexpr u32 kSet=u32{1}<<31; // Numbers of sets start here, smaller ones are a definition by itself.
struct Origin {std::vector<u32> sources;i64 offset=0;bool assumed=false;bool operator==(const Origin& o) const {return sources==o.sources&&offset==o.offset&&assumed==o.assumed;}};
struct AccessFact {u32 killed=0;Definitions definitions;bool reached=false,assumed=false;};

class Body {
public:
    Body(const SsaFunction& function,const Convention& convention,const MemoryAnalysisOptions& options)
        :f(function),c(convention),options_(options),values_(static_cast<u32>(function.values.size())),originOf_(values_,nullptr){}
    const SsaFunction& f;
    std::vector<CallSite> calls;
    std::vector<u32> callByInstruction;
    std::vector<AccessFact> facts;       // By instruction, after evaluate().
    std::vector<MemoryAddress> address;  // By value, then by node.
    std::vector<u8> assumedAddress;

    bool build(size_t* work);
    bool evaluate(unsigned rounds,size_t* work,size_t limit);
    Summary summarize() const;
    Applied apply(const CallSite& site) const;
    bool reachableBlock(u32 block) const {return dominance_.reachable(block);}
    u32 argumentValue(const CallSite& site,unsigned position) const {
        if(position>=c.stackArguments)return site.registers[position-c.stackArguments];
        return position<site.stack.size()&&site.stack[position].known&&site.stack[position].values.size()==1?*site.stack[position].values.begin():kNoValue;
    }
    // The own argument that is still there, for one that the body never looks at.
    u8 passedArgument(const CallSite& site,unsigned position) const {
        const auto at=argument(site,position).address;
        return at.kind==MemoryBaseKind::kSymbolic&&at.base>=values_&&!at.offset?argumentRoot(at.base):kNoPosition;
    }
    std::vector<MemoryAddress> argumentAddresses(const CallSite& site) const {
        std::vector<MemoryAddress> result;
        for(unsigned n=0;n<c.positions()&&n<8;++n)result.push_back(argument(site,n).address);
        return result;
    }
    bool objectSize(const CallSite& site,u64* bytes) const;
    bool locate(size_t* work,size_t limit);
    // The address in terms of values other analyses know.
    MemoryAddress published(MemoryAddress at) const {
        if(at.kind==MemoryBaseKind::kSymbolic&&at.base>=values_)return unknown();
        if(at.kind==MemoryBaseKind::kEntryStack&&at.offset<-kRealigned/2)return {MemoryBaseKind::kSymbolic,realigned_,0,at.offset-realignedFrom_+kRealigned,at.pointerWidth};
        return at;
    }
    // The value other analyses know an incoming argument by.
    u32 parameter(unsigned position) const {
        if(position>=c.stackArguments)return entry_[position-c.stackArguments]<values_?entry_[position-c.stackArguments]:kNoValue;
        for(const auto& item:representative_)if(stackInput(slotOffset_.at(item.first))==argumentBit(position))return item.second;
        return kNoValue;
    }
    u32 roundedStack() const {return realigned_;}
    bool constantArgument(const CallSite& site,u8 position,u64* value) const {
        if(position==kNoPosition)return false;
        const auto found=argument(site,position).address;
        if(found.kind!=MemoryBaseKind::kAbsolute)return false;
        *value=found.absolute;return true;
    }

private:
    const Convention& c;
    const MemoryAnalysisOptions& options_;
    const u32 values_;
    Dominance dominance_;
    std::vector<std::vector<u32>> predecessors_;
    std::vector<Varnode> tracked_;
    size_t spIndex_=0;
    std::vector<Node> nodes_;
    std::vector<ReturnSite> returns_,tails_;
    std::map<std::pair<i64,u8>,u32> slotNodes_;   // Incoming stack slot to node.
    std::vector<std::pair<Slot,u32>> markers_;     // Initial definitions of this round.
    std::map<u32,Origin> origins_;                 // Value to where its content came from,
    std::vector<const Origin*> originOf_;          // and the same by value.
    std::vector<u32> firstUser_,users_;            // Of every value and node: who names it as an operand,
    std::vector<u32> firstHeir_,heirs_;            // and whose content comes from it. Each list in order.
    std::vector<u32> effects_,loads_,changing_;    // Instructions that write, loads, and values that depend on more than operands.
    enum class Step:u8{kStore,kLoad,kAtomic,kFence,kIntrinsic,kCall};
    std::vector<std::pair<u32,Step>> steps_;       // By block: the instructions that matter to its state,
    std::vector<u32> firstStep_,alive_;            // where they start, and how many instructions the block has.
    std::vector<Mask> points_,carries_;
    std::array<Mask,64> contents_{};
    Mask exposed_=0;                               // Ever exposed, on any path.
    std::vector<std::pair<i64,std::pair<u64,u32>>> frameStores_; // Offset, width, stored value.
    // The stores to the same bytes of the frame. A function that passes its arguments on the stack has some for each call.
    struct Place {i64 offset;u64 width;u32 first,end;bool read=false,summed=false;Mask carries=0;};
    mutable std::vector<Place> places_;
    std::vector<std::pair<u32,u32>> placesOf_;     // Stored value and place, in order.
    std::set<std::pair<i64,u64>> frameLoads_;      // Offset and width.
    std::set<std::pair<i64,u64>> handedSlots_;     // Stored for one callee and for nobody else.
    std::set<std::pair<i64,u64>> saves_;           // Where registers of the caller are put aside.
    std::map<i64,Mask> frameCallWrites_;           // Upward from an offset, by callees.
    bool incomingTaken_=false;                     // Some address in the incoming stack area is more than one access.
    Mask frameLoose_=0;                            // Stored into the frame at an unknown offset.
    std::vector<State> outgoing_;
    State initial_;
    std::vector<Slot> slots_;                      // All that a state can have, in order,
    std::vector<u8> aside_;                        // and those of them where registers of the caller are put aside.
    std::vector<u32> slotOf_;                      // By instruction: what a store writes.
    std::vector<Definitions> sets_;                // Of more than one definition.
    std::map<Definitions,u32> setNumbers_;
    std::map<std::pair<u32,u32>,u32> unions_;
    std::vector<Applied> applied_;                 // By call, for the masks of this round.
    std::vector<std::vector<Traced>> traced_;      // By call: x86-32 arguments seen by the last pass.
    std::vector<u32> entry_;                       // Tracked register to its value at entry.
    std::vector<u8> observed_;
    std::vector<u8> live_;                         // Values that end up in memory, a call or a branch.
    std::map<u32,u32> representative_;             // Slot node to the load that names it.
    std::map<u32,i64> slotOffset_;
    unsigned sites_=0;
    u32 realigned_=kNoValue;i64 realignedFrom_=0;  // The rounded stack pointer and where it was.
    bool realignmentRefused_=false;

    struct Argument {MemoryAddress address;Mask points=kAnything,carries=kAnything;bool assumed=false;};
    u32 size() const {return values_+static_cast<u32>(nodes_.size());}
    u32 node(Node::Kind kind,u32 index=0){Node n;n.kind=kind;n.index=index;nodes_.push_back(std::move(n));return size()-1;}
    Mask frameMask() const {return options_.frame?kFrame:kAnything;}
    static Mask known(Mask mask){return mask?mask:kAnything;}
    static Mask spread(Mask mask,Mask exposed){return mask&kLater?mask|(exposed&kPrivate):mask;}
    // Small distances are offsets and counts, unless the image has writable memory there.
    bool addressLike(u64 value,u8 width) const {
        const i64 distance=signedBits(value,width);
        return distance>=4096||distance<=-4096||(value&&options_.globalAddress&&options_.globalAddress(value));
    }
    // Objects the memory behind a value can belong to. A constant has no other origin.
    Mask target(u32 id) const {return address[id].kind==MemoryBaseKind::kAbsolute?points_[id]:known(points_[id]);}
    // The error number is an int of its own. Code without a visible origin can hold its
    // address, but not displaced and not as something wider.
    bool mayBeErrno(const MemoryAddress& a,u64 width,Mask mask) const {
        if(mask&kErrno)return true;
        if(!(mask&kForeign&~kBefore))return false;
        return a.kind!=MemoryBaseKind::kSymbolic||(a.offset==0&&(width==0||width==4||width>=openWidth(c.width)));
    }
    bool conflict(const Slot& slot,Mask a,const Write& write,Mask exposed) const {
        Mask b=write.mask;
        if(((a&kErrno)&&mayBeErrno(write.address,write.width,b))||((b&kErrno)&&mayBeErrno(slot.address,slot.width,a)))return true;
        a=spread(a,exposed);b=spread(b,exposed);
        return (a&b&kPrivate)||((a&kForeign)&&(b&kForeign));
    }
    Mask contentsOf(Mask objects) const {
        Mask result=objects&kForeign?Mask{kLater}:Mask{0};
        for(Mask rest=objects&kPrivate;rest;rest&=rest-1)result|=contents_[static_cast<unsigned>(__builtin_ctzll(rest))];
        return result;
    }
    Mask closure(Mask mask) const {
        for(;;){const Mask next=mask|((mask&kPrivate)?contentsOf(mask&kPrivate):Mask{0});if(next==mask)return mask;mask=next;}
    }
    // The bytes of one object can hold a pointer the object itself is not.
    Mask innerClosure(Mask mask) const {return closure(contentsOf(mask&kPrivate));}
    // The value a reload brought back, or the value itself. A body that jumps into another one
    // takes its registers back first, and the other one puts them aside again.
    u32 original(u32 value) const {
        if(value>=values_)return value;
        const auto& at=address[value];return at.kind==MemoryBaseKind::kSymbolic&&!at.offset&&at.base<values_?at.base:value;
    }
    // A register put aside as the caller left it, or pushed only to align the stack.
    // That does not make it an input, and nobody looks at the copy but the epilogue.
    bool putAside(u32 value) const {value=original(value);return value<values_&&f.values[value].def==SsaDef::kEntry&&carries_[value]==kHidden;}
    // Where the incoming stack area starts: x86 has the return address in front of it.
    i64 incomingStart() const {return c.x86?c.width:0;}
    Mask incomingPointers() const {return incomingTaken_?c.stack():Mask{0};}
    Mask inside(Mask objects) const {return contentsOf(objects)|((objects&kFrame)?incomingPointers():Mask{0});}
    Mask stackInput(i64 offset) const {
        const i64 first=incomingStart();
        if(c.stackArguments&&offset>=first&&(offset-first)%4==0&&(offset-first)/4<static_cast<i64>(c.stackArguments))return argumentBit(static_cast<unsigned>((offset-first)/4));
        return kStackInput;
    }
    i64 cleanup(const SsaBlock& block,u32 call) const;
    Argument argument(const CallSite& site,unsigned position) const;
    i64 incomingTop(const CallSite& site) const;
    i64 handedRun(i64 start,Mask* pointers) const;
    Mask outgoingMask(const CallSite& site) const;
    void handOver();
    bool stackBound(u32 id,unsigned* steps,i64* bound) const;
    bool evaluateAddress(u32 id,const std::vector<u8>& resolved,MemoryAddress* fact) const;
    bool solveAddresses(size_t* work,size_t limit);
    bool realign();
    bool partsMeet() const;
    void markAssumed();
    void collectFrame();
    void collectHandedSlots();
    void collectSaves();
    bool callersOwn(u32 value) const;
    std::set<u64> tablesFromPosition() const;
    Mask frameWord(i64 offset,u8 width) const;
    std::vector<Place>::iterator placeFrom(i64 offset) const {return std::lower_bound(places_.begin(),places_.end(),offset,[](const Place& place,i64 at){return place.offset<at;});}
    Mask pointersAt(Place& place) const;
    void carriesMore(u32 id);
    void flow(u32 id,Mask* points,Mask* carries) const;
    Mask loaded(u32 address) const;
    void resultFlow(const CallSite& site,Mask* points,Mask* carries) const;
    Mask translate(const CallSite& site,Mask mask) const;
    bool solveMasks(size_t* work,size_t limit);
    bool spreadContents();
    bool solveStates(size_t* work,size_t limit);
    void incoming(u32 block,const std::vector<u8>& processed,State* state);
    void transfer(u32 block,State* state,size_t* work);
    u32 numberOf(const Slot& slot) const;
    static std::vector<Entry>::const_iterator placeOf(const State& state,u32 slot);
    const Entry* find(const State& state,const Slot& slot) const;
    u32 joined(u32 a,u32 b);
    Definitions definitionsOf(const Entry& entry) const {return entry.definitions<kSet?Definitions{entry.definitions}:sets_[entry.definitions-kSet];}
    void kill(State* state,const Write& write,u32* killed) const;
    void applyCall(State* state,const Applied& effect) const;
    bool refine();
    void bindResults();
    enum class Trace:u8{kEntry,kUnclear,kOther};
    template<typename Test> bool anyTrace(u32 id,const Varnode& storage,std::set<u32>* visited,bool many,Test test) const;
    bool changedValue(u32 id,const Varnode& storage) const;
    bool leftAlone(const CallSite& site,const Varnode& storage) const;
    std::vector<Varnode> borrowedRegisters() const;
    u8 argumentRoot(u32 base) const;
    void summarizeResult(Summary* summary) const;
    std::vector<u32> definedValues(const Definitions& definitions) const;
    std::vector<MemoryHandedWord> handedWords(const State& state,const MemoryAddress& sp) const;
    template<typename Visit> void operands(u32 id,Visit visit) const;
    const Origin* origin(u32 id) const {return id<values_?originOf_[id]:nullptr;}
    void setOrigin(u32 id,Origin origin){auto& own=origins_[id];own=std::move(origin);originOf_[id]=&own;}
    void indexUsers();
    void indexHeirs();
    void indexSteps();
    // Everybody with `id` among the operands or as the source of the content, in order.
    template<typename Visit> void usersOf(u32 id,Visit visit) const {
        const u32 *a=nullptr,*aEnd=nullptr;if(id+1<firstUser_.size()){a=users_.data()+firstUser_[id];aEnd=users_.data()+firstUser_[id+1];}
        const u32 *b=heirs_.data()+firstHeir_[id],*bEnd=heirs_.data()+firstHeir_[id+1];
        while(a!=aEnd&&b!=bEnd)visit(*a<=*b?*a++:*b++);
        while(a!=aEnd)visit(*a++);
        while(b!=bEnd)visit(*b++);
    }
};

// What the lowering of a callee with `ret n` puts behind the call: an instruction with the
// address of the call, in the next block when an exception edge ends this one. It can be
// dead: in front of a return nothing reads the stack pointer any more.
i64 Body::cleanup(const SsaBlock& block,u32 call) const {
    u32 next=call+1;
    if(next==block.firstInsn+block.insnCount) {
        if(block.successors.size()!=1)return 0;
        const auto& after=f.blocks[block.successors[0]];if(!after.insnCount)return 0;
        next=after.firstInsn;
    }
    const auto& insn=f.insns[next];const u32 bytes=insn.use[1];
    if(insn.op!=MintOp::kAdd||insn.address!=f.insns[call].address||insn.dest>=values_||bytes>=values_)return 0;
    return f.values[insn.dest].storage==c.sp&&f.values[bytes].def==SsaDef::kConstant?static_cast<i64>(f.values[bytes].storage.offset):0;
}
bool Body::build(size_t* work) {
    const u32 count=static_cast<u32>(f.blocks.size());
    predecessors_.assign(count,{});callByInstruction.assign(f.insns.size(),kNoValue);
    for(const auto& block:f.blocks) {
        for(auto next:block.successors)if(next>=count)return false;
        for(const auto& edge:block.exceptionSuccessors)if(edge.target>=count)return false;
    }
    dominance_=computeDominance(f);
    for(const auto& block:f.blocks)if(dominance_.reachable(block.id)) {
        for(auto next:block.successors)predecessors_[next].push_back(block.id);
        for(const auto& edge:block.exceptionSuccessors)predecessors_[edge.target].push_back(block.id);
        // A pad is an ordinary successor when the block ends with the call that throws and
        // the pad starts by giving the exception a value of its own. The call's clobbers
        // then stand for whatever the registers hold, whichever way it was left.
        for(const auto& edge:block.exceptionSuccessors) {
            const auto& pad=f.blocks[edge.target];
            if(!unwindsAtEnd(f,block,edge)||!pad.insnCount)return false;
            const auto& first=f.insns[pad.firstInsn];
            if(first.op!=MintOp::kUndefined||first.dest>=values_||!(f.values[first.dest].storage==c.results[0]))return false;
        }
    }
    // Argument registers, the stack pointer, then every preserved register the body writes.
    tracked_=c.arguments;spIndex_=tracked_.size();tracked_.push_back(c.sp);
    for(const auto& insn:f.insns)if(insn.dest<values_) {
        const auto& storage=f.values[insn.dest].storage;
        if(storage.isRegister()&&storage.size==c.width&&!contains(c.scratch,storage)&&!contains(c.neutral,storage)&&!contains(tracked_,storage)&&
            storage.offset!=(f.arch==Arch::kAArch64?arm64::kPc:f.arch==Arch::kArm32||f.arch==Arch::kThumb?arm32::kPc:c.x86?x86::kRip:riscv::kPc))tracked_.push_back(storage);
    }
    std::map<u64,unsigned> position;
    for(unsigned n=0;n<tracked_.size();++n)position.emplace(tracked_[n].offset,n);
    const auto exact=[&](const Varnode& storage) {
        if(!storage.isRegister())return -1;
        const auto found=position.find(storage.offset);
        return found!=position.end()&&tracked_[found->second].size==storage.size?static_cast<int>(found->second):-1;
    };
    entry_.assign(tracked_.size(),kNoValue);
    for(SsaId id=0;id<values_;++id)if(f.values[id].def==SsaDef::kEntry){const int n=exact(f.values[id].storage);if(n>=0&&entry_[n]==kNoValue)entry_[n]=id;}
    for(unsigned n=0;n<tracked_.size();++n)if(entry_[n]==kNoValue)entry_[n]=node(Node::Kind::kRegister,n);
    const u32 opaque=node(Node::Kind::kOpaque),garbage=node(Node::Kind::kGarbage);

    // Register contents along every path. A call has inputs the SSA form does not
    // name, so a join without a phi still needs an identity here.
    struct Pending{u32 node,block;unsigned index;};
    std::vector<Pending> pending;
    std::vector<std::vector<u32>> exits(count);
    for(const u32 b:dominance_.rpo) {
        const auto& block=f.blocks[b];
        *work+=tracked_.size()+block.insnCount;
        std::vector<u32> current(tracked_.size(),kNoValue);
        for(auto index:block.phis) {
            if(index>=f.phis.size())return false;
            const auto& phi=f.phis[index];if(phi.dead||phi.dest>=values_)continue;
            const int n=exact(f.values[phi.dest].storage);if(n>=0)current[n]=phi.dest;
        }
        const bool start=b==0&&predecessors_[0].empty();
        const u32 only=b!=0&&predecessors_[b].size()==1?predecessors_[b][0]:kNoValue;
        for(unsigned n=0;n<tracked_.size();++n) {
            if(current[n]!=kNoValue)continue;
            if(start)current[n]=entry_[n];
            else if(only!=kNoValue&&!exits[only].empty())current[n]=exits[only][n];
            else {current[n]=node(Node::Kind::kMerge,n);pending.push_back({current[n],b,n});}
        }
        for(u32 i=block.firstInsn;i<block.firstInsn+block.insnCount;++i) {
            const auto& insn=f.insns[i];
            const bool call=!insn.dead&&(insn.op==MintOp::kCall||insn.op==MintOp::kCallInd);
            if(call||(!insn.dead&&insn.op==MintOp::kTailCall)) {
                CallSite site;site.instruction=i;site.block=b;site.registers=current;site.tail=!call;
                if(!call&&insn.use[0]<values_&&f.values[insn.use[0]].def==SsaDef::kConstant)site.target=f.values[insn.use[0]].storage.offset;
                Address target;if(call&&directTarget(f,i,&target))site.target=target;
                if(call&&c.stackArguments){site.removed=cleanup(block,i);site.stackBehind=insn.stackBehind;}
                for(auto id:insn.clobbers)if(id<values_&&f.values[id].storage==c.results[0])site.result=id;
                if(insn.dest<values_&&f.values[insn.dest].storage==c.results[0])site.result=insn.dest;
                callByInstruction[i]=static_cast<u32>(calls.size());calls.push_back(std::move(site));
            }
            if(!insn.dead&&insn.op==MintOp::kReturn)
                returns_.push_back({i,current,!calls.empty()&&calls.back().block==b&&calls.back().stackBehind!=StackBehindCall::kKnown&&f.insns[calls.back().instruction].address==insn.address});
            if(!insn.dead&&(insn.op==MintOp::kTailCall||((insn.op==MintOp::kBranch||insn.op==MintOp::kCondBranch)&&!internalBranch(f,insn))))tails_.push_back({i,current});
            if(!insn.dead&&insn.op==MintOp::kIntrinsic)std::fill(current.begin(),current.end(),opaque);
            if(call)for(unsigned n=0;n<tracked_.size();++n)if(contains(c.scratch,tracked_[n]))current[n]=garbage;
            for(auto id:insn.clobbers)if(id<values_){const int n=exact(f.values[id].storage);if(n>=0)current[n]=id;}
            if(insn.dest>=values_||!f.values[insn.dest].storage.isRegister())continue;
            const auto& storage=f.values[insn.dest].storage;
            const int n=exact(storage);
            // A simplified copy lost its name, not the register assignment.
            if(n>=0)current[n]=insn.dead&&insn.op==MintOp::kCopy&&insn.use[0]<values_&&f.values[insn.use[0]].storage.size==storage.size?insn.use[0]:insn.dest;
            else for(unsigned k=0;k<tracked_.size();++k)
                if(storage.offset<tracked_[k].offset+tracked_[k].size&&tracked_[k].offset<storage.offset+storage.size)current[k]=opaque;
        }
        exits[b]=std::move(current);
        if(nodes_.size()>500000)return false;
    }
    for(const auto& item:pending) {
        auto& arguments=nodes_[item.node-values_].arguments;
        if(item.block==0)arguments.push_back(entry_[item.index]);
        for(auto from:predecessors_[item.block])if(!exits[from].empty())arguments.push_back(exits[from][item.index]);
    }

    std::vector<u32> queue;live_.assign(size(),0);
    const auto need=[&](u32 id){if(id<size()&&!live_[id]){live_[id]=1;queue.push_back(id);}};
    const auto spread=[&]{while(!queue.empty()){const u32 id=queue.back();queue.pop_back();operands(id,need);}};
    for(const auto& insn:f.insns)if(!insn.dead&&hasEffect(insn))for(auto use:insn.use)need(use);
    for(const auto& site:calls)for(auto id:site.registers)need(id);
    spread();const auto live=live_;
    for(const auto& item:f.returnValues)need(item.second);
    spread();
    // Values some instruction really looks at, through live phis and narrow views, for a result
    // that somebody needs. `xor eax, eax` looks at nothing. A shift by zero keeps the old flags,
    // which is a choice between two values here: it looks at them once somebody tests the result,
    // and never when the distance is a number.
    observed_.assign(values_,0);
    const auto keepsFlag=[&](const SsaInsn& insn){return insn.op==MintOp::kSelect&&insn.dest<values_&&f.values[insn.dest].storage.isRegister()&&f.values[insn.dest].storage.size==1;};
    const auto see=[&](u32 id){if(id<values_&&!observed_[id]){observed_[id]=1;queue.push_back(id);}};
    for(const auto& insn:f.insns) {
        if(insn.op==MintOp::kTrunc||keepsFlag(insn)||keepsRest(f,insn)||((insn.op==MintOp::kXor||insn.op==MintOp::kSub)&&sameBits(f,insn.use[0],insn.use[1])))continue;
        if(!insn.dead&&!hasEffect(insn)&&insn.dest<values_&&!live_[insn.dest])continue;
        if(insn.op==MintOp::kSelect&&insn.use[0]<values_&&f.values[insn.use[0]].def==SsaDef::kConstant){see(insn.use[f.values[insn.use[0]].storage.offset?1:2]);continue;}
        for(auto use:insn.use)see(use);
        for(auto input:insn.callInputs)see(input);
    }
    while(!queue.empty()) {
        const u32 id=queue.back();queue.pop_back();const auto& value=f.values[id];
        if(value.def==SsaDef::kInsn&&value.defIndex<f.insns.size()&&(f.insns[value.defIndex].op==MintOp::kTrunc||keepsFlag(f.insns[value.defIndex])))
            for(auto use:f.insns[value.defIndex].use)see(use);
        if(value.def==SsaDef::kPhi&&value.defIndex<f.phis.size()&&!f.phis[value.defIndex].dead)for(auto argument:f.phis[value.defIndex].args)see(argument);
    }
    for(auto& site:calls)for(auto id:f.insns[site.instruction].clobbers)if(id<values_&&observed_[id]) {
        const auto& storage=f.values[id].storage;
        if((storage.size==c.width||storage.size==1)&&!contains(c.results,storage)&&!contains(c.modes,storage))site.irregular=true;
    }
    live_=live;indexUsers();indexSteps();return true;
}
void Body::indexUsers() {
    const u32 total=size();firstUser_.assign(total+1,0);
    for(u32 id=0;id<total;++id)operands(id,[&](u32 n){++firstUser_[n+1];});
    for(u32 id=0;id<total;++id)firstUser_[id+1]+=firstUser_[id];
    users_.resize(firstUser_[total]);std::vector<u32> fill(firstUser_.begin(),firstUser_.end()-1);
    for(u32 id=0;id<total;++id)operands(id,[&](u32 n){users_[fill[n]++]=id;});
}
void Body::indexHeirs() {
    const u32 total=size();firstHeir_.assign(total+1,0);
    for(const auto& item:origins_)for(auto n:item.second.sources)++firstHeir_[n+1];
    for(u32 id=0;id<total;++id)firstHeir_[id+1]+=firstHeir_[id];
    heirs_.resize(firstHeir_[total]);if(origins_.empty())return;
    std::vector<u32> fill(firstHeir_.begin(),firstHeir_.end()-1);
    for(const auto& item:origins_)for(auto n:item.second.sources)heirs_[fill[n]++]=item.first;
}
void Body::indexSteps() {
    const u32 count=static_cast<u32>(f.insns.size());
    for(u32 i=0;i<count;++i) {
        const auto& insn=f.insns[i];if(insn.dead)continue;
        if(writeMemory(insn.op)||insn.op==MintOp::kAtomicStore||isAtomicRmw(insn.op)||insn.op==MintOp::kIntrinsic)effects_.push_back(i);
        if(readMemory(insn.op))loads_.push_back(i);
    }
    for(u32 id=0;id<values_;++id)if(const auto& value=f.values[id];value.def==SsaDef::kInsn&&value.defIndex<count) {
        const MintOp op=f.insns[value.defIndex].op;
        if(readMemory(op)||isAtomicMemory(op)||op==MintOp::kCall||op==MintOp::kCallInd)changing_.push_back(id);
    }
    alive_.assign(f.blocks.size(),0);
    for(const auto& block:f.blocks) {
        firstStep_.push_back(static_cast<u32>(steps_.size()));
        for(u32 i=block.firstInsn;i<block.firstInsn+block.insnCount;++i) {
            const auto& insn=f.insns[i];if(insn.dead)continue;++alive_[block.id];
            if(writeMemory(insn.op)){if(insn.use[0]<values_&&insn.use[1]<values_)steps_.push_back({i,Step::kStore});}
            else if(readMemory(insn.op)){if(insn.use[0]<values_&&insn.dest<values_)steps_.push_back({i,Step::kLoad});}
            else if(isAtomicMemory(insn.op))steps_.push_back({i,Step::kAtomic});
            else if(insn.op==MintOp::kMemoryFence)steps_.push_back({i,Step::kFence});
            else if(insn.op==MintOp::kIntrinsic)steps_.push_back({i,Step::kIntrinsic});
            else if(callByInstruction[i]!=kNoValue)steps_.push_back({i,Step::kCall});
        }
    }
    firstStep_.push_back(static_cast<u32>(steps_.size()));
}

// What the text of the body names. A reload or a result can stand for something else as well: see `heirs_`.
template<typename Visit> void Body::operands(u32 id,Visit visit) const {
    if(id>=values_){for(auto n:nodes_[id-values_].arguments)visit(n);return;}
    const auto& value=f.values[id];
    if(value.def==SsaDef::kInsn&&value.defIndex<f.insns.size()) {
        const auto& insn=f.insns[value.defIndex];if(insn.dest==id)for(auto use:insn.use)if(use<values_)visit(use);
    } else if(value.def==SsaDef::kPhi&&value.defIndex<f.phis.size())for(auto argument:f.phis[value.defIndex].args)if(argument<values_)visit(argument);
}
// The same step as `memory::evaluate`, with what the model knows beyond the text of the function.
bool Body::evaluateAddress(u32 id,const std::vector<u8>& resolved,MemoryAddress* fact) const {
    const auto is=[&](const MemoryAddress& at){*fact=at;return true;};
    const auto meet=[&](const std::vector<u32>& ids) {
        bool any=false;
        for(auto n:ids){if(!resolved[n])continue;if(!any){*fact=address[n];any=true;}else if(!same(*fact,address[n]))return is(unknown());}
        return any;
    };
    if(id>=values_) {
        const auto& n=nodes_[id-values_];
        switch(n.kind) {
        case Node::Kind::kRegister:
            if(n.index==spIndex_)return is({MemoryBaseKind::kEntryStack,kNoValue,0,0,c.width});
            return is({MemoryBaseKind::kSymbolic,id,0,0,c.width});
        case Node::Kind::kSlot: {
            // Every load of an untouched incoming slot reads the same value; the first one names it.
            const auto found=representative_.find(id);
            return is({MemoryBaseKind::kSymbolic,found==representative_.end()?id:found->second,0,0,c.width});
        }
        case Node::Kind::kMerge:return meet(n.arguments);
        case Node::Kind::kGarbage:case Node::Kind::kOpaque:break;
        }
        return is(unknown());
    }
    if(id==realigned_) {
        const u32 from=f.insns[f.values[id].defIndex].use[0];if(!resolved[from])return false;
        auto at=address[from];
        if(at.kind==MemoryBaseKind::kEntryStack&&at.offset==realignedFrom_){at.offset-=kRealigned;return is(at);}
    }
    if(const auto* own=origin(id);own&&f.values[id].storage.size==c.width) {
        if(!meet(own->sources))return false;
        return displace(fact,own->offset)||is({MemoryBaseKind::kSymbolic,id,0,0,c.width});
    }
    return memory::evaluate(f,id,address,resolved,fact);
}
bool Body::solveAddresses(size_t* work,size_t limit) {
    const u32 total=size();address.assign(total,{});indexHeirs();
    // Nobody waits twice, so the queue goes round in as many places as there are values.
    std::vector<u8> resolved(total,0),queued(total,1),changes(total,0);std::vector<u32> queue(total);
    std::iota(queue.begin(),queue.end(),0);
    for(u32 first=0,waiting=total;waiting;) {
        if(++*work>limit)return false;
        const u32 id=queue[first];first=first+1==total?0:first+1;--waiting;queued[id]=0;MemoryAddress next;
        if(changes[id]>kMaxChanges||!evaluateAddress(id,resolved,&next)||(resolved[id]&&same(next,address[id])))continue;
        // Most values change once. Behind a result that takes its own name later it can be more,
        // and a value that does not come to rest has no known address.
        if(++changes[id]>kMaxChanges)next=origin(id)&&f.values[id].storage.size==c.width?MemoryAddress{MemoryBaseKind::kSymbolic,id,0,0,c.width}:unknown();
        address[id]=next;resolved[id]=1;
        usersOf(id,[&](u32 user){if(!queued[user]){const u32 end=first+waiting;queue[end<total?end:end-total]=user;++waiting;queued[user]=1;}});
    }
    return true;
}
// Names the frame behind `and sp, sp, #-16`, the first one if there are more. True when the
// addresses have to be solved again.
bool Body::realign() {
    if(realignmentRefused_||realigned_!=kNoValue)return false;
    for(const auto& insn:f.insns) {
        if(insn.op!=MintOp::kAnd||insn.dead||insn.dest>=values_||insn.use[0]>=values_||insn.use[1]>=values_||f.values[insn.dest].storage.size!=c.width)continue;
        const auto& from=address[insn.use[0]];const auto& mask=f.values[insn.use[1]];
        if(from.kind!=MemoryBaseKind::kEntryStack||mask.def!=SsaDef::kConstant)continue;
        const i64 bytes=-signedBits(mask.storage.offset,c.width);
        if(bytes<=1||bytes>65536||(bytes&(bytes-1)))continue;
        const bool pointer=f.values[insn.dest].storage==c.sp||std::any_of(f.insns.begin(),f.insns.end(),[&](const SsaInsn& next){return next.op==MintOp::kCopy&&next.use[0]==insn.dest&&next.dest<values_&&f.values[next.dest].storage==c.sp;});
        if(!pointer)continue;
        realigned_=insn.dest;realignedFrom_=from.offset;return true;
    }
    return false;
}
// The distance between the two parts of such a frame is not known. That does not matter
// as long as the lower part ends below the upper one even when no byte was lost.
bool Body::partsMeet() const {
    if(realigned_==kNoValue)return false;
    i64 lowest=kRealigned,end=-kRealigned;
    const auto see=[&](const MemoryAddress& at,u64 width) {
        if(at.kind!=MemoryBaseKind::kEntryStack)return;
        if(at.offset>=-kRealigned/2)lowest=std::min(lowest,at.offset);
        else if(width<openWidth(c.width))end=std::max(end,at.offset+kRealigned+static_cast<i64>(width));
    };
    for(const auto& insn:f.insns) {
        if(insn.dead||!(readMemory(insn.op)||writeMemory(insn.op)||isAtomicMemory(insn.op))||insn.use[0]>=values_)continue;
        const u32 value=readMemory(insn.op)?insn.dest:insn.use[1];see(address[insn.use[0]],value<values_?f.values[value].storage.size:16);
    }
    for(const auto& effect:applied_)for(const auto& write:effect.writes)see(write.address,write.width);
    return end>lowest;
}
void Body::markAssumed() {
    assumedAddress.assign(size(),0);
    std::vector<u32> queue;
    const auto assume=[&](u32 id) {
        if(assumedAddress[id]||!address[id].exact()||(address[id].kind==MemoryBaseKind::kSymbolic&&address[id].base==id))return;
        assumedAddress[id]=1;queue.push_back(id);
    };
    for(const auto& item:origins_)if(item.second.assumed)assume(item.first);
    while(!queue.empty()){const u32 id=queue.back();queue.pop_back();usersOf(id,assume);}
}
void Body::collectFrame() {
    frameStores_.clear();frameLoads_.clear();
    const auto incoming=[&](u32 id){return id<address.size()&&address[id].kind==MemoryBaseKind::kEntryStack&&address[id].offset>=incomingStart();};
    const auto lost=[&](u32 into){return into>=address.size()||address[into].kind!=MemoryBaseKind::kEntryStack;};
    bool taken=!options_.frame;
    for(const auto& insn:f.insns) {
        if(insn.dead)continue;
        const bool read=readMemory(insn.op),write=writeMemory(insn.op);
        if(insn.use[0]<values_&&address[insn.use[0]].kind==MemoryBaseKind::kEntryStack) {
            const i64 offset=address[insn.use[0]].offset;
            if(read&&insn.dest<values_)frameLoads_.insert({offset,f.values[insn.dest].storage.size});
            if(write&&insn.use[1]<values_)frameStores_.push_back({offset,{f.values[insn.use[1]].storage.size,insn.use[1]}});
        }
        for(unsigned n=0;n<3;++n)if(incoming(insn.use[n])&&!(n==0&&(read||write))&&lost(insn.dest))taken=true;
    }
    for(const auto& phi:f.phis)if(!phi.dead&&lost(phi.dest))for(auto id:phi.args)taken|=incoming(id);
    for(u32 n=0;n<nodes_.size();++n)if(nodes_[n].kind==Node::Kind::kMerge&&nodes_[n].index!=spIndex_&&lost(values_+n))for(auto id:nodes_[n].arguments)taken|=incoming(id);
    for(const auto& site:calls)for(size_t n=0;n<c.arguments.size();++n)if(!c.stackArguments||!site.effect||site.effect->reads>>c.held(n)&1)taken|=incoming(site.registers[n]);
    incomingTaken_=taken;
    std::sort(frameStores_.begin(),frameStores_.end());
    places_.clear();placesOf_.clear();
    for(u32 n=0;n<frameStores_.size();++n) {
        const auto& [offset,store]=frameStores_[n];
        if(places_.empty()||places_.back().offset!=offset||places_.back().width!=store.first)places_.push_back({offset,store.first,n,n,frameLoads_.count({offset,store.first})!=0});
        places_.back().end=n+1;placesOf_.push_back({store.second,static_cast<u32>(places_.size()-1)});
    }
    std::sort(placesOf_.begin(),placesOf_.end());
    collectHandedSlots();collectSaves();
}
// True for what the caller has in a register and finds there again: a preserved register, the
// preserved part of a vector register, or the return address.
bool Body::callersOwn(u32 value) const {
    const auto input=[&](u32 id){return id<values_&&f.values[id].def==SsaDef::kEntry;};
    const auto made=[&](u32 id,MintOp op)->const SsaInsn* {
        if(id>=values_||f.values[id].def!=SsaDef::kInsn||f.values[id].defIndex>=f.insns.size())return nullptr;
        const auto& insn=f.insns[f.values[id].defIndex];return insn.op==op&&insn.dest==id?&insn:nullptr;
    };
    value=original(value);
    if(input(value))return contains(c.preserved,f.values[value].storage);
    const auto* half=made(value,MintOp::kTrunc);if(!half||f.values[value].storage.size!=8)return false;
    const auto* upper=f.arch==Arch::kAArch64?nullptr:made(half->use[0],MintOp::kShrU);
    const u32 whole=upper?upper->use[0]:half->use[0];
    return input(whole)&&contains(c.halves,f.values[whole].storage);
}
// The address of the tables in position-independent code. 32-bit x86 has no operand relative to the
// instruction. The code takes the address behind a call of five bytes, adds a distance and keeps the sum. The
// program has no object for it.
std::set<u64> Body::tablesFromPosition() const {
    std::set<u64> tables;std::set<u32> behind;
    if(f.arch!=Arch::kX86_32)return tables;
    for(const auto& call:f.insns)if(call.op==MintOp::kStore||call.op==MintOp::kCopy)for(auto id:call.use)
        if(id<values_&&f.values[id].def==SsaDef::kConstant&&f.values[id].storage.offset==call.address+5)behind.insert(id);
    for(const auto& insn:f.insns)
        if(!insn.dead&&insn.op==MintOp::kAdd&&insn.dest<values_&&address[insn.dest].kind==MemoryBaseKind::kAbsolute&&(behind.count(insn.use[0])||behind.count(insn.use[1])))
            tables.insert(address[insn.dest].absolute);
    return tables;
}
// Where the body puts registers of its caller aside, and the address of its tables. The compiler owns these slots. They are
// part of no object of the program, so a pointer into the frame does not reach them. A copy
// of the registers that somebody else is shown, as in an interception stub, is an object: the
// address of such a slot is given away, or that of argument registers right below it.
void Body::collectSaves() {
    saves_.clear();if(!options_.saves)return;
    const std::set<u64> tables=tablesFromPosition();
    const auto kept=[&](u32 value){return callersOwn(value)||(value<values_&&address[value].kind==MemoryBaseKind::kAbsolute&&tables.count(address[value].absolute)!=0);};
    const auto overlapping=[&](i64 start,i64 end,const auto& visit) {
        for(auto it=saves_.lower_bound({start-16,0});it!=saves_.end()&&it->first<end;)it=it->first+static_cast<i64>(it->second)>start?visit(it):std::next(it);
    };
    const auto drop=[&](i64 start,u64 width){overlapping(start,start+static_cast<i64>(width),[&](auto it){return it->first==start&&it->second==width?std::next(it):saves_.erase(it);});};
    for(const auto& store:frameStores_)if(store.first+static_cast<i64>(store.second.first)<=(c.shadow?incomingStart()+static_cast<i64>(c.shadow):0)&&kept(store.second.second))saves_.insert({store.first,store.second.first});
    // Whoever returns with a stack pointer that moved by an unknown amount installs the registers
    // of another frame, and does so through the slots it keeps its own in.
    for(const auto* sites:{&returns_,&tails_})for(const auto& site:*sites)
        if(dominance_.reachable(f.insns[site.instruction].block)&&address[site.registers[spIndex_]].kind!=MemoryBaseKind::kEntryStack)saves_.clear();
    if(saves_.empty())return;
    for(const auto& store:frameStores_)if(!kept(store.second.second))overlapping(store.first,store.first+static_cast<i64>(store.second.first),[&](auto it){return saves_.erase(it);});else drop(store.first,store.second.first);
    for(const auto& load:frameLoads_)drop(load.first,load.second);
    // Addresses in the frame that somebody else gets to see.
    std::set<i64> shown;
    const auto show=[&](u32 id){if(id<address.size()&&address[id].kind==MemoryBaseKind::kEntryStack)shown.insert(address[id].offset);};
    const auto lost=[&](u32 into){return into>=address.size()||address[into].kind!=MemoryBaseKind::kEntryStack;};
    for(const auto& insn:f.insns) {
        if(insn.dead||!lost(insn.dest))continue;
        // Flags nobody looks at show nothing, and neither does a comparison.
        if(!hasEffect(insn)&&(!live_[insn.dest]||f.values[insn.dest].storage.size==1))continue;
        for(unsigned n=readMemory(insn.op)||writeMemory(insn.op);n<3;++n)show(insn.use[n]);
    }
    for(const auto& phi:f.phis)if(!phi.dead&&phi.dest<values_&&live_[phi.dest]&&lost(phi.dest))for(auto id:phi.args)show(id);
    for(u32 n=0;n<nodes_.size();++n)if(nodes_[n].kind==Node::Kind::kMerge&&live_[values_+n]&&lost(values_+n))for(auto id:nodes_[n].arguments)show(id);
    for(const auto& site:calls)for(size_t n=0;n<c.arguments.size();++n)if(!site.effect||site.effect->reads>>c.held(n)&1)show(site.registers[n]);
    for(const i64 from:shown) {
        i64 end=from;bool copy=false;
        for(auto store=std::lower_bound(frameStores_.begin(),frameStores_.end(),std::make_pair(from-16,std::make_pair(u64{0},u32{0})));store!=frameStores_.end()&&store->first<=end+2*c.width;++store) {
            const i64 stop=store->first+static_cast<i64>(store->second.first);const u32 value=store->second.second;
            if(stop<=from)continue;
            const auto found=saves_.find({store->first,store->second.first});
            copy|=found!=saves_.end()?store->first<=from:!c.stackArguments&&f.values[value].def==SsaDef::kEntry&&contains(c.arguments,f.values[value].storage);
            if(found!=saves_.end()){if(!copy)break;saves_.erase(found);}
            end=std::max(end,stop);
        }
    }
}
// Arguments on the stack and the home space of Windows lie in the frame, but they belong to
// the callee: a pointer there is not one that somebody with an address in the frame finds.
void Body::collectHandedSlots() {
    handedSlots_.clear();
    std::vector<std::pair<i64,i64>> areas;
    for(const auto& site:calls) {
        const auto& sp=address[site.registers[spIndex_]];
        if(!site.effect||sp.kind!=MemoryBaseKind::kEntryStack||!dominance_.reachable(site.block))continue;
        const Summary& s=*site.effect;i64 bytes=static_cast<i64>(c.shadow);
        if(s.contract&&c.stackArguments)bytes=4*static_cast<i64>(s.contract->arguments);
        else if(!s.conventional&&s.stackTop<kOpenTop) {
            bytes=std::max(bytes,s.stackTop-incomingStart());
            for(unsigned n=0;n<c.stackArguments;++n)if(s.reads>>n&1)bytes=std::max(bytes,4*static_cast<i64>(n+1));
        }
        if(bytes>0)areas.push_back({sp.offset,sp.offset+bytes});
    }
    for(const auto& place:places_) {
        const i64 start=place.offset,end=start+static_cast<i64>(place.width);
        if(std::none_of(areas.begin(),areas.end(),[&](const auto& area){return area.first<=start&&end<=area.second;}))continue;
        bool read=false;
        for(auto load=frameLoads_.lower_bound({start-16,0});load!=frameLoads_.end()&&load->first<end;++load)read|=load->first+static_cast<i64>(load->second)>start;
        if(!read)handedSlots_.insert({start,place.width});
    }
}
// Pointers that the stores to a place put there.
Mask Body::pointersAt(Place& place) const {
    if(!place.summed) {
        place.summed=true;place.carries=0;
        for(u32 n=place.first;n<place.end;++n)if(!putAside(frameStores_[n].second.second))place.carries|=carries_[frameStores_[n].second.second];
    }
    return place.carries;
}
// To be called when `carries_[id]` has grown.
void Body::carriesMore(u32 id) {
    // What a register held on entry decides which stores put it aside.
    if(id<values_&&f.values[id].def==SsaDef::kEntry)for(auto& place:places_)place.summed=false;
    else for(auto at=std::lower_bound(placesOf_.begin(),placesOf_.end(),std::make_pair(id,u32{0}));at!=placesOf_.end()&&at->first==id;++at)
        if(!putAside(id))places_[at->second].carries|=carries_[id];
}
// Pointers that can lie in one word of the own frame, whichever store put them there.
Mask Body::frameWord(i64 offset,u8 width) const {
    Mask result=frameLoose_|((exposed_&kFrame)?Mask{kLater}:Mask{0});
    for(auto place=placeFrom(offset-16);place!=places_.end()&&place->offset<offset+width;++place)
        if(place->offset+static_cast<i64>(place->width)>offset)result|=pointersAt(*place);
    for(const auto& write:frameCallWrites_){if(write.first>=offset+width)break;result|=write.second;}
    if(offset+width>incomingStart())result|=offset>=incomingStart()?stackInput(offset):kStackInput|kArguments;
    return result;
}
Body::Argument Body::argument(const CallSite& site,unsigned position) const {
    if(position>=c.stackArguments){const u32 id=site.registers[position-c.stackArguments];return {address[id],points_[id],carries_[id],assumedAddress[id]!=0};}
    Argument result;
    if(position<site.stack.size()&&site.stack[position].known) {
        const auto& traced=site.stack[position];bool first=true;
        result.points=result.carries=0;result.assumed=traced.assumed;
        for(auto id:traced.values) {
            if(!(site.effect->named>>position&1)&&putAside(id))continue; // A slot above the arguments, not one of them.
            result.points|=points_[id];result.carries|=carries_[id];result.assumed|=assumedAddress[id]!=0;
            if(first){result.address=address[id];first=false;}else if(!same(result.address,address[id]))result.address=unknown();
        }
        return result;
    }
    const auto& sp=address[site.registers[spIndex_]];
    if(sp.kind==MemoryBaseKind::kEntryStack)result.points=result.carries=options_.frame?frameWord(sp.offset+4*static_cast<i64>(position),4):kAnything;
    return result;
}
// How far a callee looks into the incoming stack area of this function; 0 for not at all.
i64 Body::incomingTop(const CallSite& site) const {
    const Summary& s=*site.effect;const auto& sp=address[site.registers[spIndex_]];
    if(!s.conventional&&s.stackTop<=0)return 0;
    if(sp.kind!=MemoryBaseKind::kEntryStack)return kOpenTop;
    // Without a frame of its own this function hands its stack arguments on.
    if((s.conventional||s.stackTop>=kOpenTop)&&sp.offset+static_cast<i64>(c.shadow)>=0)return kOpenTop;
    const i64 top=s.stackTop>=kOpenTop?0:sp.offset+s.stackTop-incomingStart();
    return top>incomingStart()?top:0;
}
// Arguments on the stack are the run of words right above the stack pointer; locals start
// after a gap. Returns the end of the run.
i64 Body::handedRun(i64 start,Mask* pointers) const {
    i64 end=start,gap=c.width;
    for(auto place=placeFrom(start);place!=places_.end()&&place->offset<end+gap;++place) {
        *pointers|=pointersAt(*place);
        end=std::max(end,place->offset+static_cast<i64>(place->width));gap=2*c.width;
    }
    return end+gap;
}
// Pointers a callee can find in its incoming stack area.
Mask Body::outgoingMask(const CallSite& site) const {
    const Summary& s=*site.effect;const auto& sp=address[site.registers[spIndex_]];
    if(!s.conventional&&s.stackTop<=0)return 0;
    const Mask beyond=c.stack();
    Mask result=frameLoose_|(incomingTop(site)>0?beyond:Mask{0});
    if(sp.kind!=MemoryBaseKind::kEntryStack)return result|contents_[kFrameBit];
    // A body shows which bytes it looks at.
    if(s.stackTop>=kOpenTop)result|=contents_[kFrameBit];
    else if(s.stackTop>0) {
        const i64 top=sp.offset+s.stackTop-incomingStart();
        for(auto& place:places_)if(place.offset<top&&place.offset+static_cast<i64>(place.width)>sp.offset)result|=pointersAt(place);
        for(const auto& write:frameCallWrites_)if(write.first<top)result|=write.second;
    }
    if(!s.conventional)return result;
    // Without one, pointers this function never reads back itself count as well. Arguments a
    // contract names have positions of their own.
    const i64 start=sp.offset+static_cast<i64>(c.shadow)+(c.stackArguments&&s.contract?4*static_cast<i64>(s.contract->arguments):0);
    for(auto place=placeFrom(start);place!=places_.end();++place)if(!place->read)result|=pointersAt(*place);
    const i64 end=handedRun(start,&result);
    for(const auto& write:frameCallWrites_)if(write.first<end)result|=write.second;
    return result;
}
bool Body::stackBound(u32 id,unsigned* steps,i64* bound) const {
    if(address[id].kind==MemoryBaseKind::kEntryStack){*bound=address[id].offset;return true;}
    if(++*steps>kStackSteps)return false;
    const auto highest=[&](const std::vector<u32>& ids) {
        bool first=true;
        for(auto n:ids){i64 next;if(n==id)continue;if(!stackBound(n,steps,&next))return false;*bound=first?next:std::max(*bound,next);first=false;}
        return !first;
    };
    if(id>=values_)return nodes_[id-values_].kind==Node::Kind::kMerge&&highest(nodes_[id-values_].arguments);
    const auto& value=f.values[id];
    if(value.def==SsaDef::kPhi&&value.defIndex<f.phis.size())return highest(f.phis[value.defIndex].args);
    if(value.def!=SsaDef::kInsn||value.defIndex>=f.insns.size())return false;
    const auto& insn=f.insns[value.defIndex];
    if(insn.dest!=id||insn.use[0]>=values_)return false;
    // Alignment and dynamic allocation only move the stack pointer down.
    if(insn.op==MintOp::kCopy||insn.op==MintOp::kAnd||insn.op==MintOp::kSub)return stackBound(insn.use[0],steps,bound);
    return false;
}
// What every callee is shown, for the masks as they are now.
void Body::handOver() {
    for(auto& site:calls) {
        const u32 reads=site.effect->reads;
        site.outgoing=outgoingMask(site);site.visible=reads>>kStackPosition&1?site.outgoing:Mask{0};
        for(unsigned n=0;n<c.positions();++n)if(reads>>n&1)site.visible|=argument(site,n).carries;
        site.inner=innerClosure(site.visible);
    }
}
Applied Body::apply(const CallSite& site) const {
    Applied a;const Summary& s=*site.effect;
    const u32 stack=site.registers[spIndex_];
    unsigned steps=0;a.floorKnown=stackBound(stack,&steps,&a.floor);
    // Windows gives a callee the words right above as well. A body shows whether it writes them.
    if(s.contract||s.conventional)a.floor+=static_cast<i64>(c.shadow);
    if(contradicted(site)||site.irregular){a.everything=true;return a;}
    a.assumed=s.assumed||site.stackBehind!=StackBehindCall::kKnown;a.framed=s.framed||c.x86;a.foreign=s.foreign;a.errnoWrite=s.errnoWrite;a.leaks=s.leaks;a.stored=translate(site,s.stored);
    const u32 captured=options_.captures?s.captured:s.reads;
    const auto use=[&](unsigned position,Mask points,Mask carries) {
        a.visible|=carries;a.obscured|=carries&~points;
        if(captured>>position&1)a.exposes|=carries;
        // An integer is the index of the access; its pointer is another argument. Only code
        // at a fixed low address keeps the address of a global in half a register.
        const Mask objects=points?points:carries&(kPrivate|kBefore);
        if((s.whole>>position&1)&&objects)a.writes.push_back({{},0,objects,false});
    };
    for(unsigned n=0;n<c.positions();++n)if(s.reads>>n&1){const auto value=argument(site,n);use(n,value.points,value.carries);}
    if(s.reads>>kStackPosition&1)use(kStackPosition,site.outgoing,site.outgoing);
    const auto objects=[](const Argument& value){return value.address.kind==MemoryBaseKind::kAbsolute?value.points:known(value.points);};
    if(s.copiesFrom!=kNoPosition){a.copies=true;a.copyFrom=objects(argument(site,s.copiesFrom));a.copyTo=objects(argument(site,s.copiesTo));}
    for(const auto& range:s.writes) {
        u64 width=range.width;
        if(range.length!=kNoPosition) {
            const auto length=argument(site,range.length).address;
            if(length.kind==MemoryBaseKind::kAbsolute){if(!length.absolute)continue;width=std::min(length.absolute,width);}
        }
        Write write;write.width=width;
        if(range.root==Range::Root::kAbsolute){write.address={MemoryBaseKind::kAbsolute,kNoValue,range.address,0,c.width};write.mask=addressLike(range.address,c.width)?kBefore:Mask{0};}
        else if(range.root==Range::Root::kArgument) {
            const auto value=argument(site,range.argument);write.address=value.address;write.mask=objects(value);write.assumed=value.assumed;
            if(!displace(&write.address,range.offset))write.address=unknown(),write.width=0;
        } else {
            write.address=address[stack];write.mask=frameMask();write.assumed=assumedAddress[stack]!=0;
            if(write.address.kind!=MemoryBaseKind::kEntryStack||!displace(&write.address,range.offset-incomingStart()))write.address=unknown(),write.width=0;
        }
        a.writes.push_back(write);
    }
    // Arguments on the stack belong to the callee, and so does that space on Windows.
    if(s.contract&&(c.stackArguments||c.shadow)) {
        Write own;own.own=true;own.address=address[stack];own.mask=frameMask();own.width=c.shadow?c.shadow:4*static_cast<u64>(s.contract->arguments);
        if(own.address.kind!=MemoryBaseKind::kEntryStack)own.address=unknown(),own.width=0;
        else if(s.contract->variadic) {
            Mask ignored=0;const i64 start=own.address.offset;
            own.width=std::max(own.width,static_cast<u64>(handedRun(start+static_cast<i64>(c.shadow),&ignored)-start));
        }
        if(own.width||!own.address.exact())a.writes.push_back(own);
    }
    // Without an identity of its own the new object hands on every pointer inside it.
    if(s.result==Summary::Result::kFresh&&(site.site<0||!options_.allocations))a.exposes|=translate(site,s.freshContents);
    return a;
}

Mask Body::loaded(u32 from) const {
    const auto& at=address[from];
    if(at.kind==MemoryBaseKind::kEntryStack&&options_.frame)return contents_[kFrameBit]|(at.offset<incomingStart()?Mask{0}:stackInput(at.offset));
    return inside(target(from));
}
// Which objects a value can point into (`points`) and which pointers it could be
// put together from (`carries`). An index has origins but is not the pointer.
void Body::flow(u32 id,Mask* points,Mask* carries) const {
    const auto both=[&](Mask mask){*points=*carries=mask;};
    const auto& fact=address[id];
    if(fact.kind==MemoryBaseKind::kAbsolute)return both(addressLike(fact.absolute,id<values_?f.values[id].storage.size:c.width)?kBefore:Mask{0});
    if(fact.kind==MemoryBaseKind::kEntryStack)return both(frameMask());
    if(id>=values_) {
        const auto& n=nodes_[id-values_];
        switch(n.kind) {
        case Node::Kind::kRegister:return both(n.index<c.arguments.size()?argumentBit(c.held(n.index)):kHidden);
        case Node::Kind::kMerge:*points=*carries=0;for(auto argument:n.arguments){*points|=points_[argument];*carries|=carries_[argument];}return;
        case Node::Kind::kGarbage:return both(kLater);
        case Node::Kind::kSlot:return both(stackInput(slotOffset_.at(id)));
        case Node::Kind::kOpaque:return both(kAnything);
        }
        return both(kAnything);
    }
    if(const auto* own=origin(id)) {
        *points=*carries=0;for(auto source:own->sources){*points|=points_[source];*carries|=carries_[source];}
        return;
    }
    const auto& value=f.values[id];const auto& storage=value.storage;
    if(value.def==SsaDef::kConstant)return both(addressLike(storage.offset,8)?kBefore:Mask{0}); // Wider than an address.
    if(value.def==SsaDef::kEntry) {
        if(!storage.isRegister())return both(kAnything);
        for(unsigned n=0;n<c.arguments.size();++n)if(storage==c.arguments[n])return both(argumentBit(c.held(n)));
        if(storage.size!=c.width||(storage.offset>=c.floatingStart&&storage.offset<c.floatingEnd))return both(storage.size==1?Mask{0}:kBefore);
        return both(contains(c.neutral,storage)||contains(c.modes,storage)?kBefore:kHidden);
    }
    if(value.def==SsaDef::kPhi) {
        if(value.defIndex>=f.phis.size())return both(kAnything);
        *points=*carries=0;
        for(auto argument:f.phis[value.defIndex].args){if(argument>=values_)return both(kAnything);*points|=points_[argument];*carries|=carries_[argument];}
        return;
    }
    if(value.defIndex>=f.insns.size())return both(kAnything);
    const auto& insn=f.insns[value.defIndex];
    if(insn.op==MintOp::kCall||insn.op==MintOp::kCallInd) {
        const auto index=callByInstruction[value.defIndex];
        if(index>=calls.size()||!calls[index].effect)return both(kAnything);
        const auto& site=calls[index];
        if(site.irregular||site.effect->state==MemorySummaryState::kUnknown)return both(kAnything);
        if(id==site.result)return resultFlow(site,points,carries);
        if(c.results.size()>1&&storage==c.results[1])return both(kLater|site.visible|site.inner);
        return both(kLater);
    }
    if(insn.op==MintOp::kIntrinsic||insn.dest!=id)return both(kAnything);
    // Among them the exception object at the start of a landing pad.
    if(insn.op==MintOp::kUndefined)return both(storage.size==c.width?kLater:Mask{0});
    if(readMemory(insn.op)||insn.op==MintOp::kAtomicLoad||isAtomicRmw(insn.op)) {
        const Mask mask=insn.use[0]<values_?loaded(insn.use[0]):kAnything;
        *carries=mask;*points=storage.size<c.width?Mask{0}:mask;return;
    }
    Mask p[3]={0,0,0},v[3]={0,0,0};
    for(unsigned n=0;n<3;++n)if(insn.use[n]<values_){p[n]=points_[insn.use[n]];v[n]=carries_[insn.use[n]];}
    const Mask all=v[0]|v[1]|v[2];const bool narrow=storage.size<c.width;
    const auto small=[&](unsigned n){return insn.use[n]<values_&&f.values[insn.use[n]].def==SsaDef::kConstant&&f.values[insn.use[n]].storage.offset<4096;};
    switch(insn.op) {
    case MintOp::kCopy:*points=p[0];*carries=v[0];return;
    case MintOp::kSelect:*points=p[1]|p[2];*carries=v[1]|v[2];return;
    case MintOp::kAdd:*points=narrow?Mask{0}:p[0]|p[1];*carries=all;return;
    case MintOp::kSub:*points=narrow?Mask{0}:p[0];*carries=all;return;
    case MintOp::kAnd:
        *points=narrow||small(0)||small(1)?Mask{0}:p[0]|p[1];*carries=all;
        if(keepsRest(f,insn)){*points&=~kHidden;*carries&=~kHidden;}
        return;
    case MintOp::kShl:case MintOp::kNot:case MintOp::kNeg:*points=0;*carries=all;return;
    // Neither is reading a part of a register a sign of an input: a pointer is used whole.
    case MintOp::kTrunc:*points=narrow?Mask{0}:all;*carries=narrow?all&~kHidden:all;return;
    case MintOp::kZeroExt:case MintOp::kSignExt:
        *points=insn.use[0]<values_&&f.values[insn.use[0]].storage.size<c.width?Mask{0}:p[0];*carries=v[0];return;
    case MintOp::kMul:case MintOp::kMulHiU:case MintOp::kMulHiS:case MintOp::kDivU:case MintOp::kDivS:case MintOp::kRemU:case MintOp::kRemS:
    case MintOp::kDivWideU:case MintOp::kDivWideS:case MintOp::kRemWideU:case MintOp::kRemWideS:
    case MintOp::kEqual:case MintOp::kNotEqual:case MintOp::kLessU:case MintOp::kLessS:case MintOp::kLessEqU:case MintOp::kLessEqS:
    case MintOp::kCarryAdd:case MintOp::kBorrowSub:case MintOp::kOverflowAdd:case MintOp::kOverflowSub:
    case MintOp::kPopCount:case MintOp::kClz:case MintOp::kCtz:
    case MintOp::kFloatAdd:case MintOp::kFloatSub:case MintOp::kFloatMul:case MintOp::kFloatDiv:case MintOp::kFloatSqrt:case MintOp::kFloatFma:
    case MintOp::kFloatCmp:case MintOp::kFloatEqual:case MintOp::kFloatLess:case MintOp::kFloatUnordered:
        return both(0);
    case MintOp::kFloatRound:case MintOp::kIntToFloat:case MintOp::kIntToFloatU:case MintOp::kFloatToInt:case MintOp::kFloatToIntU:case MintOp::kFloatConvert: {
        // A register of the x87 holds every number of 64 bits, so `fild` and `fistp` copy eight bytes of any kind.
        const u8 from=insn.use[0]<values_?f.values[insn.use[0]].storage.size:u8(0);
        if(storage.size!=x86::kStSize&&from!=x86::kStSize)return both(0);
        *carries=v[0];*points=narrow?Mask{0}:v[0];return;
    }
    default:
        // Everything else can rebuild a pointer from its parts: or, right shifts, lanes.
        *carries=all;*points=narrow?Mask{0}:all;return;
    }
}
// Origins of the first result register, in terms of this function.
void Body::resultFlow(const CallSite& site,Mask* points,Mask* carries) const {
    const Summary& s=*site.effect;
    if(s.result==Summary::Result::kNever){*points=*carries=0;return;}
    if(s.result==Summary::Result::kArgument){const auto value=argument(site,s.resultArgument);*points=value.points;*carries=value.carries;return;}
    if(s.result==Summary::Result::kFresh){*points=*carries=options_.allocations&&site.site>=0?siteBit(static_cast<unsigned>(site.site)):Mask{kLater};return;}
    *points=*carries=translate(site,s.resultMask);
}
// A callee mask in terms of the caller.
Mask Body::translate(const CallSite& site,Mask mask) const {
    if(mask&kHidden)return kAnything;
    Mask result=mask&(kBefore|kErrno);
    for(unsigned n=0;n<c.positions();++n)if(mask&argumentBit(n))result|=argument(site,n).carries;
    if(mask&kStackInput)result|=site.outgoing;
    // What the callee read from memory can come from any object it was shown.
    if(mask&kLater)result|=kLater|site.inner;
    if(mask&kPrivate&~kErrno)result|=kLater;
    return result;
}

// Pointers stored in private objects, and the objects whose address is ever given out.
bool Body::spreadContents() {
    Mask exposed=exposed_,loose=frameLoose_;auto contents=contents_;auto callWrites=frameCallWrites_;
    const auto keep=[&](Mask objects,Mask pointers){for(Mask rest=objects&kPrivate;rest;rest&=rest-1)contents[static_cast<unsigned>(__builtin_ctzll(rest))]|=pointers;};
    const auto intoFrame=[&](const MemoryAddress& to,Mask pointers) {
        if(!pointers)return;
        if(to.kind==MemoryBaseKind::kEntryStack)callWrites[to.offset]|=pointers;else loose|=pointers;
    };
    const auto store=[&](u32 to,u32 value) {
        if(to>=values_||value>=values_)return;
        const Mask objects=target(to),pointers=carries_[value];
        const bool own=address[to].kind==MemoryBaseKind::kEntryStack;
        if(own&&(putAside(value)||handedSlots_.count({address[to].offset,f.values[value].storage.size})))return;
        keep(objects,pointers);
        if((objects&kFrame)&&!own)loose|=pointers;
        if((objects&kForeign)||(objects&exposed&kPrivate))exposed|=pointers;
    };
    for(const u32 i:effects_) {
        const auto& insn=f.insns[i];
        if(insn.op==MintOp::kIntrinsic){exposed=loose=kAnything;contents.fill(kAnything);continue;}
        store(insn.use[0],insn.use[1]);if(isAtomicRmw(insn.op))store(insn.use[0],insn.use[2]);
    }
    for(const auto& site:calls) {
        if(!dominance_.reachable(site.block))continue;
        const auto effect=apply(site);
        if(effect.everything){exposed=loose=kAnything;contents.fill(kAnything);continue;}
        exposed|=closure(effect.exposes);
        if(effect.leaks) {
            exposed|=site.inner;
            // What lies inside an object of the caller is for the caller to know.
            if((effect.visible|site.inner)&kForeign&~kBefore)exposed|=kLater;
        }
        if(effect.copies) {
            const Mask moved=inside(effect.copyFrom);
            keep(effect.copyTo,moved);
            if(effect.copyTo&kFrame)loose|=moved;
            if((effect.copyTo&kForeign)||(effect.copyTo&exposed&kPrivate))exposed|=moved;
        }
        for(const auto& write:effect.writes)if(!write.own){keep(write.mask,effect.stored);if(write.mask&kFrame)intoFrame(write.address,effect.stored);}
        if(effect.foreign){const Mask reach=(exposed|site.inner|closure(effect.obscured))&kPrivate;keep(reach,effect.stored);if(reach&kFrame)loose|=effect.stored;}
        if(site.site>=0&&site.effect->result==Summary::Result::kFresh)contents[kFirstSite+static_cast<unsigned>(site.site)]|=translate(site,site.effect->freshContents);
    }
    for(;;) {
        Mask next=exposed;
        for(Mask rest=exposed&kPrivate;rest;rest&=rest-1){auto& inner=contents[static_cast<unsigned>(__builtin_ctzll(rest))];inner|=kLater;next|=inner;}
        if(next==exposed)break;exposed=next;
    }
    const bool changed=exposed!=exposed_||loose!=frameLoose_||contents!=contents_||callWrites!=frameCallWrites_;
    exposed_=exposed;frameLoose_=loose;contents_=contents;frameCallWrites_=std::move(callWrites);
    return changed;
}
bool Body::solveMasks(size_t* work,size_t limit) {
    const u32 total=size();
    points_.assign(total,0);carries_.assign(total,0);contents_.fill(0);exposed_=0;frameLoose_=0;frameCallWrites_.clear();
    for(auto& place:places_)place.summed=false;
    // Values that a pass has to look at: all of them once, then those with an operand that has grown.
    std::vector<u64> stale(total/64+1,~u64{0});stale.back()=(u64{1}<<total%64)-1;
    const auto look=[&](u32 id){stale[id/64]|=u64{1}<<id%64;};
    for(unsigned pass=0;;++pass) {
        if(pass>=64) {
            // No fixed point within the bound: every pointer can reach everything.
            std::fill(points_.begin(),points_.end(),kAnything);std::fill(carries_.begin(),carries_.end(),kAnything);
            contents_.fill(kAnything);exposed_=frameLoose_=kAnything;
            for(auto& place:places_)place.summed=false;
            break;
        }
        *work+=size()/4+calls.size()*(1+places_.size()/8);if(*work>limit)return false;
        bool changed=false;handOver();
        if(pass)for(const u32 id:changing_)look(id);
        for(u32 word=0;word<stale.size();++word)for(u64 left=~u64{0};const u64 bits=stale[word]&left;) {
            // One pass goes up: a user in front of the value waits for the next one.
            const unsigned bit=static_cast<unsigned>(__builtin_ctzll(bits));const u32 id=word*64+bit;
            left=~u64{1}<<bit;stale[word]&=~(u64{1}<<bit);
            Mask points=0,carries=0;flow(id,&points,&carries);
            points|=points_[id];carries|=carries_[id]|points;
            if(points==points_[id]&&carries==carries_[id])continue;
            points_[id]=points;carries_[id]=carries;changed=true;carriesMore(id);usersOf(id,look);
        }
        if(!(spreadContents()||changed))break;
    }
    handOver();applied_.clear();for(const auto& site:calls)applied_.push_back(apply(site));
    return true;
}
u32 Body::numberOf(const Slot& slot) const {
    const auto found=std::lower_bound(slots_.begin(),slots_.end(),slot);
    return found==slots_.end()||slot<*found?kNoValue:static_cast<u32>(found-slots_.begin());
}
std::vector<Entry>::const_iterator Body::placeOf(const State& state,u32 slot) {
    return std::lower_bound(state.slots.begin(),state.slots.end(),slot,[](const Entry& entry,u32 number){return entry.slot<number;});
}
const Entry* Body::find(const State& state,const Slot& slot) const {
    const u32 number=numberOf(slot);if(number==kNoValue)return nullptr;
    const auto found=placeOf(state,number);return found!=state.slots.end()&&found->slot==number?&*found:nullptr;
}
// Definitions on both ways to a join, or kNoValue when there are too many.
u32 Body::joined(u32 a,u32 b) {
    if(a>b)std::swap(a,b);
    const auto [known,added]=unions_.try_emplace({a,b},kNoValue);if(!added)return known->second;
    const Definitions one{a},other{b};const auto& first=a<kSet?one:sets_[a-kSet];const auto& second=b<kSet?other:sets_[b-kSet];
    Definitions merged;merged.reserve(first.size()+second.size());
    std::set_union(first.begin(),first.end(),second.begin(),second.end(),std::back_inserter(merged));
    if(merged.size()>kMaxDefinitions)return kNoValue;
    const auto [number,fresh]=setNumbers_.try_emplace(merged,kSet+static_cast<u32>(sets_.size()));
    if(fresh)sets_.push_back(std::move(merged));
    return known->second=number->second;
}
void Body::kill(State* state,const Write& write,u32* killed) const {
    auto kept=state->slots.begin();
    for(auto& entry:state->slots) {
        const auto& slot=slots_[entry.slot];
        if(memoryMayAlias(slot.address,slot.width,write.address,write.width)) {
            const bool related=write.width&&slot.address.kind==write.address.kind&&slot.address.base==write.address.base;
            // No object of the program lies where registers are put aside.
            const bool spared=aside_[entry.slot]?!related||write.width>=openWidth(c.width):!related&&!conflict(slot,entry.mask,write,state->exposed);
            if(!spared){if(killed)++*killed;continue;}
            entry.assumed=true;
        } else entry.assumed|=write.assumed;
        *kept++=entry;
    }
    state->slots.erase(kept,state->slots.end());
}
void Body::applyCall(State* state,const Applied& effect) const {
    if(effect.everything){state->slots.clear();state->exposed=kAnything;return;}
    state->exposed|=closure(effect.exposes);
    const Mask inner=innerClosure(effect.visible)|closure(effect.obscured);
    if(effect.leaks)state->exposed|=innerClosure(effect.visible);
    if(effect.copies&&((effect.copyTo&kForeign)||(effect.copyTo&state->exposed&kPrivate)))state->exposed|=closure(inside(effect.copyFrom));
    for(const auto& write:effect.writes)kill(state,write,nullptr);
    auto kept=state->slots.begin();
    for(auto& entry:state->slots) {
        const auto& slot=slots_[entry.slot];const bool aside=aside_[entry.slot]!=0,stack=slot.address.kind==MemoryBaseKind::kEntryStack;
        if(stack&&(!effect.floorKnown||slot.address.offset<effect.floor))continue;
        if(effect.errnoWrite&&!aside&&mayBeErrno(slot.address,slot.width,entry.mask))continue;
        if(effect.foreign) {
            const Mask objects=spread(entry.mask,state->exposed);
            if(!aside&&((objects&kForeign)||(objects&(state->exposed|inner|kErrno)&kPrivate)))continue;
            entry.assumed=true;
        }
        entry.assumed|=effect.assumed||(effect.framed&&!stack);
        *kept++=entry;
    }
    state->slots.erase(kept,state->slots.end());
}
void Body::incoming(u32 block,const std::vector<u8>& processed,State* state) {
    bool first=true;state->slots.clear();state->exposed=0;
    if(block==0){*state=initial_;first=false;}
    for(auto from:predecessors_[block]) {
        if(!processed[from])continue;
        const auto& other=outgoing_[from];
        if(first){*state=other;first=false;continue;}
        state->exposed|=other.exposed;
        auto kept=state->slots.begin();auto there=other.slots.begin();
        for(auto& entry:state->slots) {
            while(there!=other.slots.end()&&there->slot<entry.slot)++there;
            if(there==other.slots.end())break;
            if(there->slot!=entry.slot)continue;
            if(entry.definitions!=there->definitions&&(entry.definitions=joined(entry.definitions,there->definitions))==kNoValue)continue;
            entry.mask|=there->mask;entry.assumed|=there->assumed;*kept++=entry;
        }
        state->slots.erase(kept,state->slots.end());
    }
}
// Leaves in `facts` and in the calls what the block sees. The last time it does so for good.
void Body::transfer(u32 block,State* state,size_t* work) {
    const auto expose=[&](Mask objects,Mask pointers) {
        const Mask reach=spread(objects,state->exposed);
        if((reach&kForeign)||(reach&state->exposed&kPrivate))state->exposed|=closure(pointers);
    };
    // Another thread may have written whatever it can reach before the ordering point.
    const auto synchronize=[&] {
        auto kept=state->slots.begin();
        for(auto& entry:state->slots) {
            const Mask objects=spread(entry.mask,state->exposed);
            if(!aside_[entry.slot]&&((objects&kForeign)||(objects&state->exposed&kPrivate)))continue;
            entry.assumed=true;*kept++=entry;
        }
        state->slots.erase(kept,state->slots.end());
    };
    *work+=alive_[block];
    for(u32 step=firstStep_[block];step<firstStep_[block+1];++step) {
        const u32 i=steps_[step].first;const auto& insn=f.insns[i];const u32 to=insn.use[0];
        switch(steps_[step].second) {
        case Step::kStore: {
            *work+=state->slots.size()/4;
            const u8 width=f.values[insn.use[1]].storage.size;
            const Write write{address[to],width,target(to),assumedAddress[to]!=0};
            u32 killed=0;kill(state,write,&killed);
            if(const u32 slot=slotOf_[i];slot!=kNoValue) {
                const auto at=state->slots.begin()+(placeOf(*state,slot)-state->slots.cbegin());const Entry entry{slot,i,write.mask,write.assumed};
                if(at!=state->slots.end()&&at->slot==slot)*at=entry;else state->slots.insert(at,entry);
            }
            if(write.address.kind!=MemoryBaseKind::kEntryStack||!handedSlots_.count({write.address.offset,width}))expose(write.mask,carries_[insn.use[1]]);
            facts[i].killed=killed;
            if(state->slots.size()>kMaxSlots)state->slots.clear();
            break;
        }
        case Step::kLoad: {
            const Entry* found=address[to].exact()?find(*state,{address[to],f.values[insn.dest].storage.size}):nullptr;
            auto& fact=facts[i];fact.reached=found!=nullptr;fact.definitions.clear();fact.assumed=found&&(found->assumed||assumedAddress[to]);
            if(found)fact.definitions=definitionsOf(*found);
            break;
        }
        case Step::kAtomic:
            synchronize();
            if(to>=values_||insn.op==MintOp::kAtomicLoad)break;
            kill(state,{address[to],insn.use[1]<values_?f.values[insn.use[1]].storage.size:u64{0},target(to),assumedAddress[to]!=0},nullptr);
            for(unsigned n=1;n<3;++n)if(insn.use[n]<values_)expose(target(to),carries_[insn.use[n]]);
            break;
        case Step::kFence:synchronize();break;
        case Step::kIntrinsic:state->slots.clear();state->exposed=kAnything;break;
        case Step::kCall: {
            const auto index=callByInstruction[i];auto& site=calls[index];
            const auto& sp=address[site.registers[spIndex_]];site.handed=handedWords(*state,sp);
            if(c.stackArguments) {
                traced_[index].assign(c.stackArguments,{});
                if(sp.kind==MemoryBaseKind::kEntryStack)for(unsigned n=0;n<c.stackArguments;++n) {
                    auto slot=sp;slot.offset+=4*static_cast<i64>(n);
                    const auto* found=find(*state,{slot,4});if(!found)continue;
                    auto& traced=traced_[index][n];traced.known=true;traced.assumed=found->assumed;traced.values=definedValues(definitionsOf(*found));
                }
            }
            *work+=state->slots.size()*(1+applied_[index].writes.size())/4;
            applyCall(state,applied_[index]);
            break;
        }
        }
    }
}
std::vector<MemoryHandedWord> Body::handedWords(const State& state,const MemoryAddress& sp) const {
    std::vector<MemoryHandedWord> words;if(!sp.exact()||state.slots.empty())return words;
    const u32 first=static_cast<u32>(std::lower_bound(slots_.begin(),slots_.end(),Slot{sp,0})-slots_.begin());
    for(auto it=placeOf(state,first);it!=state.slots.end();++it) {
        const auto& slot=slots_[it->slot];MemoryAddress base=slot.address;const i64 offset=base.offset-sp.offset;base.offset=sp.offset;
        if(!same(base,sp)||offset>=kHandedBytes)break;
        const auto values=definedValues(definitionsOf(*it));
        if(!values.empty()&&std::all_of(values.begin(),values.end(),[&](u32 value){return value<values_;}))words.push_back({offset,slot.width,values});
    }
    return words;
}
std::vector<u32> Body::definedValues(const Definitions& definitions) const {
    std::vector<u32> result;const u32 first=static_cast<u32>(f.insns.size());
    for(auto definition:definitions)result.push_back(definition<first?f.insns[definition].use[1]:markers_[definition-first].second);
    std::sort(result.begin(),result.end());result.erase(std::unique(result.begin(),result.end()),result.end());
    return result;
}
bool Body::solveStates(size_t* work,size_t limit) {
    const size_t count=f.blocks.size();
    outgoing_.assign(count,{});facts.assign(f.insns.size(),{});initial_={};markers_.clear();traced_.assign(calls.size(),{});
    std::set<Slot> marked;
    const auto mark=[&](const MemoryAddress& at,u8 width) {
        if(at.kind!=MemoryBaseKind::kEntryStack||at.offset<incomingStart()||markers_.size()>=256||!marked.insert({at,width}).second)return;
        const auto key=std::make_pair(at.offset,width);auto found=slotNodes_.find(key);
        if(found==slotNodes_.end()){const u32 id=node(Node::Kind::kSlot);slotOffset_[id]=at.offset;found=slotNodes_.emplace(key,id).first;}
        markers_.push_back({{at,width},found->second});
    };
    for(const u32 i:loads_)if(const auto& insn=f.insns[i];insn.use[0]<values_&&insn.dest<values_)mark(address[insn.use[0]],f.values[insn.dest].storage.size);
    // A jump to another function leaves the arguments on the stack where they are.
    for(const auto& site:calls)if(auto at=address[site.registers[spIndex_]];c.stackArguments&&at.offset>=incomingStart())for(unsigned n=0;n<c.stackArguments;++n,at.offset+=4)mark(at,4);
    slots_.assign(marked.begin(),marked.end());slotOf_.assign(f.insns.size(),kNoValue);
    const auto written=[&](u32 i){const auto& insn=f.insns[i];return Slot{address[insn.use[0]],f.values[insn.use[1]].storage.size};};
    const auto names=[&](const auto& step){return step.second==Step::kStore&&address[f.insns[step.first].use[0]].exact();};
    for(const auto& step:steps_)if(names(step))slots_.push_back(written(step.first));
    std::sort(slots_.begin(),slots_.end());
    slots_.erase(std::unique(slots_.begin(),slots_.end(),[](const Slot& a,const Slot& b){return !(a<b)&&!(b<a);}),slots_.end());
    for(const auto& step:steps_)if(names(step))slotOf_[step.first]=numberOf(written(step.first));
    aside_.clear();for(const auto& slot:slots_)aside_.push_back(slot.address.kind==MemoryBaseKind::kEntryStack&&saves_.count({slot.address.offset,slot.width}));
    sets_.clear();setNumbers_.clear();unions_.clear();
    for(u32 n=0;n<markers_.size();++n)initial_.slots.push_back({numberOf(markers_[n].first),static_cast<u32>(f.insns.size())+n,frameMask(),false});
    std::sort(initial_.slots.begin(),initial_.slots.end(),[](const Entry& a,const Entry& b){return a.slot<b.slot;});
    std::vector<u8> processed(count,0);std::vector<size_t> last(count,0);size_t entries=0;State state;
    std::set<u32> queue{0};
    while(!queue.empty()) {
        const u32 block=dominance_.rpo[*queue.begin()];queue.erase(queue.begin());
        incoming(block,processed,&state);*work+=state.slots.size();
        const size_t start=*work;transfer(block,&state,work);last[block]=*work-start;
        if(*work>limit)return false;
        if(processed[block]&&state==outgoing_[block])continue;
        entries+=state.slots.size();entries-=outgoing_[block].slots.size();if(entries>1000000)return false;
        processed[block]=1;std::swap(outgoing_[block],state);
        for(auto next:f.blocks[block].successors)queue.insert(dominance_.rpoIndex[next]);
        for(const auto& edge:f.blocks[block].exceptionSuccessors)queue.insert(dominance_.rpoIndex[edge.target]);
    }
    // The last time in a block was with everything that reaches it. It counts twice.
    *work=std::accumulate(last.begin(),last.end(),*work);
    outgoing_.clear();
    return true;
}
// Feeds what a round proved back into the next one: a reloaded pointer has the
// address of the value stored, an x86-32 argument the address of the value pushed.
bool Body::refine() {
    bool changed=false;
    for(const u32 i:loads_) {
        if(!facts[i].reached)continue;
        Origin next;next.sources=definedValues(facts[i].definitions);next.assumed=facts[i].assumed;
        const u32 id=f.insns[i].dest;const auto* known=origin(id);
        if(!((known?*known:Origin{})==next)){setOrigin(id,std::move(next));changed=true;}else if(!known)setOrigin(id,std::move(next));
    }
    for(size_t n=0;n<calls.size();++n)for(size_t position=0;position<traced_[n].size();++position) {
        auto& stack=calls[n].stack;if(stack.empty())stack.resize(traced_[n].size());
        const auto& next=traced_[n][position];if(!next.known)continue;
        auto& traced=stack[position];
        if(traced.known&&traced.values==next.values&&traced.assumed==next.assumed)continue;
        traced=next;changed=true;
    }
    // What a callee returns can be the argument plus a distance. Only a load has what lies there.
    representative_.clear();
    for(const auto& item:origins_)if(item.second.sources.size()==1&&item.second.sources[0]>=values_&&item.first<values_&&slotOffset_.count(item.second.sources[0])&&f.insns[f.values[item.first].defIndex].op==MintOp::kLoad)
        representative_.emplace(item.second.sources[0],item.first);
    return changed;
}
void Body::bindResults() {
    for(auto& site:calls) {
        if(site.result>=values_||f.values[site.result].storage.size!=c.width||site.irregular||!site.effect)continue;
        const Summary& s=*site.effect;
        if(s.result==Summary::Result::kFresh&&site.site<0&&options_.allocations&&sites_<kMaxSites)site.site=static_cast<int>(sites_++);
        if(s.result!=Summary::Result::kArgument)continue;
        Origin origin;origin.offset=s.resultOffset;origin.assumed=s.assumed;
        if(s.resultArgument>=c.stackArguments)origin.sources={site.registers[s.resultArgument-c.stackArguments]};
        else if(s.resultArgument<site.stack.size()&&site.stack[s.resultArgument].known){origin.sources=site.stack[s.resultArgument].values;origin.assumed|=site.stack[s.resultArgument].assumed;}
        else continue;
        setOrigin(site.result,std::move(origin));
    }
}
bool Body::evaluate(unsigned rounds,size_t* work,size_t limit) {
    origins_.clear();originOf_.assign(values_,nullptr);representative_.clear();for(auto& site:calls)site.stack.clear();
    for(unsigned round=0;;++round) {
        bindResults();
        do {if(!solveAddresses(work,limit))return false;} while(realign());
        markAssumed();collectFrame();
        if(!solveMasks(work,limit))return false;
        if(partsMeet()){realigned_=kNoValue;realignmentRefused_=true;return evaluate(rounds,work,limit);}
        if(!solveStates(work,limit))return false;
        if(round+1>=rounds||!refine())return true;
    }
}

// True when `test` holds for a value that can be behind `id`: the content `storage` had at
// entry, something else, or something this walk cannot tell. `many` answers for the rest.
template<typename Test> bool Body::anyTrace(u32 id,const Varnode& storage,std::set<u32>* visited,bool many,Test test) const {
    if(visited->size()>256)return many;
    if(!visited->insert(id).second)return false;
    const auto any=[&](const std::vector<u32>& ids){return std::any_of(ids.begin(),ids.end(),[&](u32 n){return anyTrace(n,storage,visited,many,test);});};
    if(id>=values_) {
        const auto& n=nodes_[id-values_];
        if(n.kind==Node::Kind::kMerge)return any(n.arguments);
        return test(n.kind==Node::Kind::kRegister&&tracked_[n.index]==storage?Trace::kEntry:n.kind==Node::Kind::kOpaque?Trace::kUnclear:Trace::kOther);
    }
    if(const auto* own=origin(id))return any(own->sources);
    const auto& value=f.values[id];
    if(value.def==SsaDef::kEntry)return test(value.storage==storage?Trace::kEntry:Trace::kOther);
    if(value.def==SsaDef::kPhi&&value.defIndex<f.phis.size())return any(f.phis[value.defIndex].args);
    if(value.def!=SsaDef::kInsn||value.defIndex>=f.insns.size())return test(Trace::kOther);
    const auto& insn=f.insns[value.defIndex];
    if(insn.op==MintOp::kIntrinsic)return test(Trace::kUnclear);
    if(insn.dest==id&&insn.op==MintOp::kCopy&&insn.use[0]<values_)return any({insn.use[0]});
    // A reload from the own frame is the epilogue, even when the slot was not traced.
    if(insn.dest==id&&insn.op==MintOp::kLoad&&insn.use[0]<values_&&(known(points_[insn.use[0]])&kFrame))return test(Trace::kUnclear);
    return test(Trace::kOther);
}
// True when a preserved register provably holds something else at a return.
bool Body::changedValue(u32 id,const Varnode& storage) const {
    std::set<u32> visited;return anyTrace(id,storage,&visited,false,[](Trace trace){return trace==Trace::kOther;});
}
// True when a callee can find in `storage` what the caller of this body left there.
bool Body::leftAlone(const CallSite& site,const Varnode& storage) const {
    for(unsigned n=0;n<tracked_.size();++n)if(tracked_[n]==storage) {
        std::set<u32> visited;return anyTrace(site.registers[n],storage,&visited,true,[](Trace trace){return trace!=Trace::kOther;});
    }
    // The body has no value for the others: a scratch register, or one it never writes.
    std::vector<u8> seen(f.blocks.size(),0);std::vector<std::pair<u32,u32>> queue{{site.block,site.instruction}};
    const auto writes=[&](u32 id) {
        if(id>=values_||!f.values[id].storage.isRegister())return false;
        const auto& to=f.values[id].storage;return to.offset<storage.offset+storage.size&&storage.offset<to.offset+to.size;
    };
    while(!queue.empty()) {
        const auto [block,end]=queue.back();queue.pop_back();
        const u32 first=f.blocks[block].firstInsn;bool written=false;
        for(u32 i=end;i>first&&!written;--i) {
            const auto& insn=f.insns[i-1];
            written=writes(insn.dest)||(callByInstruction[i-1]!=kNoValue&&contains(c.scratch,storage))||std::any_of(insn.clobbers.begin(),insn.clobbers.end(),writes);
        }
        if(written)continue;
        if(block==0)return true;
        for(auto from:predecessors_[block])if(!seen[from]){seen[from]=1;queue.push_back({from,f.blocks[from].firstInsn+f.blocks[from].insnCount});}
    }
    return false;
}
// The registers behind kHidden, for a body that works through one. Putting a register aside
// is not a use. When only a reloaded copy is used, any of them can be the one.
std::vector<Varnode> Body::borrowedRegisters() const {
    std::vector<Varnode> used,all;std::vector<u8> seen(values_,0);std::vector<u32> queue;
    const auto see=[&](u32 id){if(id<values_&&!seen[id]){seen[id]=1;queue.push_back(id);}};
    for(const auto& insn:f.insns)if(!insn.dead)for(unsigned n=0;n<3;++n)if(n!=1||!writeMemory(insn.op))see(insn.use[n]);
    for(const auto& site:calls) {
        const auto reads=[&](u32 positions,unsigned n){return !c.stackArguments||!site.effect||(positions>>n&1);};
        for(size_t n=0;n<c.arguments.size();++n)if(reads(site.effect?site.effect->reads:0,c.held(n)))see(site.registers[n]);
        for(unsigned n=0;n<site.stack.size();++n)if(site.stack[n].known&&reads(site.effect?site.effect->named:0,n))for(auto id:site.stack[n].values)see(id);
    }
    while(!queue.empty()) {
        const auto& value=f.values[queue.back()];queue.pop_back();
        if(value.def==SsaDef::kPhi&&value.defIndex<f.phis.size()&&!f.phis[value.defIndex].dead)for(auto argument:f.phis[value.defIndex].args)see(argument);
    }
    for(u32 id=0;id<values_;++id)if(f.values[id].def==SsaDef::kEntry&&carries_[id]==kHidden){all.push_back(f.values[id].storage);if(seen[id])used.push_back(f.values[id].storage);}
    return used.empty()?all:used;
}
// Position of the argument a symbolic root stands for, or kNoPosition.
u8 Body::argumentRoot(u32 base) const {
    for(unsigned n=0;n<c.arguments.size();++n)if(entry_[n]==base)return static_cast<u8>(c.held(n));
    if(!c.stackArguments)return kNoPosition;
    const auto position=[&](u32 slot) {
        const Mask mask=stackInput(slotOffset_.at(slot));
        for(unsigned n=0;n<c.stackArguments;++n)if(mask==argumentBit(n))return static_cast<u8>(n);
        return kNoPosition;
    };
    if(slotOffset_.count(base))return position(base);
    for(const auto& item:representative_)if(item.second==base)if(const u8 found=position(item.first);found!=kNoPosition)return found;
    return kNoPosition;
}
bool Body::objectSize(const CallSite& site,u64* bytes) const {
    const Summary& s=*site.effect;
    if(s.result!=Summary::Result::kFresh)return false;
    if(s.sized){*bytes=s.size;return true;}
    u64 count=1;
    if(!constantArgument(site,s.sizeArgument,bytes))return false;
    if(s.countArgument!=kNoPosition&&!constantArgument(site,s.countArgument,&count))return false;
    if(*bytes&&count>(u64{1}<<40)/std::max<u64>(*bytes,1))return false;
    *bytes*=count;return *bytes<=(u64{1}<<40);
}
Summary Body::summarize() const {
    Summary s;s.state=MemorySummaryState::kClean;s.reason=MemorySummaryReason::kNone;
    bool external=false,broken=false,hidden=false,anywhere=false;std::vector<Varnode> borrowed;
    const auto note=[&](const Write& write) {
        const auto& to=write.address;
        if(to.kind==MemoryBaseKind::kEntryStack&&write.width) {
            // The own frame ends at the entry stack pointer; what lies above belongs to the caller.
            s.framed|=to.offset<0;
            if(to.offset<0&&write.width<=static_cast<u64>(-to.offset))return;
            if(to.offset<0&&write.width>=openWidth(c.width)){s.assumed=true;return;}
            Range range;range.root=Range::Root::kStackInput;range.offset=std::max<i64>(to.offset,0);
            range.width=to.offset<0?write.width-static_cast<u64>(-to.offset):write.width;s.writes.insert(range);return;
        }
        if(to.kind==MemoryBaseKind::kAbsolute&&write.width){Range range;range.address=to.absolute;range.width=write.width;s.writes.insert(range);return;}
        if(to.kind==MemoryBaseKind::kSymbolic&&write.width) {
            const u8 position=argumentRoot(to.base);
            if(position!=kNoPosition){Range range;range.root=Range::Root::kArgument;range.argument=position;range.offset=to.offset;range.width=write.width;s.writes.insert(range);s.assumed|=write.assumed;return;}
        }
        const Mask mask=known(write.mask);
        if(mask==kAnything){s.foreign=s.errnoWrite=s.assumed=true;s.whole=kEveryPosition;return;}
        hidden|=(mask&kHidden)!=0;
        if(mask&(kBefore|kLater))s.foreign=true;
        if(mask&kErrno)s.errnoWrite=true;
        if(mask&kStackInput)s.whole|=u32{1}<<kStackPosition;
        for(unsigned n=0;n<c.positions();++n)if(mask&argumentBit(n))s.whole|=u32{1}<<n;
        if(mask&kPrivate)s.assumed=true; // Invisible to the caller only because the object is private.
    };
    // The own frame is gone when the caller looks again.
    const auto leave=[&](const MemoryAddress& to,Mask objects,Mask pointers) {
        objects&=~kFrame;
        if(to.kind==MemoryBaseKind::kEntryStack?to.offset>=0:(objects&(kForeign|kErrno))||(objects&exposed_&kPrivate))s.stored|=pointers;
    };
    const auto writeTo=[&](const SsaInsn& insn) {
        const u32 to=insn.use[0],value=insn.use[1];
        if(to>=values_||value>=values_){external=true;return;}
        note({address[to],f.values[value].storage.size,target(to),assumedAddress[to]!=0});
        // Windows code puts registers aside above the return address, in its home space.
        if(address[to].kind!=MemoryBaseKind::kEntryStack||!putAside(value))leave(address[to],target(to),carries_[value]);
        if(isAtomicRmw(insn.op)&&insn.use[2]<values_)leave(address[to],target(to),carries_[insn.use[2]]);
    };
    // Pointers handed on to a nested callee are read by this body as well.
    const auto handOn=[&](u32 i) {
        const auto index=callByInstruction[i];if(index==kNoValue){anywhere=true;return;}
        for(unsigned n=0;n<c.positions();++n)if(applied_[index].visible&argumentBit(n))s.reads|=u32{1}<<n;
    };
    for(const u32 b:dominance_.rpo) {
        const auto& block=f.blocks[b];const SsaInsn* last=nullptr;
        for(u32 i=block.firstInsn;i<block.firstInsn+block.insnCount;++i) {
            const auto& insn=f.insns[i];if(insn.dead)continue;last=&insn;
            if(writeMemory(insn.op))writeTo(insn);
            else if(isAtomicMemory(insn.op)){s.foreign=true;if(insn.op!=MintOp::kAtomicLoad)writeTo(insn);}
            else if(insn.op==MintOp::kMemoryFence)s.foreign=true;
            else if(insn.op==MintOp::kIntrinsic)external=anywhere=true;
            else if(insn.op==MintOp::kBranchInd){external|=!insn.targetsProven;anywhere|=!insn.targetsProven;}
            else if(insn.op==MintOp::kBranch||insn.op==MintOp::kCondBranch){if(!internalBranch(f,insn)){external=true;handOn(i);}}
            else if(callByInstruction[i]!=kNoValue) {
                const auto index=callByInstruction[i];const auto& site=calls[index];const auto& effect=applied_[index];
                // What such a callee does with the registers of its caller, it does with those of
                // the caller above when this body leaves them alone.
                if(effect.everything)for(const auto& storage:site.effect->borrowed)if(!contains(borrowed,storage)&&leftAlone(site,storage))borrowed.push_back(storage);
                handOn(i);
                if(effect.everything||site.tail){external=true;broken|=effect.everything;continue;}
                for(const auto& write:effect.writes){note(write);if(!write.own)leave(write.address,write.mask,effect.stored);}
                if(effect.foreign)s.stored|=effect.stored;
                if(effect.copies)leave({},effect.copyTo,inside(effect.copyFrom));
                s.foreign|=effect.foreign;s.errnoWrite|=effect.errnoWrite;s.assumed|=effect.assumed;s.framed|=effect.framed;
                // Words of its caller that were left where they are are read at their place too.
                if(const auto& sp=address[site.registers[spIndex_]];sp.kind==MemoryBaseKind::kEntryStack)for(unsigned q=0;q<c.stackArguments;++q) {
                    const i64 word=(sp.offset-incomingStart())/4+q;
                    if((site.effect->named>>q&1)&&word>=0&&word<static_cast<i64>(c.stackArguments))s.named|=u32{1}<<word;
                }
                if(effect.visible&kStackInput)s.reads|=u32{1}<<kStackPosition;
                if(const i64 top=incomingTop(site)){s.reads|=u32{1}<<kStackPosition;s.stackTop=std::max(s.stackTop,top);}
            }
        }
        if(!block.successors.empty())continue;
        // A block ending in a call without a successor has a callee that does not return.
        if(!last||(last->op!=MintOp::kReturn&&last->op!=MintOp::kTrap&&last->op!=MintOp::kCall&&last->op!=MintOp::kCallInd))external=true;
    }
    const auto preserves=[&](const ReturnSite& site) {
        for(size_t n=spIndex_+1;n<tracked_.size();++n) {
            const u32 id=site.registers[n];const auto& at=address[id];
            if(at.kind==MemoryBaseKind::kSymbolic&&at.offset==0&&at.base==entry_[n]){s.assumed|=assumedAddress[id]!=0;continue;}
            if(changedValue(id,tracked_[n]))return false;
            s.assumed=true;
        }
        return true;
    };
    for(const auto& insn:f.insns)if(!insn.dead&&(readMemory(insn.op)||isAtomicMemory(insn.op))&&insn.use[0]<values_) {
        const auto& at=address[insn.use[0]];const Mask mask=target(insn.use[0]);
        hidden|=mask!=kAnything&&(mask&kHidden);
        const u32 value=readMemory(insn.op)?insn.dest:insn.use[1];
        const i64 end=at.kind==MemoryBaseKind::kEntryStack?at.offset+(value<values_?f.values[value].storage.size:16):(mask&kFrame)&&incomingTaken_?kOpenTop:0;
        if(end<=incomingStart())continue;
        const Mask input=at.kind==MemoryBaseKind::kEntryStack?stackInput(std::max(at.offset,incomingStart())):incomingPointers();
        for(unsigned n=0;n<c.positions();++n)if(input&argumentBit(n)){s.reads|=u32{1}<<n;if(at.kind==MemoryBaseKind::kEntryStack)s.named|=u32{1}<<n;}
        if(input&kStackInput){s.reads|=u32{1}<<kStackPosition;s.stackTop=std::max(s.stackTop,end);}
    }
    // Works on objects of its caller through registers no convention hands over.
    if(hidden)for(const auto& storage:borrowedRegisters())if(!contains(borrowed,storage))borrowed.push_back(storage);
    const auto refuted=[&](MemorySummaryReason reason){Summary other=contradicts(reason);other.borrowed=borrowed;return other;};
    // Behind a callee that breaks the convention nothing is known about the registers here.
    if(!broken)for(const auto& site:returns_) {
        const auto& sp=address[site.registers[spIndex_]];
        if(site.forCallee) {
            if(s.removed==kNoReturn)s.removed=kOpenReturn;
            if(!preserves(site))return refuted(MemorySummaryReason::kReturnContract);
            continue;
        }
        // A 32-bit x86 callee may remove its arguments. No caller of another convention goes on
        // with a stack pointer that moved.
        const i64 removed=sp.kind==MemoryBaseKind::kEntryStack?sp.offset-incomingStart():c.stackArguments?kOpenReturn:i64{0};
        const auto shown=[](i64 bytes){return bytes!=kNoReturn&&bytes!=kOpenReturn;};
        if(removed<0||(shown(s.removed)&&shown(removed)&&s.removed!=removed))return refuted(MemorySummaryReason::kReturnContract);
        if(!shown(s.removed))s.removed=removed;
        s.assumed|=sp.kind!=MemoryBaseKind::kEntryStack;
        if(!preserves(site))return refuted(MemorySummaryReason::kReturnContract);
    }
    // A jump out of the body returns for it, unless the frame is still there.
    if(!broken)for(const auto& site:tails_) {
        const auto& sp=address[site.registers[spIndex_]];
        if(sp.kind==MemoryBaseKind::kEntryStack&&sp.offset==0&&!preserves(site))return refuted(MemorySummaryReason::kReturnContract);
    }
    if(!borrowed.empty()||(exposed_!=kAnything&&(exposed_&kHidden)))return refuted(MemorySummaryReason::kUnmodeledEffect);
    for(unsigned n=0;n<c.arguments.size();++n)if(entry_[n]<values_&&observed_[entry_[n]])s.reads|=u32{1}<<c.held(n);
    if(external) {
        Summary open=reachable(MemorySummaryReason::kUnmodeledEffect);open.stackTop=s.stackTop;
        if(c.stackArguments) {
            open.removed=kOpenReturn;
            // Few functions take arguments in registers here. In the others lies what the caller has left.
            for(unsigned n=0;n<c.arguments.size()&&!broken&&!anywhere;++n)if(!(s.reads>>c.held(n)&1))open.forget(c.held(n));
        }
        return open;
    }
    for(unsigned n=0;n<c.positions();++n)if(exposed_&argumentBit(n))s.captured|=u32{1}<<n;
    if(exposed_&kStackInput)s.captured|=u32{1}<<kStackPosition;
    s.leaks=(exposed_&kLater)!=0;
    s.stored=(s.stored&(kCallerPointers|kErrno))|((s.stored&kPrivate&~kErrno)?Mask{kLater}:Mask{0});
    // A word of the stack that nobody has read is no pointer to write through.
    if(c.stackArguments)s.whole&=s.reads|s.captured;
    s.reads|=s.whole|s.captured;for(const auto& range:s.writes)if(range.root==Range::Root::kArgument)s.reads|=u32{1}<<range.argument;
    if(s.writes.size()>kMaxRanges) {
        for(const auto& range:s.writes)if(range.root==Range::Root::kArgument)s.whole|=u32{1}<<range.argument;else s.foreign=true;
        s.writes.clear();
    }
    summarizeResult(&s);
    if(s.foreign){s.state=MemorySummaryState::kReachable;s.reason=MemorySummaryReason::kUnrootedWrite;}
    else if(!s.writes.empty()||s.whole||s.errnoWrite)s.state=MemorySummaryState::kWrites;
    return s;
}
void Body::summarizeResult(Summary* s) const {
    bool any=false,sameArgument=true,fresh=true,sized=true;u8 position=kNoPosition;i64 offset=0;u64 bytes=0;Mask mask=0;
    for(const auto& item:f.returnValues) {
        if(item.first>=f.insns.size()||!dominance_.reachable(f.insns[item.first].block))continue;
        const u32 id=item.second;
        if(id>=values_){mask=kAnything;sameArgument=fresh=false;any=true;continue;}
        const auto& at=address[id];
        if(at.kind==MemoryBaseKind::kAbsolute&&!at.absolute){any=true;sameArgument=false;continue;} // Null points nowhere.
        mask|=carries_[id];
        const u8 root=at.kind==MemoryBaseKind::kSymbolic&&f.values[id].storage.size==c.width?argumentRoot(at.base):kNoPosition;
        if(root==kNoPosition||(position!=kNoPosition&&(position!=root||offset!=at.offset)))sameArgument=false;
        else {position=root;offset=at.offset;}
        s->assumed|=root!=kNoPosition&&assumedAddress[id];
        const Mask sites=points_[id];
        if(!sites||(sites&~(~Mask{0}<<kFirstSite))||(sites&exposed_)){fresh=false;}
        else {
            u64 size=0;bool found=false;
            for(const auto& site:calls)if(site.site>=0&&site.effect&&sites==siteBit(static_cast<unsigned>(site.site))&&at.kind==MemoryBaseKind::kSymbolic&&at.base==site.result&&at.offset==0)found=objectSize(site,&size);
            if(!found||(bytes&&bytes!=size))sized=false;
            bytes=size;
            if(at.kind!=MemoryBaseKind::kSymbolic||at.offset!=0)fresh=false;
        }
        any=true;
    }
    if(!any) {
        if(returns_.empty())return; // Never returns.
        s->result=Summary::Result::kMask;s->resultMask=kCallerPointers;return;
    }
    if(sameArgument&&position!=kNoPosition){s->result=Summary::Result::kArgument;s->resultArgument=position;s->resultOffset=offset;s->reads|=u32{1}<<position;return;}
    if(fresh&&mask) {
        s->result=Summary::Result::kFresh;s->assumed=true;s->sized=sized&&bytes;s->size=s->sized?bytes:0;
        const Mask inner=innerClosure(mask);s->freshContents=(inner&(kForeign|kErrno))|((inner&kFrame)?Mask{kLater}:Mask{0});return;
    }
    s->result=Summary::Result::kMask;s->resultMask=(mask&(kForeign|kErrno))|((mask&kPrivate&~kErrno)?Mask{kLater}:Mask{0});
    // Pointers inside a private object leave together with its address.
    const Mask inner=innerClosure(mask);
    for(unsigned n=0;n<c.positions();++n)if(inner&argumentBit(n))s->captured|=u32{1}<<n;
    if(inner&kStackInput)s->captured|=u32{1}<<kStackPosition;
    if(inner&kLater)s->leaks=true;
    s->reads|=s->captured;
    for(unsigned n=0;n<c.positions();++n)if(mask&argumentBit(n))s->reads|=u32{1}<<n;
    if(mask&kStackInput)s->reads|=u32{1}<<kStackPosition;
}
// Targets a call names through a constant or through a pointer slot of the image.
bool Body::locate(size_t* work,size_t limit) {
    if(!solveAddresses(work,limit))return false;
    for(auto& site:calls) {
        const u32 to=f.insns[site.instruction].use[0];
        if(site.target!=kNoAddress||to>=values_)continue;
        if(address[to].kind==MemoryBaseKind::kAbsolute){site.target=address[to].absolute;continue;}
        const auto& value=f.values[to];
        if(value.def!=SsaDef::kInsn||value.defIndex>=f.insns.size()||value.storage.size!=c.width)continue;
        const auto& load=f.insns[value.defIndex];
        if(load.op==MintOp::kLoad&&load.dest==to&&load.use[0]<values_&&address[load.use[0]].kind==MemoryBaseKind::kAbsolute)site.slot=address[load.use[0]].absolute;
    }
    return true;
}

// Also what the comparison of approximants leaves out, because it never changes on the way.
bool identical(const Summary& a,const Summary& b) {
    return a==b&&a.copiesFrom==b.copiesFrom&&a.copiesTo==b.copiesTo&&a.sizeArgument==b.sizeArgument&&a.countArgument==b.countArgument&&
        a.borrowed==b.borrowed&&a.contract==b.contract;
}
// Summaries have numbers, equal ones of a function the same. These are for a callee that is not looked into.
constexpr u64 kFirstNumber=256;
u64 numberFor(MemorySummaryReason reason){return 1+static_cast<u64>(reason);}
// What a group of callees that call each other does, or a callee by itself.
struct Solution {
    struct Member {Summary summary;u64 number=0;std::shared_ptr<const MemoryAnalysis> memory;}; // No memory: a callee contradicts the convention.
    std::vector<u64> inputs; // The bodies, and what each callee outside of the group does.
    std::vector<Member> members;
    size_t work=0,values=0;u64 used=0;
};
struct Record {
    std::weak_ptr<const SsaFunction> function;u64 number=0;
    // What the body says by itself. Without `prepared` nobody has seen all of it yet.
    bool bounded=false,valid=false,prepared=false,built=false;
    u64 fingerprint=0;size_t work=0;
    struct Site {Address target=kNoAddress;std::shared_ptr<const MemoryContract> contract;};
    std::vector<Site> sites;    // By call.
    std::vector<Address> edges; // Callees without a contract.
    std::vector<Solution> solutions;             // With this body as the first of its group.
    std::vector<std::pair<Summary,u64>> numbers; // Of the summaries it had.
};
} // namespace

struct CalleeCache::Effects {
    std::map<const SsaFunction*,Record> functions;
    u64 number=kFirstNumber,run=0,solved=0,reused=0;
    size_t values=0; // In all kept analyses.
    void drop(Solution& solution){values-=solution.values;}
    // Never in the middle of a question.
    void trim();
};
CalleeCache::Statistics CalleeCache::effectStatistics() const {
    Statistics result;if(!effects)return result;
    result.functions=effects->functions.size();result.values=effects->values;result.solved=effects->solved;result.reused=effects->reused;
    for(const auto& item:effects->functions)result.results+=item.second.solutions.size();
    return result;
}
void CalleeCache::Effects::trim() {
    ++run;
    for(auto it=functions.begin();it!=functions.end();) {
        if(!it->second.function.expired()){++it;continue;}
        for(auto& solution:it->second.solutions)drop(solution);
        it=functions.erase(it);
    }
    if(values<=kKeptValues)return;
    // The longest unused go first.
    std::vector<u64> used;for(const auto& item:functions)for(const auto& solution:item.second.solutions)used.push_back(solution.used);
    std::sort(used.begin(),used.end());
    for(size_t n=0;n<used.size()&&values>kKeptValues/4*3;) {
        const u64 oldest=used[n];while(n<used.size()&&used[n]==oldest)++n;
        for(auto& item:functions) {
            auto& solutions=item.second.solutions;
            const auto old=std::stable_partition(solutions.begin(),solutions.end(),[&](const Solution& solution){return solution.used!=oldest;});
            for(auto it=old;it!=solutions.end();++it)drop(*it);
            solutions.erase(old,solutions.end());
        }
    }
}

namespace {
class Engine {
public:
    Engine(const SsaFunction& root,const MemoryAnalysisOptions& options)
        :root_(root),options_(options),kept_(options.cache&&options.cache->effects?options.cache->effects:std::make_shared<CalleeCache::Effects>()),known_(*kept_)
        {if(options.cache)options.cache->effects=kept_;}
    Status run(MemoryAnalysis* out);
private:
    struct Callee {
        std::shared_ptr<const SsaFunction> function;Record* record=nullptr;
        std::unique_ptr<Body> body; // Only when the callee has to be solved.
        Summary summary;u64 number=0;bool solved=true;
    };
    const SsaFunction& root_;const MemoryAnalysisOptions& options_;
    const std::shared_ptr<CalleeCache::Effects> kept_;CalleeCache::Effects& known_;
    Convention convention_;
    std::map<Address,Callee> callees_;
    std::map<const MemoryContract*,Summary> contracts_;
    std::vector<MemoryDependencyBinding> dependencies_;
    Summary missing_,indirect_;
    size_t work_=0,values_=0,instructions_=0;

    // A 32-bit x86 callee may remove its arguments. Without its body the code around the
    // call has to show where the stack pointer is behind it.
    Summary open(MemorySummaryReason reason) const {
        Summary s=reachable(reason);if(!convention_.stackArguments)return s;
        s.removed=kOpenReturn;
        for(unsigned n=0;n<convention_.arguments.size();++n)
            if(n>=options_.registerArguments)s.forget(convention_.held(n));
        return s;
    }
    // Contracts come first: an import stub is a body too, but not the function's own.
    std::vector<Address> resolve(Body* body) const {
        std::vector<Address> edges;
        for(auto& site:body->calls) {
            if(options_.contracts&&(site.target!=kNoAddress||site.slot!=kNoAddress)) {
                try {site.contract=site.target!=kNoAddress?options_.contracts(site.target,false):options_.contracts(site.slot,true);} catch(...){}
            }
            if(!site.contract&&site.target!=kNoAddress)edges.push_back(site.target);
        }
        return edges;
    }
    static bool related(Arch a,Arch b) {
        const auto arm=[](Arch arch){return arch==Arch::kArm32||arch==Arch::kThumb;};
        return a==b||(arm(a)&&arm(b));
    }
    void explore(const std::vector<Address>& first) {
        // Nearest callees first: the bound then cuts off detail, not a neighbour.
        std::deque<std::pair<Address,size_t>> queue;size_t bodies=0;
        for(auto target:first)queue.push_back({target,1});
        while(!queue.empty()) {
            const auto [target,depth]=queue.front();queue.pop_front();
            if(callees_.count(target))continue;
            auto& callee=callees_[target];close(callee,MemorySummaryReason::kNoBody);
            if(!options_.functions)continue;
            if(bodies>=kMaxBodies||depth>kMaxDepth||work_>kBodyWork){close(callee,MemorySummaryReason::kBudget);continue;}
            std::shared_ptr<const SsaFunction> body;
            try{body=options_.functions(target);}catch(...){}
            if(!body||body->entry!=target||!related(body->arch,root_.arch)||body->byteOrder!=root_.byteOrder||body->windowsAbi!=root_.windowsAbi||body->blocks.empty())continue;
            auto& record=recordOf(body);
            if(!record.bounded||body->values.size()>250000-values_||body->insns.size()>250000-instructions_){close(callee,MemorySummaryReason::kBudget);continue;}
            if(!record.valid)continue;
            ++bodies;values_+=body->values.size();instructions_+=body->insns.size();
            dependencies_.push_back({body,record.fingerprint});
            callee.function=body;callee.record=&record;
            if(!prepare(callee)){callee.body.reset();continue;}
            callee.solved=false;
            for(auto next:record.edges)queue.push_back({next,depth+1});
        }
    }
    void close(Callee& callee,MemorySummaryReason reason){callee.summary=reason==MemorySummaryReason::kNoBody?missing_:open(reason);callee.number=numberFor(reason);}
    Record& recordOf(const std::shared_ptr<const SsaFunction>& body) {
        auto& record=known_.functions[body.get()];
        // Another function can lie where a forgotten one was.
        if(record.number&&!record.function.owner_before(body)&&!body.owner_before(record.function))return record;
        for(auto& solution:record.solutions)known_.drop(solution);
        record={};record.function=body;record.number=++known_.number;
        record.bounded=boundedGraph(*body)&&body->values.size()<=32768&&body->phis.size()<=32768&&body->insns.size()<=8192&&body->blocks.size()<=512;
        record.valid=record.bounded&&body->verify().empty();
        if(record.valid)record.fingerprint=fingerprint(*body);
        return record;
    }
    // What the body says by itself, and the work for that. False when it is not to be looked into.
    bool prepare(Callee& callee) {
        auto& record=*callee.record;
        if(!record.prepared) {
            const size_t start=work_;callee.body=std::make_unique<Body>(*callee.function,convention_,options_);
            const bool built=callee.body->build(&work_);
            if(built&&!callee.body->locate(&work_,kBodyWork)){close(callee,MemorySummaryReason::kBudget);return false;}
            record.prepared=true;record.built=built;record.work=work_-start;
            if(built)record.edges=resolve(callee.body.get());
            for(const auto& site:callee.body->calls)record.sites.push_back({site.target,site.contract});
        } else work_+=record.work;
        if(!record.built){close(callee,MemorySummaryReason::kUnmodeledEffect);return false;}
        // Then the body reaches the bound before it knows its callees.
        if(work_>kBodyWork){close(callee,MemorySummaryReason::kBudget);return false;}
        return true;
    }
    void rebuild(Callee& callee) {
        if(callee.body)return;
        callee.body=std::make_unique<Body>(*callee.function,convention_,options_);
        size_t work=0;callee.body->build(&work);callee.body->locate(&work,~size_t{0}); // Has been counted.
        for(size_t n=0;n<callee.body->calls.size();++n)callee.body->calls[n].contract=callee.record->sites[n].contract;
    }
    const Summary* effectFor(const CallSite& site) {
        if(site.contract) {
            const auto found=contracts_.find(site.contract.get());
            return found!=contracts_.end()?&found->second:&contracts_.emplace(site.contract.get(),fromContract(site.contract,convention_)).first->second;
        }
        if(site.target==kNoAddress)return &indirect_;
        const auto found=callees_.find(site.target);return found==callees_.end()?&missing_:&found->second.summary;
    }
    void attach(Body* body){for(auto& site:body->calls)site.effect=effectFor(site);}
    // Everything that decides what the group does. Contracts and calls through pointers belong to the bodies.
    std::vector<u64> inputs(const std::vector<Address>& component) const {
        std::vector<u64> result;
        for(auto target:component) {
            // Those of the group itself have no number of their own yet.
            const auto& record=*callees_.at(target).record;result.push_back(record.number);
            for(const auto& site:record.sites)if(!site.contract&&site.target!=kNoAddress)result.push_back(callees_.at(site.target).number);
        }
        return result;
    }
    bool reuse(const std::vector<Address>& component,const std::vector<u64>& inputs) {
        auto& solutions=callees_.at(component[0]).record->solutions;
        const auto known=std::find_if(solutions.begin(),solutions.end(),[&](const Solution& item){return item.inputs==inputs;});
        if(known==solutions.end()||work_+known->work>kBodyWork)return false; // The bound decides how far it gets.
        work_+=known->work;known->used=known_.run;++known_.reused;
        for(size_t n=0;n<component.size();++n) {
            auto& callee=callees_.at(component[n]);const auto& member=known->members[n];
            callee.summary=member.summary;callee.number=member.number;callee.solved=true;callee.body.reset();
            if(options_.bodies&&member.memory)(*options_.bodies)[component[n]]={callee.function,member.memory};
        }
        return true;
    }
    void keep(const std::vector<Address>& component,std::vector<u64> inputs,size_t work,const std::map<Address,std::shared_ptr<const MemoryAnalysis>>& published) {
        // Next to the bound it is worked out again, although it is known.
        for(auto& known:callees_.at(component[0]).record->solutions)if(known.inputs==inputs){known.used=known_.run;return;}
        Solution solution;solution.inputs=std::move(inputs);solution.work=work;solution.used=known_.run;
        for(auto target:component) {
            const auto& callee=callees_.at(target);const auto memory=published.find(target);
            solution.members.push_back({callee.summary,callee.number,memory==published.end()?nullptr:memory->second});
            if(memory!=published.end())solution.values+=memory->second->values.size();
        }
        auto& solutions=callees_.at(component[0]).record->solutions;
        if(solutions.size()>=kKeptSolutions) {
            const auto old=std::min_element(solutions.begin(),solutions.end(),[](const Solution& a,const Solution& b){return a.used<b.used;});
            known_.drop(*old);solutions.erase(old);
        }
        known_.values+=solution.values;solutions.push_back(std::move(solution));
    }
    void solve(std::vector<Address> component) {
        const auto whole=component;const auto inputs=options_.cache?this->inputs(whole):std::vector<u64>{};
        if(options_.cache&&reuse(whole,inputs))return;
        const size_t start=work_;++known_.solved;
        for(auto target:whole)rebuild(callees_.at(target));
        bool recursive=component.size()>1;
        for(auto target:component){const auto& edges=callees_.at(target).record->edges;recursive|=std::find(edges.begin(),edges.end(),target)!=edges.end();}
        MemorySummaryReason failure=MemorySummaryReason::kNotConverged;bool done=false;
        std::map<Address,std::shared_ptr<const MemoryAnalysis>> published;
        const auto finish=[&](Address target){auto& callee=callees_.at(target);callee.solved=true;callee.body.reset();return &callee.summary;};
        const auto complete=[&]{if(options_.bodies||options_.cache)for(auto target:component)if(auto memory=hand(target)){
            if(options_.bodies)(*options_.bodies)[target]={callees_.at(target).function,memory};
            published.emplace(target,std::move(memory));}};
        for(bool again=true;again;) {
            // Approximants start at "does nothing and never returns" and only grow. They
            // become a statement when a round over the whole component changes nothing.
            again=false;
            for(auto target:component){auto& s=callees_.at(target).summary;s=Summary{};s.state=MemorySummaryState::kClean;s.reason=MemorySummaryReason::kNone;}
            for(unsigned round=0;round<16&&!done&&!again;++round) {
                done=true;
                for(auto target:component) {
                    auto& callee=callees_.at(target);attach(callee.body.get());
                    if(!callee.body->evaluate(3,&work_,kBodyWork)){failure=MemorySummaryReason::kBudget;done=false;round=16;break;}
                    auto next=callee.body->summarize();
                    if(next.state==MemorySummaryState::kUnknown) {
                        // That is final. The other members are solved again, as callers of such a body.
                        *finish(target)=std::move(next);component.erase(std::find(component.begin(),component.end(),target));
                        again=true;done=false;break;
                    }
                    auto merged=callee.summary;join(&merged,next);
                    if(merged==callee.summary)continue;
                    callee.summary=std::move(merged);done=done&&!recursive;
                }
            }
        }
        if(done)complete();
        for(auto target:component) {
            auto* summary=finish(target);
            // Nothing in the code bounds the frames of a recursion.
            if(done)summary->assumed|=recursive&&summary->framed;else close(callees_.at(target),failure);
        }
        if(!options_.cache)return;
        for(auto target:whole)if(done||std::find(component.begin(),component.end(),target)==component.end())number(callees_.at(target));
        // Without an end it is the same every time. Where a bound comes in the way depends on what was before.
        if(done||failure==MemorySummaryReason::kNotConverged)keep(whole,inputs,work_-start,published);
    }
    void number(Callee& callee) {
        auto& numbers=callee.record->numbers;
        const auto known=std::find_if(numbers.begin(),numbers.end(),[&](const auto& item){return identical(item.first,callee.summary);});
        if(known!=numbers.end()){callee.number=known->second;return;}
        callee.number=++known_.number;
        if(numbers.size()>=kKeptNumbers)numbers.erase(numbers.begin());
        numbers.push_back({callee.summary,callee.number});
    }
    void solveAll() {
        std::map<Address,size_t> index,low;std::set<Address> active;std::vector<Address> stack;size_t next=0;
        std::function<void(Address)> visit=[&](Address target) {
            index[target]=low[target]=next++;stack.push_back(target);active.insert(target);
            for(auto callee:callees_.at(target).record->edges) {
                const auto found=callees_.find(callee);if(found==callees_.end()||found->second.solved)continue;
                if(!index.count(callee)){visit(callee);low[target]=std::min(low[target],low[callee]);}
                else if(active.count(callee))low[target]=std::min(low[target],index[callee]);
            }
            if(low[target]!=index[target])return;
            std::vector<Address> component;
            do {component.push_back(stack.back());active.erase(stack.back());stack.pop_back();}while(component.back()!=target);
            solve(component);
        };
        for(const auto& item:callees_)if(!item.second.solved&&!index.count(item.first))visit(item.first);
    }
    std::shared_ptr<const MemoryAnalysis> hand(Address target) const;
    void publish(const Body& body,MemoryAnalysis* out) const;
};
// Register facts behind a callee that breaks the convention are not trustworthy.
std::shared_ptr<const MemoryAnalysis> Engine::hand(Address target) const {
    const auto& callee=callees_.at(target);const auto& calls=callee.body->calls;
    if(std::any_of(calls.begin(),calls.end(),[&](const CallSite& site){return !site.tail&&callee.body->reachableBlock(site.block)&&contradicted(site);}))return {};
    auto memory=std::make_shared<MemoryAnalysis>();publish(*callee.body,memory.get());
    memory->analyzedFunction=callee.function.get();memory->functionFingerprint=callee.record->fingerprint;
    return memory;
}
Status Engine::run(MemoryAnalysis* out) {
    if(!conventionFor(root_,&convention_))return Status::error(ErrorCode::kUnsupported,"no calling convention model for this architecture");
    known_.trim();
    missing_=open(MemorySummaryReason::kNoBody);indirect_=open(MemorySummaryReason::kUnmodeledEffect);
    Body body(root_,convention_,options_);size_t work=0;
    if(!body.build(&work))return Status::error(ErrorCode::kUnsupported,"control flow without a model of the registers");
    if(!body.locate(&work,kRootWork))return Status::error(ErrorCode::kTooLarge,"memory effect model limit");
    explore(resolve(&body));solveAll();attach(&body);
    // Register facts behind such a call are not trustworthy, whatever its memory effect is.
    for(const auto& site:body.calls)if(!site.tail&&body.reachableBlock(site.block)&&contradicted(site))
        return Status::error(ErrorCode::kUnsupported,"a callee contradicts the calling convention");
    if(!body.evaluate(4,&work,kRootWork))return Status::error(ErrorCode::kTooLarge,"memory effect model limit");
    publish(body,out);out->dependencies=dependencies_;return Status::success();
}
void Engine::publish(const Body& body,MemoryAnalysis* out) const {
    const auto& f=body.f;const u32 values=static_cast<u32>(f.values.size()),insns=static_cast<u32>(f.insns.size());
    const auto named=[&](const MemoryAddress& address){return body.published(address);};
    out->convention=true;out->roundedStack=body.roundedStack();
    for(unsigned n=0;n<convention_.positions()&&n<out->parameters.size();++n)out->parameters[n]=body.parameter(n);
    out->values.reserve(values);for(u32 id=0;id<values;++id)out->values.push_back(named(body.address[id]));
    out->accessByInstruction.assign(insns,kNoValue);
    std::map<std::pair<Slot,Definitions>,u32> phis;size_t phiDefinitions=0;
    for(u32 i=0;i<insns;++i) {
        const auto& insn=f.insns[i];if(insn.dead)continue;
        const auto call=body.callByInstruction[i];
        if(barrier(insn.op)&&call==kNoValue&&body.reachableBlock(insn.block))++out->callBarriers;
        if(!readMemory(insn.op)&&!writeMemory(insn.op))continue;
        const u32 value=readMemory(insn.op)?insn.dest:insn.use[1];
        MemoryAccess access;access.instruction=i;access.store=writeMemory(insn.op);access.width=value<values?f.values[value].storage.size:u8{0};
        if(insn.use[0]<values)access.address=out->values[insn.use[0]];
        if(!access.address.exact()){++out->unresolvedAccesses;if(access.store)++out->unknownWrites;}
        const auto& fact=body.facts[i];
        if(access.store){access.invalidatedDefinitions=fact.killed;access.memoryVersion=i+1;}
        else if(fact.reached&&!fact.definitions.empty()&&fact.definitions.back()<insns) {
            access.assumed=fact.assumed;access.reachingValue=agreedValue(f,fact.definitions);
            if(access.reachingValue!=kNoValue)++out->agreedValueDependencies;
            if(fact.definitions.size()==1) {
                access.reachingStore=fact.definitions[0];access.memoryVersion=access.reachingStore+1;++out->exactDependencies;
            } else {
                const auto key=std::make_pair(Slot{access.address,access.width},fact.definitions);auto found=phis.find(key);
                if(found==phis.end()&&out->phis.size()<100000&&phiDefinitions+fact.definitions.size()<=1000000) {
                    const u32 id=static_cast<u32>(out->phis.size());
                    out->phis.push_back({insns+id+1,access.address,access.width,fact.definitions,access.reachingValue});
                    phiDefinitions+=fact.definitions.size();found=phis.emplace(key,id).first;
                }
                if(found!=phis.end()){access.reachingPhi=found->second;access.memoryVersion=out->phis[found->second].version;}
            }
            if(access.assumed&&(access.reachingStore!=kNoValue||access.reachingValue!=kNoValue))++out->assumedDependencies;
        }
        out->accessByInstruction[i]=static_cast<u32>(out->accesses.size());out->accesses.push_back(std::move(access));
    }
    for(const auto& site:body.calls) {
        if(out->calls.size()>=4096)break;
        const auto& summary=*site.effect;MemoryCallEffect effect;
        effect.instruction=site.instruction;effect.target=site.target;effect.state=summary.state;effect.reason=summary.reason;
        effect.contract=summary.contract;effect.assumed=summary.assumed;effect.captured=summary.captured;effect.result.value=site.result;effect.handed=site.handed;
        if(site.irregular||!body.reachableBlock(site.block)){effect.state=MemorySummaryState::kUnknown;effect.reason=MemorySummaryReason::kUnmodeledEffect;effect.captured=kEveryPosition;}
        else if(effect.complete()) {
            const auto applied=body.apply(site);effect.assumed|=applied.framed||summary.whole;
            for(const auto& write:applied.writes)effect.writes.push_back({named(write.address),named(write.address).exact()?write.width:0});
            if(summary.errnoWrite)effect.writes.push_back({unknown(),0});
            effect.state=effect.writes.empty()?MemorySummaryState::kClean:MemorySummaryState::kWrites;
        }
        if(effect.state!=MemorySummaryState::kUnknown) {
            if(summary.result==Summary::Result::kArgument){effect.result.kind=MemoryCallResult::Kind::kArgument;effect.result.argument=summary.resultArgument;effect.result.offset=summary.resultOffset;}
            else if(summary.result==Summary::Result::kFresh){effect.result.kind=MemoryCallResult::Kind::kFresh;effect.result.sized=body.objectSize(site,&effect.result.size);if(!effect.result.sized)effect.result.size=0;}
        }
        if(body.reachableBlock(site.block))switch(effect.state) {
        case MemorySummaryState::kUnknown:++out->callBarriers;break;
        case MemorySummaryState::kReachable:++out->reachableCalls;break;
        case MemorySummaryState::kClean:++out->readOnlyCalls;break;
        case MemorySummaryState::kWrites:++out->selectiveCalls;break;
        }
        if(effect.contract)++out->contractCalls;
        if(site.target!=kNoAddress) {
            MemoryCallInputs inputs;inputs.instruction=site.instruction;inputs.target=site.target;inputs.result=site.result;inputs.reads=summary.reads;
            const auto arguments=body.argumentAddresses(site);
            for(size_t n=0;n<arguments.size();++n) {
                inputs.arguments[n]=named(arguments[n]);
                const u32 value=body.argumentValue(site,static_cast<unsigned>(n));if(value<values)inputs.values[n]=value;
                inputs.passed[n]=body.passedArgument(site,static_cast<unsigned>(n));
            }
            out->inputs.push_back(std::move(inputs));
        }
        out->calls.push_back(std::move(effect));
    }
}
} // namespace

Status analyzeMemoryEffects(const SsaFunction& function,const MemoryAnalysisOptions& options,MemoryAnalysis* result) {
    if(!result)return Status::error(ErrorCode::kInternalError,"null memory effect output");
    if(!boundedGraph(function)||function.blocks.empty())return Status::error(ErrorCode::kTooLarge,"memory effect model limit");
    if(!function.verify().empty())return Status::error(ErrorCode::kBadFormat,"invalid SSA for the memory effect model");
    MemoryAnalysis prepared;Engine engine(function,options);
    const auto status=engine.run(&prepared);if(!status.ok())return status;
    prepared.analyzedFunction=&function;prepared.functionFingerprint=fingerprint(function);
    *result=std::move(prepared);return Status::success();
}
} // namespace mint
