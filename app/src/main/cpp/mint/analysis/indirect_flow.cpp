#include "mint/analysis/indirect_flow.h"
#include "mint/analysis/no_return.h"
#include "mint/base/cancellation.h"
#include "mint/disasm/disassembler.h"
#include "mint/ir/registers.h"
#include "mint/ir/stack_analysis.h"

#include <algorithm>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <tuple>

namespace mint {
namespace {
enum Provenance : u32 { kLiteral=1,kPhi=2,kArithmetic=4,kReadOnly=8,kRelocation=16,kSelection=32,kInterworking=64 };
struct Fact {
    std::vector<u64> values;
    std::vector<IndirectFlowDependency> dependencies;
    u32 provenance=0;
    bool unknown=false;
    Address slot=kNoAddress; // An unknown value that is exactly what the loader wrote there.
    bool bottom() const {return values.empty()&&!unknown;}
};
u64 mask(u8 width){return width==8?~u64{0}:((u64{1}<<(width*8))-1);}
i64 signedValue(u64 value,u8 width){const u64 bit=u64{1}<<(width*8-1);return static_cast<i64>((value^bit)-bit);}
bool same(const Fact& a,const Fact& b){
    if(a.values!=b.values || a.unknown!=b.unknown || a.slot!=b.slot || a.provenance!=b.provenance || a.dependencies.size()!=b.dependencies.size())return false;
    for(size_t i=0;i<a.dependencies.size();++i)if(a.dependencies[i].start!=b.dependencies[i].start || a.dependencies[i].end!=b.dependencies[i].end)return false;
    return true;
}
class Recovery {
public:
    Recovery(const ElfImage& image,const SsaFunction& function,const IndirectFlowOptions& options)
        :image_(image),f_(function),o_(options),facts_(function.values.size()){}
    Status run(IndirectFlowReport* output);
private:
    const ElfImage& image_;const SsaFunction& f_;const IndirectFlowOptions& o_;
    std::vector<Fact> facts_;
    size_t work_=0;bool workLimit_=false;
    std::vector<u64> smallest_;  // Of `bound`, kept for its storage.
    bool work(){if(work_>=o_.maxWork){workLimit_=true;return false;}++work_;return true;}
    void bound(Fact* fact){
        // The smallest values that fit, in order, and one more to know that there are others.
        // A product of two sets has a thousand values and most of them are in the way.
        auto& values=fact->values;
        if(std::adjacent_find(values.begin(),values.end(),std::greater_equal<>())!=values.end()) {
            smallest_.clear();
            for(const u64 value:values) {
                if(smallest_.size()>o_.maxSetSize && value>=smallest_.back())continue;
                const auto at=std::lower_bound(smallest_.begin(),smallest_.end(),value);
                if(at!=smallest_.end() && *at==value)continue;
                smallest_.insert(at,value);if(smallest_.size()>o_.maxSetSize+1)smallest_.pop_back();
            }
            values.assign(smallest_.begin(),smallest_.end());
        }
        if(fact->values.size()>o_.maxSetSize){fact->values.resize(o_.maxSetSize);fact->unknown=true;}
        // These cases already satisfy the dependency bound. Keep the bounded
        // compact vector for larger inputs so a wide phi cannot pin temporary storage.
        if (fact->dependencies.size() <= 1) return;
        std::sort(fact->dependencies.begin(),fact->dependencies.end(),[](const auto& a,const auto& b){return a.start<b.start || (a.start==b.start && a.end<b.end);});
        std::vector<IndirectFlowDependency> merged;
        for(const auto& dep:fact->dependencies){if(!merged.empty() && merged.back().end>=dep.start)merged.back().end=std::max(merged.back().end,dep.end);else merged.push_back(dep);}
        if(merged.size()>o_.maxDependencies){merged.resize(o_.maxDependencies);fact->unknown=true;}
        fact->dependencies=std::move(merged);
    }
    void evidence(Fact* into,const Fact& from){
        into->unknown|=from.unknown;into->provenance|=from.provenance;
        into->dependencies.insert(into->dependencies.end(),from.dependencies.begin(),from.dependencies.end());
    }
    /// Adds one of the values that can arrive. Two slots, or a slot and anything else, name no import.
    void either(Fact* into,const Fact& from){
        if(from.bottom())return;
        into->slot=into->bottom()||into->slot==from.slot?from.slot:kNoAddress;
        evidence(into,from);into->values.insert(into->values.end(),from.values.begin(),from.values.end());
    }
    const Fact& value(SsaId id) const {
        static const Fact unknown{{},{},0,true};
        return id < facts_.size() ? facts_[id] : unknown;
    }
    Fact evaluate(SsaId id);
    /// Goes over the values in order and evaluates those with an operand that has changed since their last time.
    /// The others would give the same again, so the result is that of a sweep over all of them.
    template<class Next> bool sweep(const Next& next);
    void collectUsers();
    /// Asks for a value and for all that it is computed from. settle() evaluates them. Nothing asks for the other values,
    /// apart from what the transfers of the function get their targets from.
    void need(SsaId id);
    /// Evaluates what was asked for until nothing changes any more. False when a bound ends that.
    bool settle(size_t* iterations);
    std::vector<u8> needed_;
    std::vector<u32> firstUser_;std::vector<SsaId> users_;  // The values computed from value n: users_[firstUser_[n]] up to firstUser_[n+1].
    std::vector<u8> stale_,slides_;
    /// Of a set with more values than fit the smallest ones stay. A loop that counts down has a smaller one each
    /// time, so such a set would change forever. There are others in any case: after a while it keeps what it has.
    bool slides(SsaId id,const Fact& next){
        constexpr u8 kMostSlides=64;
        const auto full=[&](const Fact& fact){return fact.unknown && fact.values.size()>=o_.maxSetSize;};
        if(!full(next) || !full(facts_[id]))return false;
        if(slides_[id]>=kMostSlides)return true;
        ++slides_[id];return false;
    }
    void touch(SsaId id){for(u32 n=firstUser_[id];n<firstUser_[id+1];++n)stale_[users_[n]]=needed_[users_[n]];}
    Fact operation(const SsaInsn& instruction,u8 width);
    bool readOnly(Address at,u8 width,u64* output,bool* relocated);
    /// Follows the target of a jump to where it comes from. True when each of these places is one that holds the address of a
    /// function, see IndirectFlowOptions::leaves. A target that the function computes itself can be a label.
    bool fromPointers(SsaId target,IndirectFlowSources* from);
    /// True for the address of a word that leads to code. In an image that can be moved the loader corrects every such word.
    bool leadsToCode(u64 address) const {
        Address pointer=0;
        return (!image_.isPositionIndependent() || image_.relocationAt(address)!=nullptr) && image_.resolvePointer(address,&pointer) &&
            image_.holdsCode(image_.canonicalAddress(pointer));
    }
    /// The definition of a value behind its copies, or null when no instruction makes it.
    const SsaInsn* origin(SsaId id) const {
        for(unsigned step=0;step<64 && id<f_.values.size() && f_.values[id].def==SsaDef::kInsn && f_.values[id].defIndex<f_.insns.size();++step) {
            const SsaInsn& insn=f_.insns[f_.values[id].defIndex];
            if(insn.op!=MintOp::kCopy)return &insn;
            id=insn.use[0];
        }
        return nullptr;
    }
    /// Of the parts of an address, whether this one can be the place and not only the index.
    bool canBePlace(SsaId id,unsigned depth=0) const {
        const Fact& fact=value(id);
        if(!fact.unknown && !fact.values.empty())return std::all_of(fact.values.begin(),fact.values.end(),[&](u64 number){return leadsToCode(number);});
        const SsaInsn* insn=origin(id);
        if(insn==nullptr)return id<f_.values.size() && f_.values[id].storage.size==image_.pointerSize();
        switch(insn->op) {
            case MintOp::kLoad:case MintOp::kAtomicLoad:case MintOp::kCall:case MintOp::kCallInd:case MintOp::kSelect:return true;
            case MintOp::kAdd:return depth<8 && (canBePlace(insn->use[0],depth+1) || canBePlace(insn->use[1],depth+1));
            case MintOp::kSub:return depth<8 && canBePlace(insn->use[0],depth+1);
            default:return false;
        }
    }
};
bool Recovery::fromPointers(SsaId target,IndirectFlowSources* from) {
    constexpr size_t kMostSteps=256;
    // A value is the target itself, or an address: with the distance, and with an index when there is one, that of the word
    // which holds the target.
    struct Step {
        SsaId id;bool address,indexed;u64 distance;
        bool operator<(const Step& other) const {return std::tie(id,address,indexed,distance)<std::tie(other.id,other.address,other.indexed,other.distance);}
    };
    const u8 width=image_.pointerSize();
    const bool x86=f_.arch==Arch::kX86_64 || f_.arch==Arch::kX86_32;
    u64 stack=0,link=~u64{0};
    switch(f_.arch) {
        case Arch::kAArch64:stack=arm64::kSp;link=arm64::kXn(30);break;
        case Arch::kArm32:case Arch::kThumb:stack=arm32::kSp;link=arm32::kLr;break;
        case Arch::kRiscV32:case Arch::kRiscV64:stack=riscv::kXn(2);link=riscv::kXn(1);break;
        case Arch::kX86_64:case Arch::kX86_32:stack=x86::kRsp;break;
        default:return false;
    }
    std::set<Step> seen;std::vector<Step> open{{target,false,false,0}};
    const auto also=[&](SsaId id,bool address,u64 distance=0,bool indexed=false){open.push_back({id,address,indexed,distance&mask(width)});};
    StackAnalysis frame;bool framed=false;
    // Goes on with everything that this function puts into a word of its frame. A callee can fill the word as well.
    const auto kept=[&](i64 distance) {
        if(!framed && !analyzeStackMemory(f_,&frame,true).ok())return false;
        framed=true;
        bool filled=frame.escapedStackAddress;
        for(const StackAccess& access:frame.accesses) {
            const StackSlot& slot=frame.slots[access.slot];
            if(!access.store || slot.offset>=distance+width || slot.offset+slot.width<=distance)continue;
            if(slot.offset!=distance || slot.width!=width)return false;
            const SsaId stored=f_.insns[access.instruction].use[1];
            need(stored);also(stored,false);filled=true;
        }
        size_t iterations=0;
        return filled && settle(&iterations);
    };
    while(!open.empty()) {
        const Step step=open.back();open.pop_back();
        if(step.id>=f_.values.size())return false;
        if(!seen.insert(step).second)continue;
        if(seen.size()>kMostSteps)return false;
        const SsaValue& value=f_.values[step.id];const Fact& fact=this->value(step.id);
        if(!fact.unknown && !fact.values.empty()) {
            for(const u64 number:fact.values)
                if(!step.address)from->code.push_back(number);
                else (step.indexed?from->tables:from->words).push_back((number+step.distance)&mask(width));
            continue;
        }
        if(value.def==SsaDef::kEntry) {
            if(value.storage.offset==link)return false;
            if(value.storage.offset!=stack)continue;
            // Behind the entry stack pointer are the parameters, and on x86 the return address in front of them.
            const i64 distance=signedValue(step.distance,width);
            if(!step.address || step.indexed || (distance<0?!kept(distance):x86 && distance<width))return false;
            continue;
        }
        if(value.def==SsaDef::kPhi && value.defIndex<f_.phis.size()) {
            for(const SsaId way:f_.phis[value.defIndex].args)also(way,step.address,step.distance,step.indexed);
            continue;
        }
        if(value.def!=SsaDef::kInsn || value.defIndex>=f_.insns.size())return false;
        const SsaInsn& insn=f_.insns[value.defIndex];
        const auto one=[&](SsaId id){const Fact& known=this->value(id);return !known.unknown && known.values.size()==1;};
        switch(insn.op) {
            case MintOp::kCall:case MintOp::kCallInd:break;
            case MintOp::kLoad:case MintOp::kAtomicLoad:
                if(!step.address)also(insn.use[0],true);
                break;
            case MintOp::kCopy:
                also(insn.use[0],step.address,step.distance,step.indexed);
                break;
            case MintOp::kSelect:
                also(insn.use[1],step.address,step.distance,step.indexed);also(insn.use[2],step.address,step.distance,step.indexed);
                break;
            case MintOp::kAnd: {
                // An address without its lowest bits, which tell the instruction set or hold a mark, or without the highest ones.
                if(!one(insn.use[0]) && !one(insn.use[1]))return false;
                const bool behind=one(insn.use[1]);
                const u64 cut=~this->value(insn.use[behind?1:0]).values[0]&mask(width);
                if(!step.address?cut>1:cut>=16 && (width!=8 || (cut&((u64{1}<<47)-1))!=0))return false;
                also(insn.use[behind?0:1],step.address,step.distance,true);
                break;
            }
            case MintOp::kAdd:case MintOp::kSub: {
                const bool sum=insn.op==MintOp::kAdd,behind=one(insn.use[1]);
                if(behind || (sum && one(insn.use[0]))) {
                    const u64 number=this->value(insn.use[behind?1:0]).values[0]&mask(width);
                    if(!step.address && number!=0)return false;
                    const u64 distance=sum?step.distance+number:step.distance-number;
                    // A number that is the address of a table makes the rest an index.
                    if(step.address && sum && leadsToCode(distance&mask(width)))from->tables.push_back(distance&mask(width));
                    else also(insn.use[behind?0:1],step.address,distance,step.indexed);
                    break;
                }
                const bool first=canBePlace(insn.use[0]),second=sum && canBePlace(insn.use[1]);
                if(!step.address || (!first && !second))return false;
                if(first)also(insn.use[0],true,step.distance,true);
                if(second)also(insn.use[1],true,step.distance,true);
                break;
            }
            default:return false;
        }
    }
    return true;
}
bool Recovery::readOnly(Address address,u8 width,u64* output,bool* relocated){
    if(!width || width>8 || address>std::numeric_limits<Address>::max()-width)return false;
    if(address==image_.memory().guardDispatchSlot())return false;
    const auto* segment=image_.memory().segmentAt(address);
    if(!segment || segment->writable() || image_.memory().hasOverlaps() || image_.memory().viewAt(address,width).size()!=width)return false;
    *relocated=false;
    const auto* relocation = width == image_.pointerSize() ? image_.relocationAt(address) : nullptr;
    if(relocation){
        if(!relocation->symbolName.empty()){
            const auto* symbol = image_.findSymbol(relocation->symbolName);
            if(!symbol || symbol->undefined)return false;
        }
        Address target=0;
        if(image_.resolvePointer(address,&target)){*output=target&mask(width);*relocated=true;return true;}
        // A zero-valued RELATIVE slot can legitimately target VA zero. Imports
        // were excluded above; the ordinary raw read retains this exact value.
    }
    u64 result=0;if(!image_.memory().readUnsigned(address,width,&result))return false;
    *output=result&mask(width);return true;
}
Fact Recovery::operation(const SsaInsn& instruction,u8 width){
    if(instruction.dead)return Fact{{},{},0,true};
    const Fact& a = value(instruction.use[0]);
    const Fact& b = value(instruction.use[1]);
    const Fact& c = value(instruction.use[2]);
    Fact out;
    const auto sourceWidth=[&](SsaId id){return id<f_.values.size()?f_.values[id].storage.size:u8{0};};
    if(instruction.op==MintOp::kSelect){
        const bool yes=a.unknown || std::any_of(a.values.begin(),a.values.end(),[](u64 v){return v!=0;});
        const bool no=a.unknown || std::find(a.values.begin(),a.values.end(),0)!=a.values.end();
        // A live-in condition can select either of two completely known sets;
        // the union is still complete. Condition dependencies are retained.
        out.dependencies=a.dependencies;out.provenance=a.provenance|kSelection;
        if(yes)either(&out,b);
        if(no)either(&out,c);
        bound(&out);return out;
    }
    if(instruction.op==MintOp::kLoad){
        evidence(&out,a);out.provenance|=kReadOnly;
        for(u64 address:a.values){if(!work()){out.unknown=true;break;}u64 loaded=0;bool relocated=false;
            if(address<=std::numeric_limits<Address>::max()-width)out.dependencies.push_back({address,address+width});
            if(!readOnly(address,width,&loaded,&relocated)){out.unknown=true;continue;}
            out.values.push_back(loaded);if(relocated)out.provenance|=kRelocation;}
        ImportBinding import;
        if(a.values.size()==1 && !a.unknown && out.unknown && width==image_.pointerSize() && image_.importBehind(a.values[0],&import))out.slot=a.values[0];
        bound(&out);return out;
    }
    switch(instruction.op){
        case MintOp::kCopy:case MintOp::kZeroExt:case MintOp::kSignExt:case MintOp::kTrunc:case MintOp::kNeg:case MintOp::kNot:{
            const u8 inputWidth=sourceWidth(instruction.use[0]);if(!inputWidth || inputWidth>8)return Fact{{},{},0,true};
            evidence(&out,a);out.provenance|=kArithmetic;
            if(instruction.op==MintOp::kCopy)out.slot=a.slot;
            for(u64 v:a.values){v&=mask(inputWidth);if(instruction.op==MintOp::kSignExt)v=static_cast<u64>(signedValue(v,inputWidth));else if(instruction.op==MintOp::kNeg)v=0-v;else if(instruction.op==MintOp::kNot)v=~v;out.values.push_back(v&mask(width));}
            bound(&out);return out;
        }
        case MintOp::kCall:case MintOp::kCallInd:case MintOp::kIntrinsic:case MintOp::kUndefined:return Fact{{},{},0,true};
        default:break;
    }
    const u8 inputWidth=sourceWidth(instruction.use[0]);
    if(!inputWidth || inputWidth>8 || !sourceWidth(instruction.use[1]) || sourceWidth(instruction.use[1])>8)return Fact{{},{},0,true};
    evidence(&out,a);evidence(&out,b);out.provenance|=kArithmetic;
    // A branch clears the low bit of its target, and RISC-V adds a displacement that is zero as a rule.
    const auto only=[](const Fact& fact,u64 number){return !fact.unknown&&fact.values.size()==1&&fact.values[0]==number;};
    for(const auto& [from,by]:{std::pair<const Fact*,const Fact*>{&a,&b},{&b,&a}})
        if((instruction.op==MintOp::kAnd&&only(*by,mask(width)&~u64{1}))||(instruction.op==MintOp::kAdd&&only(*by,0)))out.slot=from->slot;
    for(u64 left:a.values){for(u64 right:b.values){if(!work()){out.unknown=true;break;}u64 result=0;if(foldIntegerBinary(instruction.op,left,right,inputWidth,width,&result))out.values.push_back(result);else out.unknown=true;}if(workLimit_)break;}
    bound(&out);return out;
}
Fact Recovery::evaluate(SsaId id){
    const auto& value=f_.values[id];const u8 width=value.storage.size;
    if(!width || width>8)return Fact{{},{},0,true};
    if(value.def==SsaDef::kConstant)return Fact{{value.storage.offset&mask(width)},{},kLiteral,false};
    if(value.def==SsaDef::kEntry)return Fact{{},{},0,true};
    if(value.def==SsaDef::kPhi){
        if(value.defIndex>=f_.phis.size() || f_.phis[value.defIndex].dest!=id || f_.phis[value.defIndex].dead)return Fact{{},{},0,true};
        Fact out;out.provenance=kPhi;
        for(SsaId argument:f_.phis[value.defIndex].args)either(&out,this->value(argument));
        bound(&out);return out;
    }
    if(value.def!=SsaDef::kInsn || value.defIndex>=f_.insns.size() || f_.insns[value.defIndex].dest!=id)return Fact{{},{},0,true};
    return operation(f_.insns[value.defIndex],width);
}
void Recovery::collectUsers(){
    const auto each=[&](const auto& visit){
        for(const auto& phi:f_.phis)if(phi.dest<facts_.size())for(SsaId argument:phi.args)if(argument<facts_.size())visit(argument,phi.dest);
        for(const auto& instruction:f_.insns)if(instruction.dest<facts_.size())for(SsaId operand:instruction.use)if(operand<facts_.size())visit(operand,instruction.dest);
    };
    firstUser_.assign(facts_.size()+1,0);
    each([&](SsaId from,SsaId){++firstUser_[from+1];});
    for(size_t n=1;n<firstUser_.size();++n)firstUser_[n]+=firstUser_[n-1];
    users_.resize(firstUser_.back());
    std::vector<u32> next(firstUser_.begin(),firstUser_.end()-1);
    each([&](SsaId from,SsaId to){users_[next[from]++]=to;});
    needed_.assign(facts_.size(),0);stale_=slides_=needed_;
    for(const auto& instruction:f_.insns){
        if(instruction.dead)continue;
        if(instruction.op==MintOp::kBranchInd || instruction.op==MintOp::kCallInd)need(instruction.use[0]);
        if(instruction.op==MintOp::kCondBranch)need(instruction.use[1]);
    }
}
void Recovery::need(SsaId id){
    std::vector<SsaId> open;
    const auto ask=[&](SsaId from){if(from<needed_.size() && !needed_[from]){needed_[from]=stale_[from]=1;open.push_back(from);}};
    ask(id);
    while(!open.empty()){
        cancellation::tick();
        const auto& value=f_.values[open.back()];open.pop_back();
        if(value.def==SsaDef::kPhi && value.defIndex<f_.phis.size())for(SsaId argument:f_.phis[value.defIndex].args)ask(argument);
        if(value.def==SsaDef::kInsn && value.defIndex<f_.insns.size())for(SsaId operand:f_.insns[value.defIndex].use)ask(operand);
    }
}
template<class Next> bool Recovery::sweep(const Next& next){
    bool changed=false;
    for(SsaId id=0;id<facts_.size();++id){
        cancellation::poll(id);
        if(!stale_[id])continue;
        if(!work())break;
        stale_[id]=0;Fact fact=next(id);
        if(!same(fact,facts_[id]) && !slides(id,fact)){facts_[id]=std::move(fact);changed=true;touch(id);}
    }
    return changed;
}
bool Recovery::settle(size_t* iterations){
    const auto repeat=[&](const auto& next){
        bool changed=true;
        while(changed && !workLimit_ && *iterations<o_.maxIterations){changed=sweep(next);++*iterations;}
        return !changed && !workLimit_;
    };
    if(!repeat([&](SsaId id){return evaluate(id);}))return false;
    // A seedless cyclic component is not a proven empty set. Promote bottom to
    // unknown, then propagate it into mixed known/unknown phi paths.
    bool seededUnknown=false;
    for(SsaId id=0;id<facts_.size();++id)if(needed_[id] && facts_[id].bottom()){facts_[id].unknown=true;seededUnknown=true;touch(id);}
    return !seededUnknown || repeat([&](SsaId id){Fact fact=evaluate(id);fact.unknown|=fact.values.empty();return fact;});
}
Status Recovery::run(IndirectFlowReport* output){
    IndirectFlowReport report;report.functionEntry=f_.entry;
    collectUsers();
    report.converged=settle(&report.iterations);
    for(const auto& instruction:f_.insns){
        if(instruction.dead || (instruction.op!=MintOp::kBranchInd && instruction.op!=MintOp::kCallInd))continue;
        cancellation::checkpoint();
        if(report.sites.size()>=o_.maxSites)return Status::error(ErrorCode::kTooLarge,"too many indirect-flow sites");
        IndirectFlowSite site;site.address=instruction.address;site.call=instruction.op==MintOp::kCallInd;
        Fact fact=value(instruction.use[0]);Fact tagged=fact;
        const bool arm=f_.arch==Arch::kArm32 || f_.arch==Arch::kThumb;
        if(arm && instruction.use[0]<f_.values.size()){
            const auto& definition=f_.values[instruction.use[0]];
            if(definition.def==SsaDef::kInsn && definition.defIndex<f_.insns.size()){
                const auto& operation=f_.insns[definition.defIndex];
                if(operation.op==MintOp::kAnd){
                    const Fact& left = value(operation.use[0]);
                    const Fact& right = value(operation.use[1]);
                    if(right.values.size()==1 && right.values.front()==(mask(image_.pointerSize())&~u64{1}) && !right.unknown){tagged=left;fact.provenance|=kInterworking;}
                    else if(left.values.size()==1 && left.values.front()==(mask(image_.pointerSize())&~u64{1}) && !left.unknown){tagged=right;fact.provenance|=kInterworking;}
                }
            }
        }
        site.complete=report.converged && !fact.unknown && !fact.values.empty();
        const bool thumb=f_.arch==Arch::kThumb && !site.call && staysInThumb(image_,site.address);
        for(u64 raw:tagged.values){
            const Address address=image_.canonicalAddress(raw);const Arch mode=arm?((raw&1)||thumb?Arch::kThumb:Arch::kArm32):image_.architectureAt(address);
            ArchitectureDescription description;
            if(!image_.holdsCode(address) || !architectureDescription(mode,&description) || address%description.instructionAlignment!=0){site.complete=false;continue;}
            site.targets.push_back({address,raw,mode});
        }
        std::sort(site.targets.begin(),site.targets.end(),[](const auto& a,const auto& b){return a.address<b.address || (a.address==b.address && static_cast<u8>(a.decodeArch)<static_cast<u8>(b.decodeArch));});
        site.targets.erase(std::unique(site.targets.begin(),site.targets.end(),[](const auto& a,const auto& b){return a.address==b.address && a.decodeArch==b.decodeArch;}),site.targets.end());
        for(size_t n=1;n<site.targets.size();++n)if(site.targets[n-1].address==site.targets[n].address && site.targets[n-1].decodeArch!=site.targets[n].decodeArch)site.complete=false;
        if(site.targets.empty())site.complete=false;
        site.dependencies=fact.dependencies;
        for(const auto pair:{std::pair<u32,const char*>{kLiteral,"constant"},{kPhi,"phi finite-set union"},{kArithmetic,"width-correct address arithmetic"},{kReadOnly,"immutable file-backed load"},{kRelocation,"loader relocation resolution"},{kSelection,"bounded select"},{kInterworking,"ARM interworking pointer tag"}})
            if(fact.provenance&pair.first)site.provenance.emplace_back(pair.second);
        site.confidence=site.complete?IndirectFlowConfidence::kProven:(site.targets.empty()?IndirectFlowConfidence::kUnknown:IndirectFlowConfidence::kPartial);
        site.reason=site.complete?"all paths have bounded proven executable targets":(!report.converged?"finite-set work limit reached":"unknown path, mutable memory, unsupported operation or invalid target");
        ImportBinding import;
        // A stub of position-independent code for 32-bit x86 finds its slot through a register that its caller has set.
        if(fact.slot==kNoAddress && !site.call && !site.complete && image_.importedCallee(f_.entry,&import))fact.slot=import.slot;
        if(report.converged && fact.slot!=kNoAddress && image_.importBehind(fact.slot,&import)) {
            char slot[32];std::snprintf(slot,sizeof(slot),"0x%llx",static_cast<unsigned long long>(fact.slot));
            site.importSlot=fact.slot;
            site.reason="the loader fills slot "+std::string(slot)+" with the address of "+image_.sourceName(import.name)+(import.library.empty()?"":" ("+import.library+")");
        }
        // A jump with one known target is like a direct one.
        if(o_.leaves && report.converged && !site.call && site.importSlot==kNoAddress && (!site.complete || site.targets.size()>1)) {
            IndirectFlowSources from;
            if(site.complete)for(const auto& target:site.targets)from.code.push_back(target.address);
            site.pointerExit=(site.complete || fromPointers(instruction.use[0],&from)) && o_.leaves(instruction.address,from);
        }
        report.sites.push_back(std::move(site));
    }
    std::map<u32,size_t> imports;
    for(u32 n=0,at=0;n<f_.insns.size();++n) {
        const auto& instruction=f_.insns[n];
        if(instruction.dead || (instruction.op!=MintOp::kBranchInd && instruction.op!=MintOp::kCallInd))continue;
        if(report.sites[at++].importSlot!=kNoAddress)imports.emplace(n,at-1);
    }
    for(const auto& [instruction,at]:imports)report.sites[at].endsProcess=endsOwnProcess(image_,f_,instruction,[&](u32 index) {
        const auto found=imports.find(index);return found==imports.end()?kNoAddress:report.sites[found->second].importSlot;
    });
    // Clobber definitions block stale register values, but an opaque operation
    // may also change control flow or memory. The evaluator already tracks
    // named undefined values through their uses. An unresolved branch can add
    // predecessors omitted from this CFG, so keep observations partial there.
    bool opaque=false,unclosed=false;
    for(const auto& instruction:f_.insns)if(!instruction.dead){
        opaque|=instruction.op==MintOp::kIntrinsic;
        if(instruction.op==MintOp::kCondBranch){const auto& target=value(instruction.use[1]);if(target.unknown || target.values.empty())unclosed=true;}
    }
    for(const auto& site:report.sites)if(!site.call && !site.complete && !site.pointerExit && site.importSlot==kNoAddress)unclosed=true;
    report.opaque=opaque;
    if(opaque || unclosed)for(auto& site:report.sites)if(site.complete){
        site.complete=false;site.candidate=!site.calls();site.confidence=IndirectFlowConfidence::kPartial;
        site.reason=opaque?"unmodeled side effects may invalidate reaching SSA registers":"unresolved control flow may introduce unknown reaching predecessors";
    }
    *output=std::move(report);return Status::success();
}
}

bool staysInThumb(const ElfImage& image, Address address) {
    const ByteView code = image.memory().viewAt(address, 4);
    if (code.size() < 2) return false;
    const unsigned first = code.data()[0] | code.data()[1] << 8;
    if ((first & 0xfd87) == 0x4487) return true;
    return (first & 0xfff0) == 0xe8d0 && code.size() == 4 && code.data()[3] == 0xf0 && (code.data()[2] & 0xe0) == 0;
}

bool foldIntegerBinary(MintOp op,u64 a,u64 b,u8 width,u8 outputWidth,u64* result){
    a&=mask(width);b&=mask(width);u64 value=0;const unsigned bits=width*8;
    switch(op){
        case MintOp::kAdd:value=a+b;break;case MintOp::kSub:value=a-b;break;case MintOp::kMul:value=a*b;break;
        case MintOp::kAnd:value=a&b;break;case MintOp::kOr:value=a|b;break;case MintOp::kXor:value=a^b;break;
        case MintOp::kEqual:value=a==b;break;case MintOp::kNotEqual:value=a!=b;break;
        case MintOp::kLessU:value=a<b;break;case MintOp::kLessEqU:value=a<=b;break;
        case MintOp::kLessS:value=signedValue(a,width)<signedValue(b,width);break;
        case MintOp::kLessEqS:value=signedValue(a,width)<=signedValue(b,width);break;
        case MintOp::kShl:value=b>=bits?0:a<<b;break;case MintOp::kShrU:value=b>=bits?0:a>>b;break;
        case MintOp::kShrS:{const i64 s=signedValue(a,width);value=b>=bits?(s<0?~u64{0}:0):static_cast<u64>(s>>b);break;}
        case MintOp::kRotL:case MintOp::kRotR:{const unsigned shift=static_cast<unsigned>(b%bits);value=!shift?a:(op==MintOp::kRotL?(a<<shift)|(a>>(bits-shift)):(a>>shift)|(a<<(bits-shift)));break;}
        case MintOp::kDivU:if(!b)return false;value=a/b;break;case MintOp::kRemU:if(!b)return false;value=a%b;break;
        case MintOp::kDivS:case MintOp::kRemS:{const i64 sa=signedValue(a,width),sb=signedValue(b,width);if(!sb)return false;if(sa==std::numeric_limits<i64>::min() && sb==-1)return false;value=static_cast<u64>(op==MintOp::kDivS?sa/sb:sa%sb);break;}
        default:return false;
    }
    *result=value&mask(outputWidth);return true;
}
Status recoverIndirectFlow(const ElfImage& image,const SsaFunction& function,IndirectFlowReport* output,const IndirectFlowOptions& options){
    if(!output || !image.loaded())return Status::error(ErrorCode::kBadFormat,"indirect flow requires a loaded image and output");
    if(options.maxSetSize==0 || options.maxSetSize>256 || options.maxDependencies==0 || options.maxDependencies>4096 ||
       options.maxIterations==0 || options.maxIterations>4096 || options.maxWork==0 || function.values.size()>options.maxValues || function.insns.size()>options.maxInstructions ||
       function.values.size()>4000000 || function.insns.size()>4000000)return Status::error(ErrorCode::kTooLarge,"indirect-flow bounds exceeded");
    for(const auto& instruction:function.insns)for(SsaId id:instruction.use)if(id!=kNoValue && id>=function.values.size())
        return Status::error(ErrorCode::kBadFormat,"indirect-flow SSA operand is out of bounds");
    for(const auto& phi:function.phis){if(phi.args.size()>4000000)return Status::error(ErrorCode::kTooLarge,"indirect-flow phi bounds exceeded");for(SsaId id:phi.args)if(id>=function.values.size())return Status::error(ErrorCode::kBadFormat,"indirect-flow phi operand is out of bounds");}
    return Recovery(image,function,options).run(output);
}
}  // namespace mint
