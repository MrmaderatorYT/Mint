#include "mint/ir/interprocedural_types.h"
#include "mint/base/analysis_budget.h"
#include "mint/ir/registers.h"
#include "mint/ir/dominance.h"
#include "mint/ir/memory_model.h"
#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <tuple>

namespace mint {
namespace {
constexpr i64 kMaxOffset=1024*1024;
constexpr unsigned kPositions=8,kResult=kPositions; // The result stands behind the argument positions.
constexpr size_t kMaxOrigins=8,kMaxPlaces=32,kMaxFields=256;
constexpr u32 kAnywhere=kNoValue;
using Key=std::pair<i64,u8>; // Offset and width.
// Where a body shows a field: in `block`, through a pointer that came by way of the block `way`.
struct Spot {
    u32 block=kAnywhere,way=kAnywhere;RecoveredTypeKind kind=RecoveredTypeKind::kUnknown;
    bool operator==(const Spot& o) const {return block==o.block&&way==o.way&&kind==o.kind;}
};
struct Observation {
    RecoveredTypeKind kind=RecoveredTypeKind::kUnknown;
    bool mixed=false;  // Used as values of different kinds. Then it has none.
    bool stored=false;
    bool bulk=false;   // Moved in a vector register: shows bytes of the object, but not its fields.
    std::set<TypeEvidenceOrigin> origins;
    std::vector<Spot> places;
};
using Fields=std::map<Key,Observation>;
struct Shape {
    bool open=false;     // Too many fields, or offsets that keep growing.
    bool conflict=false; // More than one kind of object behind the pointer.
    Fields fields;
    // Compilers join neighbouring fields when they only copy or initialize them. Such an access
    // names a field when nothing else lies there, and contradicts nothing.
    Fields moves;
    bool usable() const {return !open&&!conflict;}
    bool empty() const {return usable()&&fields.empty()&&moves.empty();}
};
using Shapes=std::map<SsaId,Shape>;
using Summary=std::array<Shape,kPositions+1>;
bool number(RecoveredTypeKind kind){return kind==RecoveredTypeKind::kBoolean||kind==RecoveredTypeKind::kUnsignedInteger||kind==RecoveredTypeKind::kSignedInteger;}
bool differ(RecoveredTypeKind a,RecoveredTypeKind b){return a!=RecoveredTypeKind::kUnknown&&b!=RecoveredTypeKind::kUnknown&&a!=b&&!(number(a)&&number(b));}
i64 endOf(const Key& key){return key.first+key.second;}
bool overlap(const Key& a,const Key& b){return a!=b&&a.first<endOf(b)&&b.first<endOf(a);}
bool within(const Key& inner,const Key& outer){return outer.first<=inner.first&&endOf(inner)<=endOf(outer);}
// Calls `visit` for every field that shares bytes with `key`. Fields have at most 16 bytes.
template<typename Visit> void around(const Fields& fields,const Key& key,Visit visit) {
    for(auto it=fields.lower_bound({key.first-15,0});it!=fields.end()&&it->first.first<endOf(key);++it)if(overlap(it->first,key))visit(*it);
}
void join(Observation& into,const Observation& from) {
    into.mixed|=from.mixed||differ(into.kind,from.kind);
    if(into.mixed)into.kind=RecoveredTypeKind::kUnknown;
    else if(into.kind==RecoveredTypeKind::kUnknown)into.kind=from.kind;
    else if(from.kind!=RecoveredTypeKind::kUnknown&&from.kind!=into.kind)into.kind=RecoveredTypeKind::kUnsignedInteger;
    into.stored|=from.stored;into.bulk&=from.bulk;
    into.origins.insert(from.origins.begin(),from.origins.end());
    while(into.origins.size()>kMaxOrigins)into.origins.erase(std::prev(into.origins.end()));
    for(const auto& place:from.places)if(into.places.size()<kMaxPlaces&&!std::count(into.places.begin(),into.places.end(),place))into.places.push_back(place);
}
bool same(const Fields& a,const Fields& b) {
    return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin(),[](const auto& x,const auto& y) {
        return x.first==y.first&&x.second.kind==y.second.kind&&x.second.mixed==y.second.mixed&&x.second.stored==y.second.stored&&x.second.bulk==y.second.bulk&&x.second.origins.size()==y.second.origins.size()&&
            std::equal(x.second.origins.begin(),x.second.origins.end(),y.second.origins.begin(),[](const auto& p,const auto& q){return p.function==q.function&&p.instruction==q.instruction;});
    });
}
bool same(const Shape& a,const Shape& b){return a.open==b.open&&a.conflict==b.conflict&&same(a.fields,b.fields)&&same(a.moves,b.moves);}
// The fields that explain every access. A compiler reads a part of a field when it needs no more,
// and several fields at once when they fill one register. A pointer or a floating-point number is
// never put together that way, nor is what the code writes as a whole and does not write in parts.
Shape resolve(const Shape& shape) {
    Shape result;result.open=shape.open;result.conflict=shape.conflict;
    if(!result.usable())return result;
    std::set<Key> joined;
    for(const auto& wide:shape.fields) {
        if(wide.second.kind==RecoveredTypeKind::kPointer||wide.second.kind==RecoveredTypeKind::kFloat)continue;
        u32 filled=0;bool parts=false; // Bytes that narrower accesses reach.
        const auto fill=[&](const Key& key){if(within(key,wide.first))filled|=((u32{1}<<key.second)-1)<<(key.first-wide.first.first);};
        around(shape.fields,wide.first,[&](const auto& field){fill(field.first);parts|=within(field.first,wide.first)&&(field.second.stored||!wide.second.stored);});
        around(shape.moves,wide.first,[&](const auto& move){fill(move.first);});
        if(parts&&filled==(u32{1}<<wide.first.second)-1)joined.insert(wide.first);
    }
    for(const auto& field:shape.fields) {
        if(joined.count(field.first))continue;
        bool part=false;
        around(shape.fields,field.first,[&](const auto& other){
            if(joined.count(other.first))return;
            const bool inside=within(field.first,other.first);part|=inside;
            // Nobody writes a part of a field, and none ends inside another one.
            result.conflict|=inside?field.second.stored:!within(other.first,field.first);
        });
        if(!part)result.fields.insert(field);
    }
    for(const auto& move:shape.moves) {
        bool hidden=false;
        around(shape.fields,move.first,[&](const auto& other){hidden|=!joined.count(other.first);});
        around(shape.moves,move.first,[&](const auto& other){hidden|=other.first.second<=move.first.second;});
        if(!hidden)result.moves.insert(move);
    }
    return result;
}
Fields everything(const Shape& view){Fields all=view.fields;all.insert(view.moves.begin(),view.moves.end());return all;}
// What two objects have in common.
Shape meet(const Shape& first,const Shape& second) {
    const Shape a=resolve(first),b=resolve(second);Shape result;
    result.open=a.open||b.open;result.conflict=a.conflict||b.conflict;if(!result.usable())return result;
    for(const auto* side:{&a.fields,&a.moves})for(const auto& field:*side) {
        auto other=b.fields.find(field.first);const bool weak=side==&a.moves&&other==b.fields.end();
        if(other==b.fields.end()&&(other=b.moves.find(field.first))==b.moves.end())continue;
        auto& into=(weak?result.moves:result.fields)[field.first];into=field.second;join(into,other->second);
        // A field can be a pointer in one of them and a number in the other.
        if(field.second.kind==RecoveredTypeKind::kUnknown||other->second.kind==RecoveredTypeKind::kUnknown)into.kind=RecoveredTypeKind::kUnknown;
    }
    return result;
}
// Follows values that are loaded only to be stored again.
class Moves {
public:
    Moves(const SsaFunction& f,const std::vector<MemoryCallInputs>& calls):f_(f),used_(f.values.size(),0),vector_(f.values.size(),0) {
        std::vector<SsaId> queue;
        const auto use=[&](SsaId id){if(id<used_.size()&&!used_[id]){used_[id]=1;queue.push_back(id);}};
        for(const auto& insn:f.insns) {
            if(insn.dead)continue;
            const bool carries=carrier(insn);
            for(unsigned n=0;n<3;++n)if(!(carries&&n==0)&&!(insn.op==MintOp::kStore&&n==1))use(insn.use[n]);
            // A number that changes its width on the way is more than a copy.
            if(insn.op==MintOp::kStore&&insn.use[1]<f.values.size())if(const SsaId from=source(insn.use[1]);f.values[from].storage.size!=f.values[insn.use[1]].storage.size)use(from);
        }
        for(const auto& phi:f.phis)if(!phi.dead)for(auto id:phi.args)use(id);
        for(const auto& item:f.returnValues)use(item.second);
        for(const auto& call:calls)for(unsigned n=0;n<kPositions;++n)if(call.reads>>n&1) {
            use(call.values[n]);if(call.arguments[n].kind==MemoryBaseKind::kSymbolic)use(call.arguments[n].base);
        }
        while(!queue.empty()) {
            const auto& value=f.values[queue.back()];queue.pop_back();
            if(value.def==SsaDef::kInsn&&value.defIndex<f.insns.size()&&carrier(f.insns[value.defIndex]))use(f.insns[value.defIndex].use[0]);
        }
        for(SsaId id=0;id<f.values.size();++id)if(file(f.values[id].storage)) {
            SsaId at=id;for(unsigned n=0;n<kChain&&at<f.values.size();++n){vector_[at]=1;const SsaId next=before(at);if(next==at)break;at=next;}
        }
    }
    bool copied(SsaId id) const {
        const auto& value=f_.values[id=source(id)];
        return value.uses!=0&&!used_[id]&&value.def==SsaDef::kInsn&&value.defIndex<f_.insns.size()&&f_.insns[value.defIndex].op==MintOp::kLoad;
    }
    // Also one that takes several instructions to write.
    bool constant(SsaId id,unsigned depth=0) const {
        const auto& value=f_.values[id];if(value.def==SsaDef::kConstant)return true;
        if(value.def!=SsaDef::kInsn||value.defIndex>=f_.insns.size()||depth>8)return false;
        const auto& insn=f_.insns[value.defIndex];
        switch(insn.op) {
            case MintOp::kCopy:case MintOp::kZeroExt:case MintOp::kSignExt:case MintOp::kTrunc:case MintOp::kAdd:case MintOp::kSub:
            case MintOp::kOr:case MintOp::kAnd:case MintOp::kXor:case MintOp::kShl:case MintOp::kNot:break;
            default:return false;
        }
        return std::all_of(std::begin(insn.use),std::end(insn.use),[&](SsaId from){return from>=f_.values.size()||constant(from,depth+1);});
    }
    // The load whose bits this value changes, or kNoValue. `flags |= 1` touches one byte of a
    // wide field when that is enough.
    u32 changed(SsaId id) const {
        const auto& value=f_.values[source(id)];if(value.def!=SsaDef::kInsn||value.defIndex>=f_.insns.size())return kNoValue;
        const auto& insn=f_.insns[value.defIndex];
        if(insn.op!=MintOp::kOr&&insn.op!=MintOp::kAnd&&insn.op!=MintOp::kXor)return kNoValue;
        for(unsigned n=0;n<2;++n)if(insn.use[n]<f_.values.size()&&insn.use[1-n]<f_.values.size()&&constant(insn.use[1-n])) {
            const auto& from=f_.values[source(insn.use[n])];
            if(from.def==SsaDef::kInsn&&from.defIndex<f_.insns.size()&&f_.insns[from.defIndex].op==MintOp::kLoad)return from.defIndex;
        }
        return kNoValue;
    }
    bool vector(SsaId id) const {
        for(unsigned n=0;n<kChain;++n){if(vector_[id])return true;const SsaId next=before(id);if(next==id)break;id=next;}
        return false;
    }
private:
    static constexpr unsigned kChain=4;
    const SsaFunction& f_;std::vector<u8> used_,vector_;
    static bool carrier(const SsaInsn& insn){return insn.op==MintOp::kCopy||insn.op==MintOp::kZeroExt||insn.op==MintOp::kTrunc;}
    SsaId before(SsaId id) const {
        const auto& value=f_.values[id];
        if(value.def!=SsaDef::kInsn||value.defIndex>=f_.insns.size()||!carrier(f_.insns[value.defIndex]))return id;
        const SsaId from=f_.insns[value.defIndex].use[0];return from<f_.values.size()?from:id;
    }
    SsaId source(SsaId id) const {for(unsigned n=0;n<kChain;++n){const SsaId next=before(id);if(next==id)break;id=next;}return id;}
    bool file(const Varnode& at) const {
        if(!at.isRegister())return false;
        switch(f_.arch) {
            case Arch::kAArch64:return at.offset>=arm64::kV0&&at.offset<arm64::kFpsr;
            case Arch::kX86_32:case Arch::kX86_64:return at.offset>=x86::kXmm0;
            case Arch::kArm32:case Arch::kThumb:return at.offset>=arm32::kV0;
            default:return false;
        }
    }
};
// The innermost loop around every block, named by its first block, and the loop around that one.
struct Loops {
    std::vector<u32> of,around;
    Loops()=default;
    explicit Loops(const Dominance& d):of(d.rpoIndex.size(),kNoValue),around(of) {
        for(auto first=d.rpo.rbegin();first!=d.rpo.rend();++first) { // Inner loops before outer ones.
            std::vector<u32> queue;
            for(const u32 from:d.predecessors[*first])if(d.reachable(from)&&d.dominates(*first,from))queue.push_back(from);
            if(!queue.empty())of[*first]=*first;
            while(!queue.empty()) {
                u32 at=queue.back();queue.pop_back();
                if(of[at]==kNoValue)of[at]=*first;
                else {
                    for(at=of[at];around[at]!=kNoValue;)at=around[at];
                    if(at==*first)continue;
                    around[at]=*first;
                }
                for(const u32 from:d.predecessors[at])if(d.reachable(from))queue.push_back(from);
            }
        }
    }
    u32 common(u32 a,u32 b) const {
        for(u32 x=of[a];x!=kNoValue;x=around[x])for(u32 y=of[b];y!=kNoValue;y=around[y])if(x==y)return x;
        return kNoValue;
    }
};
struct Node {
    const SsaFunction* body=nullptr;std::shared_ptr<const SsaFunction> owner;
    const MemoryAnalysis* memory=nullptr;std::shared_ptr<const MemoryAnalysis> ownMemory;
    std::array<SsaId,kPositions> parameters;
    std::shared_ptr<const PointerBases> bases; // Not for the strict analysis.
    std::map<SsaId,std::pair<SsaId,i64>> back; // Results that are an argument without a value, and how far behind it.
    std::vector<MemoryCallInputs> calls;       // Those that say something about an object that counts here.
    std::vector<std::pair<u32,SsaId>> results; // Blocks that return and the values they return,
    std::vector<Address> tails;                // functions that return in place of this one,
    std::set<SsaId> returned,again;            // bases of what can be returned, results of the function itself.
    Shapes local;
    std::vector<std::vector<u32>> edges;       // Where the path goes on after a block, also when a call throws.
    Dominance dominance;
    Loops loops;
    std::array<bool,kPositions+1> allowed;
    bool declared=false,ready=false;
    struct Way {std::vector<u8> seen;size_t work=0;u64 run=0;};
    mutable std::map<std::array<u32,3>,Way> ways; // What `Recovery::after` found.
};
// A function in the question of one root.
struct Member {
    std::shared_ptr<const Node> node;u64 number=0; // Equal numbers mean the same node.
    bool solved=true,complete=false;
    std::shared_ptr<const Summary> summary;u64 version=0; // Equal versions mean the same summary.
};
bool identical(const Fields& a,const Fields& b) {
    return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin(),[](const auto& x,const auto& y) {
        const auto same=[](const TypeEvidenceOrigin& p,const TypeEvidenceOrigin& q){return p.function==q.function&&p.instruction==q.instruction;};
        const Observation &p=x.second,&q=y.second;
        return x.first==y.first&&p.kind==q.kind&&p.mixed==q.mixed&&p.stored==q.stored&&p.bulk==q.bulk&&p.places==q.places&&
            std::equal(p.origins.begin(),p.origins.end(),q.origins.begin(),q.origins.end(),same);
    });
}
bool identical(const Summary& a,const Summary& b) {
    return std::equal(a.begin(),a.end(),b.begin(),[](const Shape& x,const Shape& y){return x.open==y.open&&x.conflict==y.conflict&&identical(x.fields,y.fields)&&identical(x.moves,y.moves);});
}
using Version=std::pair<std::shared_ptr<const Summary>,u64>;
constexpr size_t kKeptSolutions=8,kKeptVersions=32; // Of one callee.
}

struct CalleeCache::Types {
    // What a group of callees that call each other shows, or a callee by itself.
    struct Solution {
        std::vector<u64> inputs; // The nodes, and the summary of each callee outside of the group.
        std::vector<Version> members;size_t work=0;u64 used=0;
    };
    struct Callee {
        std::weak_ptr<const MemoryAnalysis> memory;std::shared_ptr<const Node> node;u64 number=0;size_t work=0;
        std::vector<Solution> solutions; // With this callee as the first of its group.
    };
    // One that was looked at by itself. Without a node the model does not apply to it.
    struct Caller {std::weak_ptr<const SsaFunction> function;std::shared_ptr<const Node> node;size_t work=0;bool known=false;};
    struct Versions {std::weak_ptr<const SsaFunction> function;std::vector<Version> known;};
    std::map<const MemoryAnalysis*,Callee> callees;
    std::map<const SsaFunction*,Caller> callers;
    std::map<const SsaFunction*,Versions> versions;
    u64 number=0,run=0,solved=0,reused=0;
    // Another object can lie where a forgotten one was.
    template<typename T> static bool names(const std::weak_ptr<const T>& a,const std::shared_ptr<const T>& b){return !a.owner_before(b)&&!b.owner_before(a);}
    void trim() {
        ++run;
        for(auto it=callees.begin();it!=callees.end();)it=it->second.memory.expired()?callees.erase(it):std::next(it);
        for(auto it=callers.begin();it!=callers.end();)it=it->second.function.expired()?callers.erase(it):std::next(it);
        for(auto it=versions.begin();it!=versions.end();)it=it->second.function.expired()?versions.erase(it):std::next(it);
    }
};
CalleeCache::Statistics CalleeCache::typeStatistics() const {
    Statistics result;if(!types)return result;
    result.functions=types->callees.size()+types->callers.size();result.solved=types->solved;result.reused=types->reused;
    for(const auto& item:types->callees)result.results+=item.second.solutions.size();
    return result;
}

namespace {
class Recovery {
public:
    Recovery(const SsaFunction& root,const TypeRecovery& types,const MemoryAnalysis* memory,const MemoryFunctionResolver& functions,const InterproceduralTypeOptions& options)
        :root_(root),types_(types),memory_(memory),functions_(functions),options_(options),model_(memory&&memory->convention&&memory->matches(root)),
        kept_(options.model.cache&&options.model.cache->types?options.model.cache->types:std::make_shared<CalleeCache::Types>()),known_(*kept_) {
        if(options.model.cache)options.model.cache->types=kept_;
        known_.trim();
    }
    bool limited=false;
    std::map<Address,Member> nodes;
    bool model() const {return model_;}
    bool tick(size_t count=1){work_+=count;if(work_<=std::min<size_t>(options_.maxWork,2000000))return true;limited=true;return false;}
    int parameter(const Node& node,SsaId base) const {
        for(unsigned n=0;n<kPositions;++n)if(node.parameters[n]==base&&base!=kNoValue)return static_cast<int>(n);
        return -1;
    }
    // The object that one pointer value names, how far into it an address goes, and the block the
    // pointer came through when it could have been null.
    struct Place {SsaId base=kNoValue;i64 offset=0;u32 way=kAnywhere;explicit operator bool() const {return base!=kNoValue;}};
    // The strict analysis vouches only for registers as they were at entry. Under the calling
    // convention every value keeps its identity, also one without an address in the memory model,
    // like the point where two pointers meet.
    Place place(const Node& node,const MemoryAddress& address,SsaId value=kNoValue) const {
        const auto& f=*node.body;Place at;
        if(node.bases&&value<f.values.size()) {
            if(!node.bases->find(value,&at.base,&at.offset,&at.way))return {};
            if(const auto back=node.back.find(at.base);back!=node.back.end()){at.base=back->second.first;at.offset+=back->second.second;}
            return at;
        }
        // Without one value: stores on several ways put the same address there.
        at.base=address.base;at.offset=address.offset;
        if(address.kind!=MemoryBaseKind::kSymbolic||at.base>=f.values.size()||at.base==node.memory->roundedStack||at.offset>kMaxOffset||at.offset<-kMaxOffset)return {};
        if(node.memory->convention)return at;
        const auto& base=f.values[at.base];
        return base.def==SsaDef::kEntry&&base.storage.isRegister()&&base.storage.offset<=arm64::kXn(28)&&base.storage.offset%8==0?at:Place{};
    }
    Place place(const Node& node,SsaId value) const {return value<node.memory->values.size()?place(node,node.memory->values[value],value):Place{};}
    // An argument that a body hands on without a look at it has no value there. It gets a name
    // behind the values: callers learn from it, and nothing in the body does.
    static SsaId unseen(const Node& node,unsigned position){return static_cast<SsaId>(node.body->values.size()+position);}
    Place argument(const Node& node,const MemoryCallInputs& call,unsigned position) const {
        if(call.passed[position]>=kPositions)return place(node,call.arguments[position],call.values[position]);
        Place at;at.base=unseen(node,call.passed[position]);return at;
    }
    bool insert(Shape& shape,i64 offset,u8 width,const Observation& observation,bool move=false) {
        if(!tick())return false;
        if(shape.open)return true;
        if(!width||width>16||offset>kMaxOffset-width||offset<-kMaxOffset)return open(shape);
        const Key key{offset,width};
        auto& fields=move&&!shape.fields.count(key)?shape.moves:shape.fields;
        auto found=fields.find(key);
        if(found==fields.end()) {
            if(shape.fields.size()+shape.moves.size()>=std::min(options_.maxFields,kMaxFields))return open(shape);
            found=fields.emplace(key,observation).first;
        } else join(found->second,observation);
        if(!move)if(const auto weak=shape.moves.find(key);weak!=shape.moves.end()){join(found->second,weak->second);shape.moves.erase(weak);}
        return true;
    }
    // Adds the fields that another view of the object shows. It starts `displacement` bytes behind
    // the pointer of `target`. They are shown in `block`, through a pointer that came by `way`.
    bool merge(Shape& target,const Shape& source,i64 displacement=0,u32 block=kAnywhere,u32 way=kAnywhere) {
        if(!tick())return false;
        target.open|=source.open;target.conflict|=source.conflict;
        for(const auto* side:{&source.fields,&source.moves})for(const auto& field:*side) {
            if(field.second.bulk)continue;
            Observation seen=field.second;seen.places={{block,way,seen.kind}};
            if(!insert(target,field.first.first+displacement,field.first.second,seen,side==&source.moves))return false;
        }
        return true;
    }
    // Only what a body shows on paths through all of `blocks` says something about the object
    // that `base` names there.
    bool along(const Node& node,SsaId base,const Shape& source,const std::vector<u32>& blocks,i64 displacement,Shape* target) {
        target->open|=source.open;target->conflict|=source.conflict;
        const auto counts=[&](const Spot& spot){return std::all_of(blocks.begin(),blocks.end(),[&](u32 block){return together(node,base,spot.block,block,false)&&together(node,base,spot.way,block,false);});};
        for(const auto* side:{&source.fields,&source.moves})for(const auto& field:*side) {
            if(field.second.bulk||std::none_of(field.second.places.begin(),field.second.places.end(),counts))continue;
            Observation seen=field.second;seen.places={{kAnywhere,kAnywhere,seen.kind}};
            if(!insert(*target,field.first.first+displacement,field.first.second,seen,side==&source.moves))return false;
        }
        return true;
    }
    // The block that gives a value to `id`, or kAnywhere for one that is there from the start.
    static u32 maker(const Node& node,SsaId id) {
        const auto& f=*node.body;if(id>=f.values.size())return kAnywhere;
        const auto& value=f.values[id];
        if(value.def==SsaDef::kPhi)return value.defIndex<f.phis.size()?f.phis[value.defIndex].block:kAnywhere;
        return value.def==SsaDef::kInsn&&value.defIndex<f.insns.size()?f.insns[value.defIndex].block:kAnywhere;
    }
    // Blocks that a path reaches from `block` without going into `made` or `first`. Nothing says
    // where the rounds of a loop with two entrances begin, so its way back does not count.
    const std::vector<u8>& after(const Node& node,u32 block,u32 made,u32 first) {
        const auto known=node.ways.try_emplace({block,made,first}).first;auto& way=known->second;auto& seen=way.seen;
        if(!seen.empty()) {
            if(way.run!=known_.run){way.run=known_.run;tick(way.work);} // Found for another root.
            return seen;
        }
        const size_t start=work_;
        const auto& order=node.dominance;seen.assign(node.body->blocks.size(),0);std::vector<u32> queue{block};
        while(!queue.empty()&&tick()) {
            const u32 from=queue.back();queue.pop_back();
            for(const u32 next:node.edges[from]) {
                if(next>=seen.size()||next==made||next==first||seen[next]||(order.rpoIndex[next]<=order.rpoIndex[from]&&!order.dominates(next,from)))continue;
                seen[next]=1;queue.push_back(next);
            }
        }
        way.run=known_.run;way.work=work_-start;
        if(limited){cut_=std::move(seen);node.ways.erase(known);return cut_;}
        return seen;
    }
    // True when a path runs through both blocks while the pointer keeps its value: it is the same
    // object. With `once` the blocks have to lie in one round of the loops around both.
    bool together(const Node& node,SsaId base,u32 a,u32 b,bool once) {
        if(a==kAnywhere||b==kAnywhere||a==b)return true;
        const u32 made=maker(node,base),first=once?node.loops.common(a,b):kNoValue;
        return after(node,a,made,first)[b]||after(node,b,made,first)[a];
    }
    bool together(const Node& node,SsaId base,const Spot& a,const Spot& b,bool once) {
        return together(node,base,a.block,b.block,once)&&together(node,base,a.way,b.block,once)&&
            together(node,base,a.block,b.way,once)&&together(node,base,a.way,b.way,once);
    }
    // Code that no path runs through together can handle different kinds of objects, also in
    // different rounds of a loop. When it sees the same bytes in different ways, it does.
    void settle(const Node& node,SsaId base,Shape& shape) {
        if(!shape.usable())return;
        const auto apart=[&](const Observation& a,const Observation& b,bool kinds) {
            bool any=false;
            for(const auto& x:a.places)for(const auto& y:b.places) {
                if(kinds&&!differ(x.kind,y.kind))continue;
                if(together(node,base,x,y,true))return false;
                any=true;
            }
            return any;
        };
        for(const auto& field:shape.fields) {
            shape.conflict|=field.second.mixed&&apart(field.second,field.second,true);
            around(shape.fields,field.first,[&](const auto& other){if(field.first<other.first&&!shape.conflict)shape.conflict=apart(field.second,other.second,false);});
            if(shape.conflict)return;
        }
    }
    void start() {
        if(!model_){discover(root_.entry,0);return;}
        nodes[root_.entry];std::vector<Address> queue{root_.entry};
        for(size_t n=0;n<queue.size();++n) {
            auto& member=nodes.at(queue[n]);
            if(n)load(&member,queue[n],options_.bodies->at(queue[n]));
            else {const auto root=std::make_shared<Node>();root->body=&root_;root->memory=memory_;prepare(*root,queue[n]);member.node=root;}
            if(limited)return;
            member.solved=!member.node->ready;
            for(const auto& call:member.node->calls)if(options_.bodies&&options_.bodies->count(call.target)&&nodes.try_emplace(call.target).second)queue.push_back(call.target);
        }
    }
    void solve() {
        std::map<Address,size_t> index,low;std::set<Address> active;std::vector<Address> stack;size_t next=0;
        std::function<void(Address)> visit=[&](Address target) {
            index[target]=low[target]=next++;stack.push_back(target);active.insert(target);
            for(const auto& call:nodes.at(target).node->calls) {
                const auto found=nodes.find(call.target);if(found==nodes.end()||found->second.solved)continue;
                if(!index.count(call.target)){visit(call.target);low[target]=std::min(low[target],low[call.target]);}
                else if(active.count(call.target))low[target]=std::min(low[target],index[call.target]);
            }
            if(low[target]!=index[target])return;
            std::vector<Address> component;
            do{component.push_back(stack.back());active.erase(stack.back());stack.pop_back();}while(component.back()!=target);
            solveComponent(component);
        };
        for(const auto& item:nodes)if(!item.second.solved&&!index.count(item.first))visit(item.first);
    }
    // Fields that the callees of a body show behind its values. With `provenance` the body is the
    // root, and only values that it goes on to use count.
    template<typename Known> bool observe(const Node& node,Known known,Shapes* shapes,std::vector<TypeCallEvidence>* provenance=nullptr) {
        for(const auto& call:node.calls) {
            if(!tick())return false;
            const Summary* source=known(call.target);if(!source)continue; // Missing/indirect bodies provide no type evidence.
            for(unsigned from=0;from<=kResult;++from) {
                const auto& shape=(*source)[from];if(shape.empty())continue;
                if(from==kResult&&(call.result>=node.memory->values.size()||(provenance&&!used(call.result))))continue;
                const Place binding=from==kResult?place(node,call.result):argument(node,call,from);
                if(!binding||(provenance&&binding.base>=node.memory->values.size()))continue;
                // Declared parameters already have a type; hypotheses never add to it.
                if(node.declared&&provenance&&parameter(node,binding.base)>=0)continue;
                if(!merge((*shapes)[binding.base],shape,binding.offset,node.body->insns[call.instruction].block,binding.way))return false;
                if(provenance)provenance->push_back({call.target,node.body->insns[call.instruction].address,from==kResult?0:from,binding.base,binding.offset,
                    from==kResult?TypeCallEvidence::Kind::kResult:TypeCallEvidence::Kind::kArgument});
            }
        }
        return true;
    }
    // What the direct callers show behind the arguments of the root.
    bool collectCallers(const Node& root,Shapes* shapes,std::vector<TypeCallEvidence>* provenance) {
        if(!model_||!options_.callers||!functions_||root.declared)return true;
        std::vector<Address> callers;try{callers=options_.callers(root_.entry);}catch(...){return true;}
        std::sort(callers.begin(),callers.end());callers.erase(std::unique(callers.begin(),callers.end()),callers.end());
        // Somebody else has to call a function first that seems to be called by itself only.
        if(callers.empty()||callers.size()>options_.maxCallers||(callers.size()==1&&callers[0]==root_.entry))return true;
        std::array<Shape,kPositions> common;std::array<bool,kPositions> open{},first;first.fill(true);
        for(unsigned n=0;n<kPositions;++n)open[n]=root.parameters[n]<root.memory->values.size()&&used(root.parameters[n]);
        std::vector<TypeCallEvidence> sites;
        for(const auto entry:callers) {
            if(std::none_of(open.begin(),open.end(),[](bool value){return value;}))return true;
            std::shared_ptr<const SsaFunction> owner;std::shared_ptr<const Node> other;const Node* caller=&root;
            if(entry!=root_.entry) {
                try{owner=functions_(entry);}catch(...){}
                if(!owner||owner->entry!=entry||owner->byteOrder!=root_.byteOrder||owner->windowsAbi!=root_.windowsAbi||!tick(owner->values.size()))return !limited;
                other=byItself(entry,owner);if(limited)return false;
                if(!other||!other->ready)return true;
                caller=other.get();
            }
            if(caller->memory->calls.size()>=4096)return true; // The list of calls is cut there.
            bool found=false;
            for(const auto& call:caller->memory->inputs)if(call.target==root_.entry) {
                found=true;
                for(unsigned n=0;n<kPositions;++n) {
                    if(!open[n])continue;
                    const auto& given=call.arguments[n];
                    if(given.kind==MemoryBaseKind::kAbsolute&&!given.absolute)continue; // Null points nowhere.
                    const Place at=argument(*caller,call,n);
                    if(caller==&root&&at.base==root.parameters[n]&&!at.offset)continue;
                    // A parameter that a declaration calls a number shows no object.
                    const int own=at?parameter(*caller,at.base):-1;const bool number=own>=0&&!caller->allowed[own];
                    const auto object=at&&!number?caller->local.find(at.base):caller->local.end();Shape shape;
                    if(object!=caller->local.end()) {
                        Shape all=object->second;settle(*caller,at.base,all);
                        if(!along(*caller,at.base,all,{caller->body->insns[call.instruction].block,at.way},-at.offset,&shape))return false;
                    }
                    // A site that shows nothing could pass an object of any other kind.
                    if(shape.empty()||!resolve(shape).usable()){open[n]=false;continue;}
                    common[n]=first[n]?std::move(shape):meet(common[n],shape);first[n]=false;
                    if(common[n].empty())open[n]=false;
                    sites.push_back({root_.entry,caller->body->insns[call.instruction].address,n,root.parameters[n],at.offset,TypeCallEvidence::Kind::kCaller});
                }
            }
            if(!found)return true; // Reaches the function in a way that shows no arguments.
        }
        for(unsigned n=0;n<kPositions;++n)if(open[n]&&!first[n])(*shapes)[root.parameters[n]]=std::move(common[n]);
        for(auto& site:sites)if(open[site.argument])provenance->push_back(std::move(site));
        return true;
    }
private:
    const SsaFunction& root_;const TypeRecovery& types_;const MemoryAnalysis* memory_;const MemoryFunctionResolver& functions_;const InterproceduralTypeOptions& options_;
    const bool model_;
    const std::shared_ptr<CalleeCache::Types> kept_;CalleeCache::Types& known_;
    size_t work_=0,values_=0,instructions_=0;
    std::vector<u8> used_,cut_;
    bool open(Shape& shape){if(model_){shape.open=true;return true;}limited=true;return false;}
    // Bodies for the strict analysis. It has no list of them, and it exports nothing when one is
    // missing because of a bound: the cut could hide the edge that closes a recursion.
    void discover(Address entry,size_t depth) {
        if(nodes.count(entry))return;
        if(nodes.size()>=std::min<size_t>(options_.maxFunctions,64)||depth>=std::min(options_.maxDepth,budget::limits().typeDepth)||!tick()){limited=true;return;}
        const auto own=std::make_shared<Node>();auto& node=*own;auto& member=nodes[entry];member.node=own;
        try {node.owner=entry==root_.entry?std::shared_ptr<const SsaFunction>(&root_,[](const SsaFunction*){}):functions_(entry);}catch(...){return;}
        node.body=node.owner.get();
        if(!node.body||node.body->entry!=entry||node.body->arch!=Arch::kAArch64||node.body->byteOrder!=root_.byteOrder)return;
        const auto& f=*node.body;
        if(f.blocks.empty()||f.values.size()>32768||f.insns.size()>8192||f.phis.size()>32768||f.blocks.size()>512||
            f.values.size()>250000-values_||f.insns.size()>250000-instructions_){limited=true;return;}
        size_t links=0;
        const auto take=[&](size_t count){if(count>4000000-links){limited=true;return false;}links+=count;return true;};
        for(const auto& insn:f.insns)if(!take(insn.clobbers.size()))return;
        for(const auto& phi:f.phis)if(!take(phi.args.size()))return;
        for(const auto& block:f.blocks)if(!take(block.successors.size())||!take(block.predecessors.size())||!take(block.phis.size()))return;
        values_+=f.values.size();instructions_+=f.insns.size();
        // Charge graph size before verification/local recovery, independently of
        // the reused memory/binding analyses' own hard bounds.
        if(!tick(f.values.size()+f.insns.size()+f.phis.size())||!f.verify().empty())return;
        if(entry==root_.entry&&memory_&&memory_->matches(f))node.memory=memory_;
        else {const auto memory=std::make_shared<MemoryAnalysis>();if(!analyzeMemory(f,memory.get()).ok())return;node.ownMemory=memory;node.memory=memory.get();}
        prepare(node,entry);if(limited)return;
        member.solved=!node.ready;
        for(const auto& call:std::vector<MemoryCallInputs>(node.calls))discover(call.target,depth+1);
    }
    // Whether the root looks at a value itself, returns it or hands it to a function that looks at
    // it. A phi that nobody needs is no use: every register that a call could read has one.
    bool used(SsaId id) {
        if(used_.empty()) {
            const Node& root=*nodes.at(root_.entry).node;used_.assign(root_.values.size(),0);std::vector<SsaId> queue;
            const auto use=[&](SsaId value){if(value<used_.size()&&!used_[value]){used_[value]=1;queue.push_back(value);}};
            for(const auto& insn:root_.insns)if(!insn.dead)for(const SsaId value:insn.use)use(value);
            for(const auto& item:root.results)use(item.second);
            for(const auto& call:root.calls)for(unsigned n=0;n<kPositions;++n)if(call.reads>>n&1) {
                use(call.values[n]);if(call.arguments[n].kind==MemoryBaseKind::kSymbolic)use(call.arguments[n].base);
            }
            while(!queue.empty()) {
                const SsaId id=queue.back();queue.pop_back();const auto& value=root_.values[id];
                // Every load of a stack argument is another value, and the first one names it.
                if(root.memory->values[id].kind==MemoryBaseKind::kSymbolic)use(root.memory->values[id].base);
                if(value.def==SsaDef::kPhi&&value.defIndex<root_.phis.size())for(const SsaId from:root_.phis[value.defIndex].args)use(from);
            }
        }
        return used_[id]!=0;
    }
    // What a callee shows by itself, and the work for that.
    void load(Member* member,Address entry,const MemoryBody& body) {
        auto& callee=known_.callees[body.memory.get()];
        if(callee.node&&known_.names(callee.memory,body.memory))tick(callee.work);
        else {
            const size_t start=work_;const auto node=std::make_shared<Node>();node->body=body.function.get();node->memory=body.memory.get();
            callee={};prepare(*node,entry);if(limited)return;
            callee.memory=body.memory;callee.node=node;callee.number=++known_.number;callee.work=work_-start;
        }
        member->node=callee.node;member->number=callee.number;
    }
    // A caller without its callees, unless the stack pointer after a call depends on them. Null where the model does not apply.
    std::shared_ptr<const Node> byItself(Address entry,const std::shared_ptr<const SsaFunction>& body) {
        const bool alone=root_.arch!=Arch::kX86_32;
        auto& caller=known_.callers[body.get()];
        if(alone&&caller.known&&known_.names(caller.function,body)){tick(caller.work);return caller.node;}
        const size_t start=work_;caller={};
        auto options=options_.model;options.bodies=nullptr;options.convention=true;if(alone)options.functions={};
        std::shared_ptr<Node> node;const auto memory=std::make_shared<MemoryAnalysis>();
        if(analyzeMemory(*body,memory.get(),options).ok()&&memory->convention) {
            node=std::make_shared<Node>();node->body=body.get();node->ownMemory=memory;node->memory=memory.get();
            prepare(*node,entry,true);
        }
        if(alone&&!limited)caller={body,node,work_-start,true};
        return node;
    }
    // Accesses, calls and declarations of one body.
    void prepare(Node& node,Address entry,bool accessesOnly=false) {
        const auto& f=*node.body;node.parameters.fill(kNoValue);node.allowed.fill(true);node.allowed[kResult]=node.memory->convention;
        std::vector<u8> priorEffects;
        if(node.memory->convention) {
            node.parameters=node.memory->parameters;node.calls=node.memory->inputs;node.bases=std::make_shared<PointerBases>(f,node.memory);
            for(unsigned n=0;n<kPositions;++n)if(node.parameters[n]==kNoValue)node.parameters[n]=unseen(node,n);
            // Callers learn from such an argument what the body does with it once a callee returned
            // it. In the root the result keeps its own layout, because the argument shows none.
            if(entry!=root_.entry)for(const auto& call:node.calls) {
                const auto effect=std::find_if(node.memory->calls.begin(),node.memory->calls.end(),[&](const MemoryCallEffect& item){return item.instruction==call.instruction;});
                if(effect==node.memory->calls.end()||effect->result.kind!=MemoryCallResult::Kind::kArgument||effect->result.argument>=kPositions||call.result>=f.values.size())continue;
                if(const u8 position=call.passed[effect->result.argument];position<kPositions)node.back[call.result]={unseen(node,position),effect->result.offset};
            }
        }
        else {
            if(!bindAapcs64CallInputs(f,node.memory,&node.calls,&priorEffects).ok()){limited=true;return;}
            for(SsaId id=0;id<f.values.size();++id) {
                const auto& value=f.values[id];
                if(value.def==SsaDef::kEntry&&value.storage.isRegister()&&value.storage.size==8&&value.storage.offset<=arm64::kXn(7)&&value.storage.offset%8==0)node.parameters[value.storage.offset/8]=id;
            }
        }
        if(!tick(f.insns.size()))return;
        TypeRecovery own;const bool known=model_&&entry==root_.entry;
        if(!known&&!recoverTypes(f,&own,node.memory).ok())return;
        const TypeRecovery& types=known?types_:own;
        if(options_.prototypes&&!declare(node,entry))return;
        for(const auto& block:f.blocks) {
            node.edges.push_back(block.successors);
            for(const auto& edge:block.exceptionSuccessors)node.edges.back().push_back(edge.target);
        }
        node.dominance=computeDominance(f);const auto& dominance=node.dominance;node.loops=Loops(dominance);
        const Moves moves(f,node.calls);
        for(const auto& access:node.memory->accesses) {
            if(!tick())return;
            if(access.instruction>=f.insns.size())continue;
            const auto& insn=f.insns[access.instruction];
            const Place at=place(node,access.address,insn.use[0]);if(!at)continue;
            if(!dominance.reachable(insn.block)||(!priorEffects.empty()&&priorEffects[access.instruction])||(insn.op!=MintOp::kLoad&&insn.op!=MintOp::kStore))continue;
            const auto value=access.store?insn.use[1]:insn.dest;
            if(value>=types.values.size())continue;
            const bool constant=moves.constant(value);
            Observation observation;observation.kind=constant?RecoveredTypeKind::kUnknown:types.values[value].kind;observation.stored=access.store;
            if(const u32 read=access.store?moves.changed(value):kNoValue;read<node.memory->accessByInstruction.size()&&node.memory->accessByInstruction[read]<node.memory->accesses.size()) {
                const auto& before=node.memory->accesses[node.memory->accessByInstruction[read]];const Place from=place(node,before.address,f.insns[read].use[0]);
                if(from.base==at.base&&from.offset==at.offset&&before.width==access.width)observation.stored=false;
            }
            observation.origins.insert({entry,insn.address});observation.places.push_back({insn.block,at.way,observation.kind});
            const bool move=constant||access.width==16||(observation.kind==RecoveredTypeKind::kUnknown&&moves.copied(value));
            observation.bulk=move&&(access.width==16||moves.vector(value));
            if(!insert(node.local[at.base],at.offset,access.width,observation,move))return;
        }
        node.ready=true;if(accessesOnly)return;
        for(const auto& insn:f.insns)if(!insn.dead&&dominance.reachable(insn.block)) {
            // Code outside of the body can return in its place.
            const bool leaves=insn.op==MintOp::kBranchInd?!insn.targetsProven:(insn.op==MintOp::kBranch||insn.op==MintOp::kCondBranch)&&!memory::internalBranch(f,insn);
            const bool tail=insn.op==MintOp::kTailCall,named=tail&&insn.use[0]<f.values.size()&&f.values[insn.use[0]].def==SsaDef::kConstant;
            if(named)node.tails.push_back(f.values[insn.use[0]].storage.offset);else if(leaves||tail)node.allowed[kResult]=false;
        }
        // A body that never names the result register returns what its last call left there.
        if(f.returnValues.empty())for(const auto& block:f.blocks) {
            if(!block.insnCount||!dominance.reachable(block.id)||f.insns[block.firstInsn+block.insnCount-1].op!=MintOp::kReturn)continue;
            const MemoryCallInputs* last=nullptr;
            for(u32 n=block.firstInsn;n<block.firstInsn+block.insnCount;++n)if(!f.insns[n].dead&&(f.insns[n].op==MintOp::kCall||f.insns[n].op==MintOp::kCallInd)) {
                const auto call=std::find_if(node.calls.begin(),node.calls.end(),[&](const MemoryCallInputs& item){return item.instruction==n;});
                last=call==node.calls.end()?nullptr:&*call;
            }
            if(last)node.tails.push_back(last->target);else node.allowed[kResult]=false;
        }
        for(const auto& item:f.returnValues)if(node.allowed[kResult]&&item.first<f.insns.size()&&dominance.reachable(f.insns[item.first].block)){node.results.push_back({f.insns[item.first].block,item.second});pointees(node,item.second);}
        for(const auto& call:node.calls)if(call.target==entry)node.again.insert(call.result);
        if(!model_||entry==root_.entry)return;
        // Below the root only what lies behind an argument or the result goes further up.
        const auto counts=[&](const Place& at){return at&&(parameter(node,at.base)>=0||node.returned.count(at.base)!=0);};
        node.calls.erase(std::remove_if(node.calls.begin(),node.calls.end(),[&](const MemoryCallInputs& call){
            for(unsigned n=0;n<kPositions;++n)if(counts(argument(node,call,n)))return false;
            return !counts(place(node,call.result))&&(!node.allowed[kResult]||!std::count(node.tails.begin(),node.tails.end(),call.target));}),node.calls.end());
    }
    // Positions a declaration types as pointers. Nothing is guessed about the others.
    bool declare(Node& node,Address entry) {
        const auto& f=*node.body;UserPrototype declaration;
        try{declaration=options_.prototypes(entry);}catch(...){return false;}
        node.declared=declaration.valid();if(!node.declared)return true;
        node.allowed.fill(false);declaration.byteOrder=f.byteOrder;
        if(declaration.callingConvention.empty()&&f.windowsAbi&&f.arch==Arch::kX86_64)declaration.callingConvention="windows64";
        AbiModel abi;std::vector<u64> registers;std::vector<AbiSlotLayout> slots;std::string convention=f.windowsAbi&&f.arch==Arch::kX86_64?"windows64":"";
        try {
            if(abiArgumentSlots(f.arch,convention,&slots).ok())for(const auto& slot:slots)if(slot.kind==AbiStorageKind::kRegister&&!slot.floating)registers.push_back(slot.offset);
            if(!buildAbiModel(f.arch,declaration,&abi,options_.typeLayouts).ok()||abi.variadic)return false;
            DataTypeManager builtins(abi.pointerWidth);
            const auto pointer=[&](const std::string& type) {
                DataTypeLayout layout;const auto status=options_.typeLayouts?options_.typeLayouts(type,&layout):builtins.resolve(type,&layout);
                return status.ok()&&layout.kind==DataTypeKind::kPointer&&layout.size==abi.pointerWidth;
            };
            node.allowed[kResult]=node.memory->convention&&pointer(declaration.returnType);
            for(size_t i=0;i<abi.parameters.size();++i) {
                const auto& parameter=abi.parameters[i];
                if(parameter.indirect||parameter.pieces.size()!=1||!pointer(declaration.parameters[i].type))continue;
                const auto& piece=parameter.pieces[0];
                if(piece.floating||piece.width!=abi.pointerWidth||piece.valueOffset||piece.registerShift)continue;
                for(unsigned n=0;n<kPositions;++n)
                    if(piece.kind==AbiStorageKind::kRegister?n<registers.size()&&piece.storage.isRegister()&&piece.storage.offset==registers[n]:
                        piece.kind==AbiStorageKind::kStack&&f.arch==Arch::kX86_32&&piece.stackOffset==4+4*static_cast<i64>(n))node.allowed[n]=true;
            }
        }catch(...){return false;}
        return true;
    }
    // The values a pointer can stand for and the blocks they come through: ways that meet, or
    // several stores a load can read.
    std::vector<std::pair<u32,SsaId>> choices(const Node& node,SsaId base) const {
        const auto& f=*node.body;std::vector<std::pair<u32,SsaId>> result;
        if(base>=f.values.size())return result;
        const auto& value=f.values[base];
        if(value.def==SsaDef::kPhi&&value.defIndex<f.phis.size()) {
            const auto& phi=f.phis[value.defIndex];const auto& from=f.blocks[phi.block].predecessors;
            for(size_t n=0;n<phi.args.size();++n)result.push_back({from.size()==phi.args.size()?from[n]:kAnywhere,phi.args[n]});
        }
        if(value.def!=SsaDef::kInsn||value.defIndex>=f.insns.size())return result;
        const auto& insn=f.insns[value.defIndex];
        if(insn.op==MintOp::kSelect)return {{kAnywhere,insn.use[1]},{kAnywhere,insn.use[2]}};
        if(insn.op==MintOp::kLoad&&value.defIndex<node.memory->accessByInstruction.size()) {
            const u32 access=node.memory->accessByInstruction[value.defIndex];
            const u32 phi=access<node.memory->accesses.size()?node.memory->accesses[access].reachingPhi:kNoValue;
            if(phi<node.memory->phis.size())for(auto store:node.memory->phis[phi].stores)if(store<f.insns.size())result.push_back({f.insns[store].block,f.insns[store].use[1]});
        }
        return result;
    }
    void pointees(Node& node,SsaId id) {
        std::vector<SsaId> queue{id};std::set<SsaId> seen;
        while(!queue.empty()&&seen.size()<64) {
            const auto next=queue.back();queue.pop_back();
            if(!seen.insert(next).second)continue;
            const Place at=place(node,next);if(!at)continue;
            node.returned.insert(at.base);for(const auto& choice:choices(node,at.base))queue.push_back(choice.second);
        }
    }
    // The way a value takes until the function returns it.
    struct Way {std::vector<u32> blocks;std::vector<SsaId> values;size_t left=64;};
    // False for a value that adds nothing: one that points nowhere, one that this way went through
    // before, or what the function itself returned.
    bool pointee(const Node& node,const Shapes& shapes,SsaId id,Way& way,Shape* out) {
        *out=Shape{};if(id>=node.memory->values.size())return true;
        const auto& fact=node.memory->values[id];
        if((fact.kind==MemoryBaseKind::kAbsolute&&!fact.absolute)||std::count(way.values.begin(),way.values.end(),id))return false;
        const Place at=place(node,id);
        if(!at||!way.left)return true;
        --way.left;
        if(!at.offset&&node.again.count(at.base))return false;
        way.values.push_back(id);way.blocks.push_back(at.way);
        Shape object;
        if(const auto own=shapes.find(at.base);own!=shapes.end())along(node,at.base,own->second,way.blocks,0,&object);
        Shape common;bool any=false;
        for(const auto& choice:choices(node,at.base)) {
            way.blocks.push_back(choice.first);
            Shape next;if(pointee(node,shapes,choice.second,way,&next)){common=any?meet(common,next):std::move(next);any=true;}
            way.blocks.pop_back();
        }
        way.values.pop_back();way.blocks.pop_back();
        if(any)merge(object,common);
        merge(*out,object,-at.offset);return true;
    }
    // What all objects a body can return have in common.
    template<typename Known> Shape result(Address self,const Node& node,const Shapes& shapes,Known known) {
        Shape common;bool any=false;Way way;
        const auto join=[&](Shape next){common=any?meet(common,next):std::move(next);any=true;};
        if(!node.allowed[kResult])return common;
        for(auto target:node.tails)if(target!=self){const Summary* other=known(target);join(other?(*other)[kResult]:Shape{});}
        for(const auto& item:node.results){Shape next;way.blocks={item.first};if(pointee(node,shapes,item.second,way,&next))join(std::move(next));}
        return common;
    }
    // Everything that decides what the group shows. Empty with a member that nobody keeps.
    std::vector<u64> inputs(const std::vector<Address>& component) const {
        std::vector<u64> result;
        // Those of the group itself show nothing yet.
        const auto add=[&](Address target){const auto found=nodes.find(target);result.push_back(found==nodes.end()?0:found->second.version);};
        for(auto entry:component) {
            const auto& member=nodes.at(entry);if(!member.number)return {};
            result.push_back(member.number);
            for(const auto& call:member.node->calls)add(call.target);
            for(auto target:member.node->tails)add(target);
        }
        return result;
    }
    void name(Member* member) {
        const auto& function=options_.bodies->at(member->node->body->entry).function;auto& versions=known_.versions[function.get()];
        if(!known_.names(versions.function,function))versions={function,{}};
        auto& known=versions.known;
        const auto same=std::find_if(known.begin(),known.end(),[&](const Version& item){return identical(*item.first,*member->summary);});
        if(same!=known.end()){member->summary=same->first;member->version=same->second;return;}
        member->version=++known_.number;
        if(known.size()>=kKeptVersions)known.erase(known.begin());
        known.push_back({member->summary,member->version});
    }
    void solveComponent(const std::vector<Address>& component) {
        auto inputs=this->inputs(component);
        if(inputs.empty()){iterate(component);return;}
        auto& solutions=known_.callees.at(nodes.at(component[0]).node->memory).solutions;
        const auto known=std::find_if(solutions.begin(),solutions.end(),[&](const auto& item){return item.inputs==inputs;});
        if(known!=solutions.end()) {
            known->used=known_.run;++known_.reused;tick(known->work);
            for(size_t n=0;n<component.size();++n) {
                auto& member=nodes.at(component[n]);member.solved=member.complete=true;
                member.summary=known->members[n].first;member.version=known->members[n].second;
            }
            return;
        }
        const size_t start=work_;++known_.solved;iterate(component);
        CalleeCache::Types::Solution solution;
        for(auto entry:component) {
            auto& member=nodes.at(entry);member.node->ways.clear();if(limited)continue;
            name(&member);solution.members.push_back({member.summary,member.version});
        }
        if(limited)return;
        solution.inputs=std::move(inputs);solution.work=work_-start;solution.used=known_.run;
        if(solutions.size()>=kKeptSolutions)solutions.erase(std::min_element(solutions.begin(),solutions.end(),[](const auto& a,const auto& b){return a.used<b.used;}));
        solutions.push_back(std::move(solution));
    }
    void iterate(const std::vector<Address>& component) {
        // Bottom is an empty set of observations, never an assertion that a
        // pointer has no other fields. Origins are finite source sites (not
        // recursive call paths), so cycles deduplicate. A contradiction stays:
        // what comes back through the recursion must not explain it away.
        std::map<Address,Summary> current;for(auto entry:component)current[entry]={};
        const auto known=[&](Address target)->const Summary* {
            if(const auto internal=current.find(target);internal!=current.end())return &internal->second;
            const auto external=nodes.find(target);return external!=nodes.end()&&external->second.complete?external->second.summary.get():nullptr;
        };
        const auto& alone=*nodes.at(component[0]).node;
        const bool once=component.size()==1&&std::none_of(alone.calls.begin(),alone.calls.end(),[&](const MemoryCallInputs& call){return call.target==component[0];});
        // What still grows when every field had time to reach every argument has no end. Then only
        // this object loses its fields.
        const size_t rounds=std::min(options_.maxIterations,budget::limits().typeIterations),enough=std::min(rounds*3/4,2*(kPositions+1)*component.size());
        bool converged=false;
        for(size_t round=0;round<rounds;++round) {
            auto next=current;bool changed=false;
            for(auto entry:component) {
                const auto& node=*nodes.at(entry).node;auto& summary=next[entry];
                Shapes shapes=node.local;if(!observe(node,known,&shapes))break;
                for(auto base:node.returned)if(const auto shape=shapes.find(base);shape!=shapes.end())settle(node,base,shape->second);
                for(unsigned n=0;n<kPositions;++n) {
                    const auto shape=node.allowed[n]?shapes.find(node.parameters[n]):shapes.end();
                    Shape bottom;bottom.open=summary[n].open;bottom.conflict=summary[n].conflict;summary[n]=std::move(bottom);if(shape==shapes.end())continue;
                    settle(node,shape->first,shape->second);if(!merge(summary[n],shape->second))break;
                }
                if(!summary[kResult].open)summary[kResult]=result(entry,node,shapes,known);
                if(limited)break;
                for(unsigned n=0;n<=kResult;++n)if(!same(summary[n],current.at(entry)[n])) {
                    changed=true;if(!once&&round>=enough){summary[n]=Shape{};summary[n].open=true;}
                }
            }
            if(limited)break;
            current=std::move(next);
            if(!changed||once){converged=true;break;}
        }
        if(!converged)limited=true;
        for(auto entry:component) {
            auto& member=nodes.at(entry);member.solved=true;member.complete=converged;
            if(converged)member.summary=std::make_shared<const Summary>(std::move(current.at(entry)));
        }
    }
};
}

Status recoverInterproceduralTypes(const SsaFunction& function,TypeRecovery* output,
    const MemoryAnalysis* memory,const MemoryFunctionResolver& functions,const InterproceduralTypeOptions& options) {
    auto status=recoverTypes(function,output,memory);if(!status.ok())return status;
    Recovery recovery(function,*output,memory,functions,options);
    if(!recovery.model()&&(function.arch!=Arch::kAArch64||!functions))return Status::success();
    const auto limit=[&]{output->interproceduralLimited=true;return Status::success();};
    recovery.start();
    // A truncated graph may hide the backedge that closes an SCC. Never solve
    // that prefix as an acyclic graph or export its provisional observations.
    if(recovery.limited)return limit();
    recovery.solve();
    if(recovery.limited)return limit();
    const auto found=recovery.nodes.find(function.entry);
    if(found==recovery.nodes.end()||!found->second.node->ready||!found->second.complete)return Status::success();
    const Node& root=*found->second.node;const MemoryAnalysis& facts=*root.memory;
    Shapes shapes=root.local,given;std::vector<TypeCallEvidence> evidence;
    const auto known=[&](Address target)->const Summary* {
        const auto node=recovery.nodes.find(target);return node!=recovery.nodes.end()&&node->second.complete?node->second.summary.get():nullptr;
    };
    if(!recovery.observe(root,known,&shapes,&evidence)||!recovery.collectCallers(root,&given,&evidence))return limit();
    TypeRecovery prepared=*output;
    std::map<SsaId,u64> sizes;
    for(const auto& call:facts.calls)if(call.result.kind==MemoryCallResult::Kind::kFresh&&call.result.sized&&call.result.size)sizes[call.result.value]=call.result.size;
    // Fields of this function first; what others show about the same object is added to them.
    std::set<SsaId> bases,pointers,dropped;
    for(const auto& item:evidence)bases.insert(item.base);
    for(const SsaId base:bases) {
        if(base>=prepared.values.size())continue;
        Shape shape=shapes[base];
        // Preserve locally established reload/copy layout observations as well. They do not tell
        // a copy from other accesses, so they contradict nothing.
        const auto own=std::find_if(prepared.structs.begin(),prepared.structs.end(),[&](const auto& layout){return layout.base==base;});
        if(own!=prepared.structs.end())for(const auto& field:own->fields)if(!shape.fields.count({field.offset,field.width})&&!shape.moves.count({field.offset,field.width})) {
            Observation observation;observation.kind=field.type.kind;observation.places={{kAnywhere,kAnywhere,observation.kind}};
            if(!recovery.insert(shape,field.offset,field.width,observation,true))return limit();
        }
        recovery.settle(root,base,shape);
        const auto kind=prepared.values[base].kind;const bool pointer=kind==RecoveredTypeKind::kUnknown||kind==RecoveredTypeKind::kPointer;
        Shape view=resolve(shape);view.conflict|=!pointer;
        if(!view.usable()) {
            // What this function does itself stays true.
            if(view.conflict)prepared.conflictingLayouts.push_back(base);else prepared.interproceduralLimited=true;
            dropped.insert(base);continue;
        }
        if(const auto callers=given.find(base);callers!=given.end()) {
            // Another view of the same bytes means another kind of object: nothing of it counts.
            if(!recovery.merge(shape,callers->second))return limit();
            Shape wider=resolve(shape);if(wider.usable())view=std::move(wider);else dropped.insert(base);
        }
        const auto fields=everything(view);
        pointers.insert(base);
        if(own!=prepared.structs.end())prepared.structs.erase(own);
        if(fields.size()<2)continue;
        RecoveredStruct layout;layout.base=base;
        for(const auto& observation:fields) {
            RecoveredField field;field.base=base;field.offset=observation.first.first;field.width=observation.first.second;
            field.type={observation.second.kind,field.width,kNoValue};
            field.origins.assign(observation.second.origins.begin(),observation.second.origins.end());layout.fields.push_back(std::move(field));
        }
        prepared.structs.push_back(std::move(layout));
    }
    // A search for paths that ended at the bound looks like one that found none.
    if(recovery.limited)return limit();
    // No field lies outside of an allocation.
    for(auto layout=prepared.structs.begin();layout!=prepared.structs.end();) {
        const auto size=sizes.find(layout->base);
        if(size==sizes.end()){++layout;continue;}
        layout->size=size->second;
        if(std::all_of(layout->fields.begin(),layout->fields.end(),[&](const auto& field){return field.offset>=0&&static_cast<u64>(field.offset)+field.width<=size->second;})){++layout;continue;}
        prepared.conflictingLayouts.push_back(layout->base);layout=prepared.structs.erase(layout);
    }
    auto& conflicts=prepared.conflictingLayouts;std::sort(conflicts.begin(),conflicts.end());conflicts.erase(std::unique(conflicts.begin(),conflicts.end()),conflicts.end());
    evidence.erase(std::remove_if(evidence.begin(),evidence.end(),[&](const TypeCallEvidence& item){return item.kind==TypeCallEvidence::Kind::kCaller&&dropped.count(item.base);}),evidence.end());
    // Reuse exact address facts for copies/constant offsets/agreeing phis.
    // This only changes display hints, never the memory sidecar itself.
    for(auto base:pointers)prepared.values[base].kind=RecoveredTypeKind::kPointer;
    for(SsaId id=0;id<prepared.values.size()&&id<facts.values.size();++id) {
        const auto& fact=facts.values[id];
        if(fact.kind==MemoryBaseKind::kSymbolic&&pointers.count(fact.base)&&prepared.values[id].width==fact.pointerWidth&&prepared.values[id].kind==RecoveredTypeKind::kUnknown)
            prepared.values[id].kind=RecoveredTypeKind::kPointer;
    }
    // IDs belong to this caller only. Never retain a foreign or shifted index.
    for(auto& type:prepared.values)type.structId=kNoValue;
    for(u32 index=0;index<prepared.structs.size();++index) {
        prepared.values[prepared.structs[index].base].structId=index;
        for(auto& field:prepared.structs[index].fields)field.type.structId=kNoValue;
    }
    for(auto& parameter:prepared.parameters)parameter.type=prepared.values[parameter.value];
    prepared.callEvidence=std::move(evidence);
    *output=std::move(prepared);return Status::success();
}
}
