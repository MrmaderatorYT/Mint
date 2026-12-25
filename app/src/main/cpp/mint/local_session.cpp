#include "mint/session.h"
#include "mint/analysis/local_variables.h"
#include "mint/analysis/jump_table_recovery.h"
#include "mint/analysis/release09_form.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/registers.h"
#include "mint/decompile/c_emitter.h"
#include "mint/obfuscation/deobfuscator.h"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>

namespace mint {
Status Session::prepareLocalSsa(Address address,SsaFunction* output) {
    if(!output || !analyzed_ || isDexLike())return Status::error(ErrorCode::kBadFormat,"locals require an analyzed native function");
    const Function* function=analyzer_.functionContaining(address);
    if(!function)function=analyzer_.functionAt(address);
    if(!function)return Status::error(ErrorCode::kBadFormat,"no function at this address");
    if(function->instructionCount()>100000)return Status::error(ErrorCode::kTooLarge,"function exceeds interactive local-variable budget");
    if(!lifter_.ready()){auto status=lifter_.open(image_.arch());if(!status.ok())return status;}
    IrFunction ir;auto status=lifter_.liftFunction(*function,image_.memory(),&ir);if(!status.ok())return status;
    JumpTableRecovery recovery;recoverJumpTables(image_,ir,&recovery);augmentIrCfg(&ir,recovery);lowerExits(&ir);
    deobfuscate(&ir);ir.name=nameAt(ir.entry);
    // The same uses as in the decompiler: the variables offered here are the ones it prints.
    bindCallInputs(&ir,[this](Address target){return prototypeAt(target);},
        [this](const std::string& type,DataTypeLayout* layout){return program_.types().resolve(type,layout);});
    normalizeRegisterAccesses(&ir);
    auto calls=callSignatures();calls.prototypes=[this](Address target){return prototypeAt(target);};
    calls.typeLayouts=[this](const std::string& type,DataTypeLayout* layout){return program_.types().resolve(type,layout);};
    inferCallSignatures(&ir,calls);
    IrSimplifyStats simplified;status=simplifyIr(&ir,&simplified);if(!status.ok())return status;
    return buildSsa(ir,output);
}
void Session::release09Ssa(const Function& function,Address entry,const std::function<bool(const SsaFunction&)>& visit) {
    if(function.instructionCount()>100000 || (!lifter_.ready() && !lifter_.open(image_.arch()).ok()))return;
    release09Shapes(function,entry,analyzer_,image_,[&](const Function& shape) {
        if(cancel_.load(std::memory_order_relaxed))return true;
        IrFunction ir;SsaFunction ssa;IrSimplifyStats simplified;
        if(!lifter_.liftFunction(shape,image_.memory(),&ir,LiftForm::kRelease09).ok())return false;
        JumpTableRecovery recovery;recoverJumpTables(image_,ir,&recovery);augmentIrCfg(&ir,recovery);
        deobfuscate(&ir);normalizeRegisterAccesses(&ir);
        return simplifyIr(&ir,&simplified).ok() && buildSsa(ir,&ssa).ok() && visit(ssa);
    });
}
std::map<std::string,std::string> Session::release09Names(const Function& function,Address at,const std::vector<LocalVariableEdit>& edits,const SsaFunction& present) {
    std::map<std::string,std::string> result;std::set<std::string> guards;
    const auto parts=[](const std::string& identity) {
        const auto first=identity.find(':'),second=identity.find(':',first+1);
        return std::make_pair(identity.substr(first+1,second-first-1),identity.substr(second));
    };
    for(const auto& edit:edits)if(isRelease09Identity(edit.identity))guards.insert(parts(edit.identity).first);
    release09Ssa(function,at,[&](const SsaFunction& shape) {
        if(!guards.erase(release09Guard(shape)))return false;
        result.merge(release09Identities(shape,present));
        return guards.empty();
    });
    if(guards.empty() || at!=function.entry)return result;
    // 0.9 saw this function in a way that is not known. Its values cannot be told apart, but a slot of
    // the frame keeps its place unless a patch has changed the frame.
    for(const auto& entry:program_.annotations())
        if(entry.kind=="patch" && entry.address>=function.lowAddress && entry.address<function.highAddress)return result;
    std::map<std::string,std::string> slots;
    for(const auto& variable:localVariables(present))if(variable.stack)slots.emplace(parts(variable.identity).second,variable.identity);
    for(const auto& edit:edits)if(isRelease09Identity(edit.identity) && edit.identity.compare(0,6,"stack:")==0)
        if(const auto slot=slots.find(parts(edit.identity).second);slot!=slots.end())result.emplace(edit.identity,slot->second);
    return result;
}
size_t Session::carryOverFunctions() {
    std::map<std::pair<Address,std::string>,ProgramAnnotation> moved;
    for(const auto& entry:program_.annotations()) {
        if((entry.kind!="name" && entry.kind!="prototype" && entry.kind!="comment") || analyzer_.functionAt(entry.address))continue;
        const Function* function=analyzer_.functionContaining(entry.address);
        if(!function || !program_.get(function->entry,entry.kind).empty() || !startedFunctionInRelease09(*function,entry.address,image_))continue;
        if(entry.kind=="name" && nameAt(function->entry).compare(0,4,"sub_")!=0)continue;  // The file names it.
        if(entry.kind=="prototype" && prototypeAt(function->entry).valid())continue;
        moved.insert_or_assign({function->entry,entry.kind},entry);  // The last one had the code.
    }
    std::vector<Program::Edit> changes;
    for(const auto& [to,entry]:moved) {
        changes.push_back({entry.address,entry.kind,""});
        changes.push_back({to.first,entry.kind,entry.value});
    }
    return moved.empty() || !program_.upgrade(changes).ok() ? 0 : moved.size();
}
void Session::carryOverNames() {
    namesNote_.clear();
    // An undo would bring the old form back.
    if(isDexLike() || program_.path().empty() || program_.undoDepth() || program_.redoDepth())return;
    if(const size_t moved=carryOverFunctions())
        namesNote_="names: "+std::to_string(moved)+(moved==1 ? " name, prototype or comment" : " names, prototypes or comments")+
            " of a function moved to where the function starts now; Mint 0.9 began it a few instructions later\n";
    std::map<Address,std::vector<Address>> records;  // By the function that holds the address now.
    size_t saved=0,carried=0;std::map<Address,size_t> left;
    for(const auto& entry:program_.annotations())if(entry.kind=="locals") {
        size_t old=0;for(const auto& edit:program_.locals(entry.address))old+=isRelease09Identity(edit.identity);
        if(!old)continue;
        saved+=old;left[entry.address]=old;
        const Function* function=analyzer_.functionAt(entry.address);
        if(!function)function=analyzer_.functionContaining(entry.address);
        if(function)records[function->entry].push_back(entry.address);
    }
    if(!saved)return;
    analysisPhase_.store(AnalysisPhase::kFinalizing,std::memory_order_relaxed);
    std::vector<Program::Edit> changes;bool stopped=false;
    for(auto& [entry,places]:records) {
        if((stopped=cancel_.load(std::memory_order_relaxed)))break;
        const Function* function=analyzer_.functionAt(entry);SsaFunction present;
        if(!function || !prepareLocalSsa(entry,&present).ok())continue;
        std::vector<LocalVariableEdit> merged;std::set<std::string> identities,names;
        const auto take=[&](const LocalVariableEdit& edit) {
            if(identities.count(edit.identity) || (!edit.name.empty() && names.count(edit.name)))return false;
            identities.insert(edit.identity);if(!edit.name.empty())names.insert(edit.name);
            merged.push_back(edit);return true;
        };
        const auto own=program_.locals(entry);
        for(const auto& edit:own)if(!isRelease09Identity(edit.identity))take(edit);
        // The record of the function first: its names win over those of a part that 0.9 took for a function.
        std::stable_partition(places.begin(),places.end(),[&,at=entry](Address place){return place==at;});
        std::map<Address,std::map<std::string,std::string>> found;
        for(const Address place:places)found[place]=release09Names(*function,place,program_.locals(place),present);
        if((stopped=cancel_.load(std::memory_order_relaxed)))break;  // Perhaps before this function was finished.
        for(const Address place:places) {
            const auto edits=program_.locals(place);const auto& identified=found[place];
            std::vector<LocalVariableEdit> rest;
            for(const auto& edit:edits) {
                const auto now=identified.find(edit.identity);
                if(now!=identified.end() && take({now->second,edit.name,edit.type})){++carried;--left[place];continue;}
                if(place!=entry)rest.push_back(edit);else if(isRelease09Identity(edit.identity))take(edit);
            }
            if(place!=entry)changes.push_back({place,"locals",serializeLocalVariableEdits(rest)});
        }
        changes.push_back({entry,"locals",serializeLocalVariableEdits(merged)});
    }
    if(carried && !program_.upgrade(changes).ok())carried=0;
    std::ostringstream text;text<<"names: "<<saved<<" variable name"<<(saved==1 ? "" : "s")<<" saved by Mint 0.9";
    if(carried)text<<", "<<carried<<" carried over";
    if(saved>carried) {
        text<<", "<<saved-carried<<" kept in the project but not shown, because the variable was not found again:";
        size_t shown=0;
        for(const auto& [place,count]:left)if(count) {
            if(++shown>20){text<<" ...";break;}
            text<<(shown>1 ? "," : "")<<" 0x"<<std::hex<<place<<std::dec<<" ("<<count<<")";
        }
    }
    if(stopped)text<<"; stopped before every function was looked at";
    text<<'\n';namesNote_+=text.str();
}
std::vector<DebugLocal> Session::debugLocals(Address address) const {
    std::vector<DebugLocal> result;
    const DwarfFunction* owner=nullptr;
    for(const auto& function:debugInfo_.functions)if(function.entry==address && !function.declaration) {
        if(owner)return {};  // Two debug functions claim the entry.
        owner=&function;
    }
    if(!owner)return result;
    const auto base=[&](u32 reg) {
        switch(image_.arch()) {
            case Arch::kAArch64:return reg==31 ? Varnode::reg(arm64::kSp,8) : reg==29 ? Varnode::reg(arm64::kXn(29),8) : Varnode::invalid();
            case Arch::kX86_64:return reg==6||reg==7 ? Varnode::reg(reg==6 ? x86::kRbp : x86::kRsp,8) : Varnode::invalid();
            case Arch::kX86_32:return reg==4||reg==5 ? Varnode::reg(reg==5 ? x86::kRbp : x86::kRsp,4) : Varnode::invalid();
            case Arch::kArm32:case Arch::kThumb:return reg==7||reg==11||reg==13 ? Varnode::reg(arm32::kRn(reg),4) : Varnode::invalid();
            case Arch::kRiscV32:case Arch::kRiscV64:return reg==2||reg==8 ? Varnode::reg(riscv::kXn(reg),image_.arch()==Arch::kRiscV64 ? 8 : 4) : Varnode::invalid();
            default:return Varnode::invalid();
        }
    };
    const bool canonical=owner->frameBaseExpression=="DW_OP_call_frame_cfa";
    const Varnode function=owner->frameBase.kind==DwarfLocation::Kind::kRegister ? base(owner->frameBase.reg) : Varnode::invalid();
    for(const auto& variable:debugInfo_.variables) {
        // A location list describes parts of the function; a slot name would cover all of it.
        if(variable.scope!=address || !variable.locations.empty())continue;
        const bool relative=variable.location.kind==DwarfLocation::Kind::kFrameBaseOffset;
        if(!relative && variable.location.kind!=DwarfLocation::Kind::kRegisterOffset)continue;
        const Varnode frame=relative ? function : base(variable.location.reg);
        // One variable at an unknown place could share a slot with any other.
        if(!frame.valid() && !(relative && canonical))return {};
        DataTypeLayout layout;
        // An unknown size still claims its first byte, so nothing else is named there.
        const bool sized=!variable.type.empty() && program_.types().resolve(variable.type,&layout).ok();
        result.push_back({variable.name.empty() ? "unnamed" : variable.name,sized && layout.size ? layout.size : 1,frame,variable.location.offset});
        if(result.size()>=4096)break;
    }
    return result;
}
std::string Session::localVariablesText(Address address) {
    SsaFunction function;auto status=prepareLocalSsa(address,&function);if(!status.ok())return status.toString();
    const auto candidates=localVariables(function,debugLocals(function.entry));const auto edits=program_.locals(function.entry);
    std::set<std::string> identities;std::ostringstream text;
    text<<"identity\tname\ttype\tbytes\tstorage\n";size_t displayed=0;
    for(const auto& candidate:candidates) {
        identities.insert(candidate.identity);
        if(displayed++>=5000)continue;
        std::string name=candidate.name,type;
        for(const auto& edit:edits)if(candidate.identity==edit.identity){if(!edit.name.empty())name=edit.name;type=edit.type;break;}
        text<<candidate.identity<<'\t'<<name<<'\t'<<type<<'\t'<<static_cast<unsigned>(candidate.width)<<'\t';
        if(candidate.stack)text<<"stack "<<candidate.stackOffset;else text<<"ssa";
        text<<'\n';
    }
    size_t stale=0;for(const auto& edit:edits)if(!identities.count(edit.identity)) {
        ++stale;if(displayed++<5000)text<<edit.identity<<'\t'<<edit.name<<'\t'<<edit.type<<"\t0\tstale — remove override only\n";
    }
    if(stale)text<<"! "<<stale<<" stale local bindings retained but not applied after structural changes.\n";
    if(candidates.size()>5000)text<<"! "<<candidates.size()-5000<<" variables omitted by interactive display limit.\n";
    return text.str();
}
Status Session::editLocalVariable(Address address,const std::string& identity,const std::string& name,const std::string& type) {
    SsaFunction function;auto status=prepareLocalSsa(address,&function);if(!status.ok())return status;
    // The binding is committed as an ordinary overlay record, so it goes through
    // the same transaction and the same invalidation table as every other edit:
    // the pseudo-C artifact is invalidated for this function and republished. A
    // direct Program::editLocal would leave the previous rendering current.
    auto edits=program_.locals(function.entry);
    const auto candidates=localVariables(function);
    const auto found=std::find_if(candidates.begin(),candidates.end(),[&](const auto& candidate){return candidate.identity==identity;});
    const auto saved=std::find_if(edits.begin(),edits.end(),[&](const auto& edit){return edit.identity==identity;});
    if(name.empty() && type.empty()) {
        if(saved==edits.end()) return Status::error(ErrorCode::kNotFound,"local binding is not saved");
        edits.erase(saved);
        return editAnnotation(function.entry,"locals",serializeLocalVariableEdits(edits));
    }
    if(found==candidates.end())return Status::error(ErrorCode::kBadFormat,"local identity is stale or not in the current function");
    status=validateLocalVariableEdit(function,*found,program_.types(),name,type);if(!status.ok())return status;
    if(saved==edits.end()) edits.push_back({found->identity,name,type}); else *saved={found->identity,name,type};
    return editAnnotation(function.entry,"locals",serializeLocalVariableEdits(edits));
}
std::vector<LayoutSuggestion> Session::layoutSuggestions(Address address) {
    auto suggestions=decompileReportFor(address).layouts;
    // A name that is taken belongs to another declaration; the offer moves to the next free one.
    for(auto& suggestion:suggestions) {
        const auto base=suggestion.name;
        for(unsigned n=2;!program_.types().declarationFor(suggestion.name).empty() && n<1000;++n)suggestion.name=base+"_"+std::to_string(n);
    }
    return suggestions;
}
std::string Session::layoutSuggestionsText(Address address) {
    if(isDexLike())return "! Layouts are suggested for native functions only.\n";
    std::ostringstream text;
    for(const auto& suggestion:layoutSuggestions(address)) {
        text<<suggestion.identity<<'\t'<<suggestion.pointer<<'\t'<<suggestion.name<<'\t'<<(suggestion.declaration.empty()?"withheld":suggestion.declaration)<<'\t';
        for(size_t n=0;n<suggestion.notes.size();++n)text<<(n?"; ":"")<<suggestion.notes[n];
        text<<'\n';
    }
    return text.str();
}
Status Session::acceptLayout(Address address,const std::string& identity,const std::string& name) {
    if(isDexLike())return Status::error(ErrorCode::kUnsupported,"layouts are suggested for native functions only");
    const auto suggestions=layoutSuggestions(address);
    const auto offer=std::find_if(suggestions.begin(),suggestions.end(),[&](const auto& item){return item.identity==identity;});
    if(offer==suggestions.end())return Status::error(ErrorCode::kNotFound,"no layout is suggested for this pointer now");
    if(offer->declaration.empty())return Status::error(ErrorCode::kUnsupported,"the layout is withheld: "+(offer->notes.empty()?std::string("no reason recorded"):offer->notes.front()));
    const auto type=name.empty()?offer->name:name;
    if(!userIdentifier(type)||!DataTypeManager::validName(type))return Status::error(ErrorCode::kBadFormat,"type name must be a C identifier that the type language does not reserve");
    if(!program_.types().declarationFor(type).empty())return Status::error(ErrorCode::kBadFormat,"type "+type+" already exists; choose another name");
    SsaFunction function;auto status=prepareLocalSsa(address,&function);if(!status.ok())return status;
    const auto candidates=localVariables(function);
    const auto holder=std::find_if(candidates.begin(),candidates.end(),[&](const auto& candidate){return candidate.identity==identity;});
    if(holder==candidates.end())return Status::error(ErrorCode::kNotFound,"local identity is stale or not in the current function");
    // The user accepts a layout that analysis derived. It keeps that rank, so a debug fact or a
    // declaration of the user still replaces it.
    auto types=program_.types();std::ostringstream origin;origin<<"0x"<<std::hex<<function.entry<<":layout";
    status=types.propose(type+"="+offer->declaration,TypeProvenanceRank::kAnalysisEvidence,kCaveatObservedFields,0,{origin.str()});if(!status.ok())return status;
    status=validateLocalVariableEdit(function,*holder,types,"",type+"*",!prototypeAt(function.entry).valid());if(!status.ok())return status;
    auto edits=program_.locals(function.entry);
    const auto saved=std::find_if(edits.begin(),edits.end(),[&](const auto& edit){return holder->identity==edit.identity;});
    if(saved==edits.end())edits.push_back({holder->identity,"",type+"*"});else saved->type=type+"*";
    return editAnnotations({{0,"type-library",types.serialize()},{function.entry,"locals",serializeLocalVariableEdits(edits)}});
}
} // namespace mint
