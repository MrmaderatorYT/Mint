#include "mint/session.h"
#include "mint/analysis/local_variables.h"
#include "mint/analysis/jump_table_recovery.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/registers.h"
#include "mint/decompile/c_emitter.h"
#include "mint/obfuscation/deobfuscator.h"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>

namespace mint {
Status Session::prepareLocalSsa(Address address,SsaFunction* output,bool inferred) {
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
    if(inferred) {
        auto calls=callSignatures();calls.prototypes=[this](Address target){return prototypeAt(target);};
        calls.typeLayouts=[this](const std::string& type,DataTypeLayout* layout){return program_.types().resolve(type,layout);};
        inferCallSignatures(&ir,calls);
    }
    IrSimplifyStats simplified;status=simplifyIr(&ir,&simplified);if(!status.ok())return status;
    return buildSsa(ir,output);
}
std::vector<LocalVariableEdit> Session::localEdits(Address entry,std::string* identity) {
    auto edits=program_.locals(entry);SsaFunction former;
    if((edits.empty() && !identity) || !prepareLocalSsa(entry,&former,false).ok())return edits;
    // The numbers in an old identity change with the inputs of a call, the place of a value does not.
    std::map<std::string,std::string> current;std::set<std::string> taken;
    for(const auto& candidate:localVariables(former))current.emplace(candidate.former,candidate.identity);
    for(const auto& edit:edits)taken.insert(edit.identity);
    for(auto& edit:edits)if(const auto found=current.find(edit.identity);found!=current.end() && taken.insert(found->second).second)edit.identity=found->second;
    if(identity)if(const auto found=current.find(*identity);found!=current.end())*identity=found->second;
    return edits;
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
    const auto candidates=localVariables(function,debugLocals(function.entry));const auto edits=localEdits(function.entry);
    std::set<std::string> identities;std::ostringstream text;
    text<<"identity\tname\ttype\tbytes\tstorage\n";size_t displayed=0;
    for(const auto& candidate:candidates) {
        identities.insert(candidate.identity);identities.insert(candidate.former);
        if(displayed++>=5000)continue;
        std::string name=candidate.name,type;
        for(const auto& edit:edits)if(candidate.is(edit.identity)){if(!edit.name.empty())name=edit.name;type=edit.type;break;}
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
Status Session::editLocalVariable(Address address,const std::string& selected,const std::string& name,const std::string& type) {
    SsaFunction function;auto status=prepareLocalSsa(address,&function);if(!status.ok())return status;
    // The binding is committed as an ordinary overlay record, so it goes through
    // the same transaction and the same invalidation table as every other edit:
    // the pseudo-C artifact is invalidated for this function and republished. A
    // direct Program::editLocal would leave the previous rendering current.
    std::string identity=selected;auto edits=localEdits(function.entry,&identity);
    const auto candidates=localVariables(function);
    const auto found=std::find_if(candidates.begin(),candidates.end(),[&](const auto& candidate){return candidate.is(identity);});
    // An edit saved by an earlier version is the same edit, not a second one.
    auto saved=std::find_if(edits.begin(),edits.end(),[&](const auto& edit){return found==candidates.end() ? edit.identity==identity : found->is(edit.identity);});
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
    const auto holder=std::find_if(candidates.begin(),candidates.end(),[&](const auto& candidate){return candidate.is(identity);});
    if(holder==candidates.end())return Status::error(ErrorCode::kNotFound,"local identity is stale or not in the current function");
    // The user accepts a layout that analysis derived. It keeps that rank, so a debug fact or a
    // declaration of the user still replaces it.
    auto types=program_.types();std::ostringstream origin;origin<<"0x"<<std::hex<<function.entry<<":layout";
    status=types.propose(type+"="+offer->declaration,TypeProvenanceRank::kAnalysisEvidence,kCaveatObservedFields,0,{origin.str()});if(!status.ok())return status;
    status=validateLocalVariableEdit(function,*holder,types,"",type+"*",!prototypeAt(function.entry).valid());if(!status.ok())return status;
    auto edits=localEdits(function.entry);
    const auto saved=std::find_if(edits.begin(),edits.end(),[&](const auto& edit){return holder->is(edit.identity);});
    if(saved==edits.end())edits.push_back({holder->identity,"",type+"*"});else saved->type=type+"*";
    return editAnnotations({{0,"type-library",types.serialize()},{function.entry,"locals",serializeLocalVariableEdits(edits)}});
}
} // namespace mint
