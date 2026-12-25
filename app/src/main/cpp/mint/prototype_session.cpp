#include "mint/session.h"
#include "mint/ir/normalize.h"
#include "mint/ir/tail_exits.h"
#include "mint/ssa/ssa_builder.h"
#include <sstream>
#include "mint/analysis/abi_model.h"
#include "mint/analysis/call_signatures.h"

namespace mint {
std::string Session::abiText(Address function) const {
    const auto prototype=prototypeAt(function);if(!prototype.valid())return "No authoritative prototype at this function. Set a prototype or import debug/signature information first.\n";
    AbiModel model;const auto status=buildAbiModel(architectureAt(function),prototype,&model,[this](const std::string& type,DataTypeLayout* layout){return program_.types().resolve(type,layout);});
    return status.ok()?model.toText():status.toString();
}
std::string Session::interproceduralText() {
    if(!analyzed_ || isDexLike())return "Prototype inference requires an analyzed native Program.\n";
    if(image_.format()==ImageFormat::kPe64&&image_.arch()==Arch::kAArch64)return "Authoritative Windows prototypes have an explicit ABI storage model (see Function ABI storage). Automatic call-graph inference currently uses the non-Windows register constraint engine; it is deliberately not applied to PE.\n";
    size_t excluded=0;
    if(!prototypeEvidenceBuilt_) {
        // Retain stable borrowed SSA addresses, and cap the whole program's
        // allocation before constructing a second analysis representation.
        std::vector<std::unique_ptr<SsaFunction>> owned;
        std::vector<const SsaFunction*> functions;
        std::map<Address,UserPrototype> authoritative;
        std::vector<IndirectFlowReport> indirect;
        const auto signatures=callSignatures();
        Lifter lifter;size_t values=0,instructions=0;
        for(const auto& function:analyzer_.functions()) {
            if(cancel_.load())return "Prototype inference cancelled.\n";
            if(functions.size()>=2048 || function.instructions.size()>50000){++excluded;continue;}
            const auto mode=function.decodeArch==Arch::kUnknown?image_.arch():function.decodeArch;
            if(!lifter.ready() || lifter.arch()!=mode)if(!lifter.open(mode).ok()){++excluded;continue;}
            IrFunction ir;if(!lifter.liftFunction(function,image_.memory(),&ir).ok() || !ir.verify().empty()){++excluded;continue;}
            // A call through the slot of an import has the declaration of that import.
            bindImports(&ir,[&](Address site){return importSlotAt(function.entry,site);});cleanUpBehindCalls(&ir);unbindJumps(&ir);
            const auto prototype=prototypeAt(function.entry);
            normalizeRegisterAccesses(&ir);if(!prototype.valid())expectResult(&ir);
            bindKeptRegisters(&ir,signatures);
            auto ssa=std::make_unique<SsaFunction>();
            if(ir.insns.size()>200000 || !buildSsa(ir,ssa.get()).ok() || !ssa->verify().empty()){++excluded;continue;}
            if(values+ssa->values.size()>250000 || instructions+ssa->insns.size()>250000){++excluded;continue;}
            values+=ssa->values.size();instructions+=ssa->insns.size();
            IndirectFlowReport report;if(recoverIndirectFlow(image_,*ssa,&report).ok())indirect.push_back(std::move(report));
            if(prototype.valid())authoritative[function.entry]=prototype;
            functions.push_back(ssa.get());owned.push_back(std::move(ssa));
        }
        // Include imported direct-call declarations even without a local body.
        for(const auto& function:analyzer_.functions())for(Address target:function.callees) {
            const auto declaration=prototypeAt(target);if(declaration.valid())authoritative[target]=declaration;
        }
        for(const auto& report:analyzer_.indirectFlowReports())for(const auto& site:report.second.sites)if(site.call && site.importSlot!=kNoAddress) {
            const auto declaration=prototypeAt(site.importSlot);if(declaration.valid())authoritative[site.importSlot]=declaration;
        }
        InterproceduralPrototypeOptions options;options.maxValues=250000;options.maxInstructions=250000;options.convention=image_.defaultCallingConvention();
        // The header of the pseudo-C shows the same answer.
        options.returned=signatures.results;
        const auto status=inferInterproceduralPrototypes(functions,authoritative,indirect,&prototypeEvidence_,options);
        if(!status.ok())return status.toString();prototypeEvidenceExcluded_=excluded;prototypeEvidenceBuilt_=true;
    }
    std::ostringstream text;text<<"Call-graph prototype constraints; iterations="<<prototypeEvidence_.iterations<<" converged="<<(prototypeEvidence_.converged?"yes":"no")<<"\n";
    text<<"Unknown argument counts, unnamed variadic arguments and absent results are not fabricated as signatures. Authoritative user/DWARF/library declarations win.\n";
    text<<"An argument is only bound by a call input whose value, width and storage location all agree with the convention; a matching ABI position alone is reported unproven.\n";
    if(prototypeEvidenceExcluded_)text<<prototypeEvidenceExcluded_<<" functions excluded by lifting/resource limits.\n";
    auto scalar=[&](const PrototypeScalarEvidence& evidence) {
        if(evidence.width)text<<static_cast<unsigned>(evidence.width)*8<<"-bit";else text<<"unknown width";
        if(evidence.pointer)text<<" address/pointer evidence";
        for(const auto& provenance:evidence.provenance)text<<"; "<<provenance;
    };
    auto state=[](PrototypeBindingState binding) {
        return binding==PrototypeBindingState::kProven?"proven binding":binding==PrototypeBindingState::kUnproven?"unproven binding":"no call input";
    };
    for(const auto& function:prototypeEvidence_.functions) {
        text<<"\n0x"<<std::hex<<function.entry<<std::dec<<' '<<displayNameAt(function.entry)<<" ["<<(function.authoritative?"authoritative":"inferred constraints")<<"]\n";
        text<<"  result: ";if(function.returnsVoid)text<<"declared void";
        else if(noResult(function.returned) && !function.result.width && !function.result.pointer)text<<"none, as far as the code shows";
        else if(floatingBytes(function.returned) && !function.result.width && !function.result.pointer)text<<unsigned(floatingBytes(function.returned))*8<<"-bit, in the floating-point register";
        else if(x87Bytes(function.returned) && !function.result.width && !function.result.pointer)text<<unsigned(x87Bytes(function.returned))*8<<"-bit, on the x87 stack";
        else {
            scalar(function.result);
            if(!function.authoritative && (function.result.width || function.result.pointer))
                text<<(function.result.binding==PrototypeBindingState::kProven?" [read by a caller]":" [no analyzed caller reads it; it may be leftover data]");
        }
        text<<'\n';
        if(function.secondResult.width){text<<"  second result register: ";scalar(function.secondResult);text<<'\n';}
        else if(function.returned==ResultKind::kWide)text<<"  second result register: written for the caller\n";
        if(function.floatingResult.width){text<<"  floating-point result: ";scalar(function.floatingResult);text<<'\n';}
        if(function.indirectResult)text<<"  result is stored through the indirect result register x8\n";
        if(function.variadic)text<<"  variadic: the body saves its unnamed argument registers; unnamed arguments are not listed\n";
        for(size_t i=0;i<function.parameters.size();++i){
            // An unused floating position says nothing; integer and stack positions keep their numbering.
            if(function.parameters[i].floating && !function.parameters[i].width)continue;
            text<<(function.parameters[i].floating?"  ABI floating argument ":"  ABI argument ")<<i<<": ";scalar(function.parameters[i]);text<<" ["<<state(function.parameters[i].binding)<<"]\n";}
        if(text.tellp()>1024*1024){text<<"\nReport output limit reached.\n";break;}
    }
    if(!prototypeEvidence_.calls.empty()) {
        text<<"\nCall inputs\n";
        for(const auto& call:prototypeEvidence_.calls) {
            text<<"  0x"<<std::hex<<call.site<<std::dec<<" in 0x"<<std::hex<<call.caller<<std::dec<<" ["<<(call.complete?"complete":"partial")<<" targets]\n";
            for(const auto& argument:call.arguments) {
                if(argument.state!=PrototypeBindingState::kProven && argument.reason.empty())continue;
                text<<(argument.floating?"    floating argument ":"    argument ")<<argument.slot<<' '<<(argument.stack?"entry SP +":"register byte ")<<argument.storage<<": "<<(argument.state==PrototypeBindingState::kProven?"proven":"unproven")<<"; "<<argument.reason<<'\n';
            }
            if(text.tellp()>1024*1024){text<<"\nReport output limit reached.\n";break;}
        }
    }
    return text.str();
}
} // namespace mint
