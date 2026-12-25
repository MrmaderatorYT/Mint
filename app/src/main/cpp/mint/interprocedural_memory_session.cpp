#include "mint/session.h"
#include "mint/analysis/address_entries.h"
#include "mint/analysis/callee_cleanup.h"
#include "mint/analysis/jump_table_recovery.h"
#include "mint/analysis/library_contracts.h"
#include "mint/analysis/no_return.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/normalize.h"
#include "mint/ir/tail_exits.h"
#include "mint/ssa/ssa_builder.h"
#include <algorithm>
#include <map>

namespace mint {
bool Session::liftBody(const Function& function,Lifter* lifter,IrFunction* output) const {
    if(function.instructions.size()>10000)return false;
    const auto mode=function.decodeArch==Arch::kUnknown?image_.arch():function.decodeArch;
    if((!lifter->ready() || lifter->arch()!=mode) && !lifter->open(mode).ok())return false;
    IrFunction& ir=*output;
    if(!lifter->liftFunction(function,image_.memory(),&ir).ok() || !ir.verify().empty() || ir.insns.size()>50000)return false;
    // The same control flow the decompiler shows: jump tables, calls that do not
    // return, callees that remove their arguments, and a jump to another function as
    // the call and return it stands for.
    JumpTableRecovery recovery;recoverJumpTables(image_,ir,&recovery);augmentIrCfg(&ir,recovery);
    const auto known=[this](Address address){return analyzer_.functionAt(address);};
    bindImports(&ir,[&](Address site){return importSlotAt(function.entry,site);});
    bindJumps(&ir,[&](Address site){return function.leavesFor(site);});
    endBlocksAtNoReturnCalls(&ir,[&](Address address,Address site){return neverReturns(function.entry,site,address);});
    cleanUpBehindCalls(&ir);
    ImportBinding import;
    lowerTailExits(&ir,[&](Address address){return known(address)!=nullptr||image_.importBehind(address,&import);},[](Address){return false;},
                   [this](Address address){return removedArguments(address);});
    unbindJumps(&ir);
    normalizeRegisterAccesses(&ir);
    return ir.insns.size()<=100000;
}
std::shared_ptr<const SsaFunction> Session::buildMemoryBody(Address target,Lifter* lifter) const {
    const auto* function=analyzer_.functionAt(target);IrFunction ir;
    // Constants written to a part of a register become constants again, as they do
    // in the function that is shown.
    if(!function || function->incomplete || !liftBody(*function,lifter,&ir) || !simplifyIr(&ir).ok())return {};
    auto ssa=std::make_shared<SsaFunction>();
    if(!buildSsa(ir,ssa.get()).ok() || !ssa->verify().empty())return {};
    return ssa;
}
std::shared_ptr<const SsaFunction> Session::memoryBody(Address target,Lifter* lifter) {
    // Neighbours share most of their callees, and a body costs far more to build than to keep.
    constexpr size_t kMaxInstructions=64000,kMaxFunctions=4096;
    auto& cache=memoryBodies_;
    if(const auto found=cache.functions.find(target);found!=cache.functions.end()) {
        found->second.used=cache.run;return found->second.function;
    }
    auto body=buildMemoryBody(target,lifter);const size_t size=body?body->insns.size():0;
    if(cache.instructions+size>kMaxInstructions || cache.functions.size()>=kMaxFunctions) {
        // The longest unused go first. This decompilation holds what it has used so far itself,
        // so dropping that would free nothing.
        std::vector<std::pair<u64,Address>> old;
        for(const auto& item:cache.functions)if(item.second.used!=cache.run)old.push_back({item.second.used,item.first});
        std::sort(old.begin(),old.end());
        for(const auto& item:old) {
            if(cache.instructions+size<=kMaxInstructions/4*3 && cache.functions.size()<=kMaxFunctions/4*3)break;
            const auto found=cache.functions.find(item.second);
            if(found->second.function)cache.instructions-=found->second.function->insns.size();
            cache.functions.erase(found);
        }
    }
    if(cache.instructions+size<=kMaxInstructions && cache.functions.size()<kMaxFunctions) {
        cache.functions[target]={body,cache.run};cache.instructions+=size;
    }
    return body;
}
MemoryFunctionResolver Session::decompilerMemoryFunctions() {
    // Scoped to one decompilation on the serialized Session worker. The model
    // owns immutable body snapshots, never a pointer into mutable discovery IR.
    struct Bodies {
        std::map<Address,std::shared_ptr<const SsaFunction>> functions;
        size_t values=0,instructions=0;
        Lifter lifter;
    };
    auto bodies=std::make_shared<Bodies>();++memoryBodies_.run;
    return [this,bodies](Address target)->std::shared_ptr<const SsaFunction> {
        if(cancel_.load())return {};
        const auto found=bodies->functions.find(target);
        if(found!=bodies->functions.end())return found->second;
        if(bodies->functions.size()>=1024)return {};
        auto& result=bodies->functions[target];
        auto ssa=memoryBody(target,&bodies->lifter);
        if(!ssa || ssa->values.size()>250000-bodies->values || ssa->insns.size()>250000-bodies->instructions)return {};
        bodies->values+=ssa->values.size();bodies->instructions+=ssa->insns.size();
        result=std::move(ssa);return result;
    };
}
MemoryContractResolver Session::importContracts() const {
    return [contracts=libraryContracts(image_)](Address address,bool slot) {
        auto found=contracts(address,slot);
        return found||slot ? found : contracts(address,true);
    };
}
MemoryAnalysisOptions Session::decompilerMemoryModel(const MemoryFunctionResolver& functions) {
    MemoryAnalysisOptions options;
    options.functions=functions;options.contracts=importContracts();options.convention=true;options.registerArguments=image_.format()==ImageFormat::kPe64?2:0;
    options.importSlot=[this](u64 address){ImportBinding import;return image_.importBehind(address,&import);};
    options.fixedWord=[this](u64 address,u8 size,u64* value){return fixedWord(image_,address,size,value);};
    options.globalAddress=[this](u64 address) {
        const auto& segments=image_.memory().segments();
        return std::any_of(segments.begin(),segments.end(),[&](const MemorySegment& segment){return segment.writable()&&segment.contains(address);});
    };
    return options;
}
}
