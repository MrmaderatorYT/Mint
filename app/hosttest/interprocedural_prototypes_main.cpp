#include <algorithm>
#include <initializer_list>
#include <iostream>
#include <map>
#include <vector>
#include "mint/analysis/interprocedural_prototypes.h"
#include "mint/ir/registers.h"

namespace {
using namespace mint;unsigned checks=0,failures=0;
bool expect(bool value,const char* name){++checks;if(!value){++failures;std::cerr<<"FAIL "<<name<<'\n';}return value;}
u8 width(Arch arch){return arch==Arch::kArm32 || arch==Arch::kThumb || arch==Arch::kX86_32 || arch==Arch::kRiscV32?4:8;}
u64 argument(Arch arch,unsigned slot=0){if(arch==Arch::kAArch64)return arm64::kXn(slot);if(arch==Arch::kArm32 || arch==Arch::kThumb)return arm32::kRn(slot);if(arch==Arch::kRiscV32 || arch==Arch::kRiscV64)return riscv::kXn(10+slot);return slot==0?x86::kRdi:x86::kRsi;}
u64 result(Arch arch){return arch==Arch::kRiscV32 || arch==Arch::kRiscV64?riscv::kXn(10):0;}
SsaId entry(SsaFunction* f,u64 offset,u8 bytes){const auto id=static_cast<SsaId>(f->values.size());f->values.push_back({Varnode::reg(offset,bytes),SsaDef::kEntry,0,0});return id;}
SsaId literal(SsaFunction* f,u64 value,u8 bytes){const auto id=static_cast<SsaId>(f->values.size());f->values.push_back({Varnode::constant(value,bytes),SsaDef::kConstant,0,0});return id;}
SsaId operation(SsaFunction* f,MintOp op,SsaId a,u8 bytes,SsaId b=kNoValue){const auto id=static_cast<SsaId>(f->values.size());f->values.push_back({Varnode::temp(id,bytes),SsaDef::kInsn,static_cast<u32>(f->insns.size()),0});SsaInsn instruction;instruction.dest=id;instruction.op=op;instruction.use[0]=a;instruction.use[1]=b;instruction.address=f->entry+f->insns.size()*4;f->insns.push_back(instruction);return id;}
SsaId call(SsaFunction* f,Address target,bool indirect=false){SsaInsn instruction;instruction.op=indirect?MintOp::kCallInd:MintOp::kCall;instruction.address=f->entry+0x10;instruction.use[0]=literal(f,target,width(f->arch));const auto id=static_cast<SsaId>(f->values.size());f->values.push_back({Varnode::reg(result(f->arch),width(f->arch)),SsaDef::kInsn,static_cast<u32>(f->insns.size()),0});instruction.clobbers={id};f->insns.push_back(instruction);return id;}
void finish(SsaFunction* f,SsaId value){SsaInsn returned;returned.op=MintOp::kReturn;returned.address=f->entry+0x20;f->returnValues.push_back({static_cast<u32>(f->insns.size()),value});f->insns.push_back(returned);SsaBlock block;block.start=f->entry;block.end=f->entry+0x24;block.insnCount=f->insns.size();f->blocks={block};}
// Define exactly `reg` (not a temporary) so the value's storage is the ABI slot.
SsaId assign(SsaFunction* f,u64 reg,u8 bytes,SsaId value){const auto id=static_cast<SsaId>(f->values.size());f->values.push_back({Varnode::reg(reg,bytes),SsaDef::kInsn,static_cast<u32>(f->insns.size()),0});SsaInsn instruction;instruction.dest=id;instruction.op=MintOp::kCopy;instruction.use[0]=value;instruction.address=f->entry+f->insns.size()*4;f->insns.push_back(instruction);return id;}
SsaId assignConstant(SsaFunction* f,u64 reg,u8 bytes,u64 value){return assign(f,reg,bytes,literal(f,value,bytes));}
void store(SsaFunction* f,SsaId address,SsaId value){SsaInsn instruction;instruction.op=MintOp::kStore;instruction.use[0]=address;instruction.use[1]=value;instruction.address=f->entry+f->insns.size()*4;f->insns.push_back(instruction);}
// A call plus explicit caller-saved clobbers. The clobbered value has a call
// destination index but no width of its own — the "register happens to hold
// something" case.
SsaId callClobbering(SsaFunction* f,Address target,std::initializer_list<u64> clobbered){
    SsaInsn instruction;instruction.op=MintOp::kCall;instruction.address=f->entry+0x30;instruction.use[0]=literal(f,target,width(f->arch));
    const auto index=static_cast<u32>(f->insns.size());
    const auto id=static_cast<SsaId>(f->values.size());f->values.push_back({Varnode::reg(result(f->arch),width(f->arch)),SsaDef::kInsn,index,0});instruction.clobbers.push_back(id);
    for(u64 reg:clobbered){const auto clobber=static_cast<SsaId>(f->values.size());f->values.push_back({Varnode::reg(reg,width(f->arch)),SsaDef::kInsn,index,0});instruction.clobbers.push_back(clobber);}
    f->insns.push_back(instruction);return id;
}
u64 slotRegister(Arch arch,unsigned slot){
    if(arch==Arch::kAArch64)return arm64::kXn(slot);
    if(arch==Arch::kRiscV32||arch==Arch::kRiscV64)return riscv::kXn(10+slot);
    if(arch==Arch::kArm32||arch==Arch::kThumb)return arm32::kRn(slot);
    static const u64 sysv[6]={x86::kRdi,x86::kRsi,x86::kRdx,x86::kRcx,x86::kR8,x86::kGpr(9)};
    return slot<6?sysv[slot]:x86::kGpr(slot-6);
}
// A callee that consumes its first argument as an eight-byte pointer, and one
// that consumes it as a single byte.
SsaFunction consuming(Arch arch,u8 bytes,Address at=0x2000){SsaFunction f;f.entry=at;f.arch=arch;const auto parameter=entry(&f,slotRegister(arch,0),width(arch));
    if(bytes==width(arch))finish(&f,operation(&f,MintOp::kLoad,parameter,bytes));
    else finish(&f,operation(&f,MintOp::kTrunc,parameter,bytes));
    return f;}
SsaFunction callee(Arch arch,Address at=0x2000){SsaFunction f;f.entry=at;f.arch=arch;const auto parameter=entry(&f,argument(arch),width(arch));const auto narrowed=operation(&f,MintOp::kTrunc,parameter,4);const auto one=literal(&f,1,4);const auto sum=operation(&f,MintOp::kAdd,narrowed,4,one);finish(&f,sum);return f;}
SsaFunction forwarding(Arch arch,Address at,Address target,bool indirect=false){SsaFunction f;f.entry=at;f.arch=arch;entry(&f,argument(arch),width(arch));const auto value=call(&f,target,indirect);finish(&f,value);return f;}
const FunctionPrototypeEvidence* find(const InterproceduralPrototypeReport& report,Address entry){const auto found=std::find_if(report.functions.begin(),report.functions.end(),[&](const auto& f){return f.entry==entry;});return found==report.functions.end()?nullptr:&*found;}
const PrototypeArgumentBinding* binding(const InterproceduralPrototypeReport& report,size_t call,unsigned slot){if(call>=report.calls.size() || slot>=report.calls[call].arguments.size())return nullptr;return &report.calls[call].arguments[slot];}

// A value, its width and its storage all agree with the convention.
void provenInputs(Arch arch){
    InterproceduralPrototypeReport report;
    auto callee=consuming(arch,width(arch));
    SsaFunction caller;caller.entry=0x1000;caller.arch=arch;
    assignConstant(&caller,slotRegister(arch,0),width(arch),0x11);
    finish(&caller,call(&caller,callee.entry));
    if(expect(inferInterproceduralPrototypes({&caller,&callee},{},{},&report).ok() && report.converged,"full-width input fixedpoint")){
        const auto* first=binding(report,0,0);
        expect(first && first->state==PrototypeBindingState::kProven && first->width==width(arch) && !first->reason.empty(),"full-width value in the slot register binds");
        expect(find(report,callee.entry)->parameters[0].binding==PrototypeBindingState::kProven,"callee position records the proven input");
    }
    // A byte argument is narrow on both sides and still proven.
    auto narrow=consuming(arch,1);
    SsaFunction byteCaller;byteCaller.entry=0x1000;byteCaller.arch=arch;
    assignConstant(&byteCaller,slotRegister(arch,0),1,0x11);
    finish(&byteCaller,call(&byteCaller,narrow.entry));
    if(expect(inferInterproceduralPrototypes({&byteCaller,&narrow},{},{},&report).ok() && report.converged,"byte argument fixedpoint")){
        const auto* byte=binding(report,0,0);
        expect(byte && byte->state==PrototypeBindingState::kProven && byte->width==1,"a single byte in a wide slot proves a byte parameter");
        expect(find(report,narrow.entry)->parameters[0].binding==PrototypeBindingState::kProven,"byte parameter records its proof");
    }
}
// A matching position is not proof: the register may hold a clobber nobody
// knows the width of.
void clobberedPredecessor(Arch arch){
    InterproceduralPrototypeReport report;
    auto target=consuming(arch,width(arch));
    SsaFunction caller;caller.entry=0x1000;caller.arch=arch;
    callClobbering(&caller,0x9000,{slotRegister(arch,0)});
    finish(&caller,call(&caller,target.entry));
    if(expect(inferInterproceduralPrototypes({&caller,&target},{},{},&report).ok() && report.converged,"clobbered predecessor fixedpoint")){
        const auto* first=binding(report,0,0);
        expect(first && first->state==PrototypeBindingState::kUnproven && first->reason.find("width")!=std::string::npos,"a clobbered slot without a proven width does not bind");
        expect(find(report,target.entry)->parameters[0].binding==PrototypeBindingState::kUnproven,"callee position stays unproven");
        expect(find(report,0x1000)->parameters[0].width==0,"an unproven input does not widen the caller's own parameter");
    }
}
void widthMismatch(){
    InterproceduralPrototypeReport report;
    auto target=consuming(Arch::kX86_64,8,0x2000);
    SsaFunction caller;caller.entry=0x1000;caller.arch=Arch::kX86_64;
    assignConstant(&caller,x86::kRdi,4,0x11);
    finish(&caller,call(&caller,target.entry));
    if(expect(inferInterproceduralPrototypes({&caller,&target},{},{},&report).ok() && report.converged,"width mismatch fixedpoint")){
        const auto* first=binding(report,0,0);
        expect(first && first->state==PrototypeBindingState::kUnproven && first->reason.find("32-bit value in a 64-bit ABI slot")!=std::string::npos,"a 32-bit write does not prove a 64-bit slot");
        expect(find(report,target.entry)->parameters[0].binding==PrototypeBindingState::kUnproven,"the callee position stays unproven");
        expect(find(report,0x1000)->parameters[0].width==0,"the mismatch does not widen the caller's own parameter");
    }
    auto narrow=consuming(Arch::kX86_64,1,0x2000);
    SsaFunction byteCaller;byteCaller.entry=0x1000;byteCaller.arch=Arch::kX86_64;
    assignConstant(&byteCaller,x86::kRdi,4,0x11);
    finish(&byteCaller,call(&byteCaller,narrow.entry));
    expect(inferInterproceduralPrototypes({&byteCaller,&narrow},{},{},&report).ok() && binding(report,0,0)->state==PrototypeBindingState::kProven,"32 bits still cover a one-byte parameter");
}
// A stack argument has no register, so only a store into the exact slot counts.
void stackInputs(){
    InterproceduralPrototypeReport report;
    auto target=consuming(Arch::kX86_64,8,0x2000);
    SsaFunction caller;caller.entry=0x1000;caller.arch=Arch::kX86_64;
    const auto lower=[](SsaFunction* f,u64 bytes){const auto sp=entry(f,x86::kRsp,8);return assign(f,x86::kRsp,8,operation(f,MintOp::kSub,sp,8,literal(f,bytes,8)));};
    // The slot is counted from the stack pointer at the call; the return address goes below it.
    store(&caller,lower(&caller,16),literal(&caller,0x22,8));
    finish(&caller,call(&caller,target.entry));
    if(expect(inferInterproceduralPrototypes({&caller,&target},{},{},&report).ok() && report.converged,"stack argument fixedpoint")){
        const auto* sixth=binding(report,0,6);
        expect(sixth && sixth->stack && sixth->storage==8 && sixth->state==PrototypeBindingState::kProven && sixth->width==8,"a store at the stack pointer of the call proves the first SysV64 stack argument");
        expect(find(report,target.entry)->parameters[6].binding==PrototypeBindingState::kProven,"the stack position records the proof");
        const auto* first=binding(report,0,0);
        expect(first && first->state==PrototypeBindingState::kProven && !first->stack,"register slots stay proven alongside the stack slot");
    }
    SsaFunction shifted;shifted.entry=0x1000;shifted.arch=Arch::kX86_64;
    const auto shiftedSp=lower(&shifted,16);
    store(&shifted,operation(&shifted,MintOp::kAdd,shiftedSp,8,literal(&shifted,8,8)),literal(&shifted,0x22,8));
    finish(&shifted,call(&shifted,target.entry));
    if(expect(inferInterproceduralPrototypes({&shifted,&target},{},{},&report).ok() && report.converged,"neighbouring stack store fixedpoint")){
        const auto* sixth=binding(report,0,6);
        expect(sixth && sixth->state==PrototypeBindingState::kUnproven && sixth->reason.find("no store")!=std::string::npos,"the second slot is not proof for the first argument");
    }
    // The caller's own incoming argument is not an outgoing one: entry SP+8 belongs to whoever called it.
    SsaFunction incoming;incoming.entry=0x1000;incoming.arch=Arch::kX86_64;
    store(&incoming,operation(&incoming,MintOp::kAdd,entry(&incoming,x86::kRsp,8),8,literal(&incoming,8,8)),literal(&incoming,0x22,8));
    lower(&incoming,16);finish(&incoming,call(&incoming,target.entry));
    if(expect(inferInterproceduralPrototypes({&incoming,&target},{},{},&report).ok() && report.converged,"incoming stack store fixedpoint")){
        const auto* sixth=binding(report,0,6);
        expect(sixth && sixth->state==PrototypeBindingState::kUnproven,"a store into the caller's own argument area passes nothing");
    }
}

void fixedpoint(Arch arch){
    auto inner=callee(arch),middle=forwarding(arch,0x1800,0x2000),outer=forwarding(arch,0x1000,0x1800);InterproceduralPrototypeReport report;
    if(!expect(inferInterproceduralPrototypes({&outer,&inner,&middle},{},{},&report).ok() && report.converged,"deterministic interprocedural fixedpoint"))return;
    for(Address address:{Address{0x1000},Address{0x1800},Address{0x2000}}){const auto* f=find(report,address);if(!expect(f!=nullptr,"all functions represented"))continue;expect(f->result.width==4 && !f->returnsVoid && !f->authoritative && !f->parameterCountKnown && !f->declaration.valid(),"forwarded return width is observed, not an invented declaration");expect(!f->parameters.empty() && f->parameters[0].width==4,"callee argument width propagates across call graph");}
    expect(report.calls.size()==2 && report.calls[0].caller==0x1000 && report.calls[0].complete,"sorted direct call evidence");
    InterproceduralPrototypeReport reversed;expect(inferInterproceduralPrototypes({&inner,&middle,&outer},{},{},&reversed).ok() && reversed.converged && reversed.iterations==report.iterations && find(reversed,0x1000)->parameters[0].provenance==find(report,0x1000)->parameters[0].provenance,"input order cannot change inferred evidence");
}
void authoritative(){
    auto caller=forwarding(Arch::kAArch64,0x1000,0x9000);entry(&caller,arm64::kXn(1),8);
    UserPrototype declared;expect(parseUserPrototype("uint16_t(uint8_t count, void* buffer)",&declared).ok(),"authoritative declaration parser");InterproceduralPrototypeReport report;
    expect(inferInterproceduralPrototypes({&caller},{{0x9000,declared}},{},&report).ok() && report.converged,"imported signature fixedpoint");
    const auto* imported=find(report,0x9000);const auto* inferred=find(report,0x1000);
    expect(imported && imported->authoritative && imported->parameterCountKnown && imported->declaration.returnType==declared.returnType && imported->declaration.parameters[1].type=="void*" && imported->result.width==2,"authoritative imported declaration remains unchanged");
    expect(inferred && inferred->result.width==2 && inferred->parameters[0].width==1 && inferred->parameters[1].pointer && inferred->parameters[1].width==8,"imported result/scalar/pointer constraints propagate");
    UserPrototype pointerResult;parseUserPrototype("void*(void* buffer)",&pointerResult);
    expect(inferInterproceduralPrototypes({&caller},{{0x9000,pointerResult}},{},&report).ok() && report.converged && find(report,caller.entry)->result.width==8 && find(report,caller.entry)->result.pointer,"imported pointer return derives caller ABI width and propagates pointer evidence");
    // The caller reads the default result register, so only a declaration that
    // returns there is evidence about it (ABI-05).
    for(const auto& item:std::vector<std::pair<std::string,u8>>{{"@sysv64 uint64_t(uint64_t value)",0},{"f64(uint64_t value)",0},{"Unknown(uint64_t value)",0},{"@aapcs64 uint64_t(uint64_t value)",8}}){
        UserPrototype named;expect(parseUserPrototype(item.first,&named).ok(),"result storage declaration parses");
        expect(inferInterproceduralPrototypes({&caller},{{0x9000,named}},{},&report).ok() && report.converged && find(report,caller.entry)->result.width==item.second,("caller result evidence follows the declared result storage: "+item.first).c_str());
    }
    auto local=callee(Arch::kAArch64);UserPrototype explicitLocal;parseUserPrototype("void(uint8_t narrow)",&explicitLocal);
    expect(inferInterproceduralPrototypes({&local},{{local.entry,explicitLocal}},{},&report).ok() && find(report,local.entry)->returnsVoid && find(report,local.entry)->result.width==0 && find(report,local.entry)->parameters[0].width==1,"user void and narrow parameter override observed machine carriers");
}
void unknownAndIndirect(){
    SsaFunction unknown;unknown.entry=0x3000;unknown.arch=Arch::kAArch64;finish(&unknown,entry(&unknown,arm64::kXn(0),8));InterproceduralPrototypeReport report;
    expect(inferInterproceduralPrototypes({&unknown},{},{},&report).ok() && report.converged && find(report,0x3000)->result.width==0 && find(report,0x3000)->parameters[0].width==0,"unused live-in does not invent a result or parameter");
    auto recursive=forwarding(Arch::kAArch64,0x4000,0x4000);
    expect(inferInterproceduralPrototypes({&recursive},{},{},&report).ok() && report.converged && find(report,0x4000)->result.width==0,"recursive unknown return remains unknown");
    auto target=callee(Arch::kAArch64),caller=forwarding(Arch::kAArch64,0x1000,0x2000,true);
    IndirectFlowReport recovered;recovered.functionEntry=caller.entry;IndirectFlowSite site;site.call=true;site.address=0x1010;site.complete=true;site.targets.push_back({target.entry,target.entry,Arch::kAArch64});recovered.sites={site};
    expect(inferInterproceduralPrototypes({&caller,&target},{},{recovered},&report).ok() && report.converged && find(report,caller.entry)->result.width==4 && find(report,caller.entry)->parameters[0].width==4,"proven recovered call participates in fixedpoint");
    recovered.sites[0].complete=false;
    expect(inferInterproceduralPrototypes({&caller,&target},{},{recovered},&report).ok() && report.converged && find(report,caller.entry)->result.width==0 && find(report,caller.entry)->parameters[0].width==0 && !report.calls[0].complete,"partial call targets are evidence only, not definitive constraints");
    auto stack=callee(Arch::kX86_32);
    expect(inferInterproceduralPrototypes({&stack},{},{},&report).ok() && !find(report,stack.entry)->parameters.empty() && find(report,stack.entry)->parameters[0].width==0 && find(report,stack.entry)->parameters[0].binding==PrototypeBindingState::kNoBinding && !find(report,stack.entry)->parameterCountKnown,"x86-32 keeps stack positions instead of register argument guesses");
    InterproceduralPrototypeOptions limited;limited.maxWork=1;
    expect(inferInterproceduralPrototypes({&caller,&target},{},{},&report,limited).ok() && !report.converged,"work cutoff reports incomplete inference");
    report.iterations=0xdead;expect(!inferInterproceduralPrototypes({&target,&target},{},{},&report).ok() && report.iterations==0xdead,"duplicate function fails transactionally");
    auto broken=target;broken.insns[0].use[0]=0xfffffffe;
    expect(!inferInterproceduralPrototypes({&broken},{},{},&report).ok(),"malformed SSA rejected");
    SsaFunction pointerArithmetic;pointerArithmetic.entry=0x5000;pointerArithmetic.arch=Arch::kAArch64;
    const auto base=entry(&pointerArithmetic,arm64::kXn(0),8),offset=literal(&pointerArithmetic,8,8);
    const auto address=operation(&pointerArithmetic,MintOp::kAdd,base,8,offset);
    finish(&pointerArithmetic,operation(&pointerArithmetic,MintOp::kLoad,address,4));
    expect(inferInterproceduralPrototypes({&pointerArithmetic},{},{},&report).ok() && report.converged && find(report,0x5000)->parameters[0].pointer && find(report,0x5000)->parameters[0].width==8,"pointer-plus-literal memory address constrains only base parameter");
}
}
int main(){for(Arch arch:{Arch::kAArch64,Arch::kX86_64,Arch::kArm32,Arch::kThumb,Arch::kRiscV32,Arch::kRiscV64})fixedpoint(arch);for(Arch arch:{Arch::kAArch64,Arch::kX86_64}){provenInputs(arch);clobberedPredecessor(arch);}widthMismatch();stackInputs();authoritative();unknownAndIndirect();std::cout<<"Interprocedural prototype contracts: "<<checks<<" checks, "<<failures<<" failures\n";return failures?1:0;}
