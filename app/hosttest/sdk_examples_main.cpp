// SDK-02. These modules come from isolated, installed C projects. All input
// bytes belong to this test. Only Mint and its explicit fixture hooks run.
#include "mint/analysis/abi_model.h"
#include "mint/disasm/disassembler.h"
#include "mint/ir/lifter.h"
#include "mint/plugin/architecture_bridge.h"
#include "mint/plugin/plugin_diagnostics.h"
#include "mint/session.h"
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fstream>
#include <iostream>

using namespace mint;
namespace {
constexpr Address entry = 0x1000;
constexpr Arch decoder = static_cast<Arch>(201), lifter = static_cast<Arch>(202), abi = static_cast<Arch>(203);
unsigned checks;
void check(bool ok,const std::string& what) {
    ++checks;
    if(!ok){std::cerr << "External SDK: " << what << '\n';std::exit(1);}
}
void okay(const Status& status,const std::string& what) {check(status.ok(),what+" "+status.toString());}

void edits(const char* command,const char* pass) {
    const char* input="program.bin";
    const char* project="project.mint";
    const u8 bytes[]={0xb8,42,0,0,0,0xc3};
    std::ofstream(input,std::ios::binary).write(reinterpret_cast<const char*>(bytes),sizeof(bytes));
    const auto open=[&](Session& session) {
        okay(session.openRawPath(input,Arch::kX86_64,entry,entry),"open synthetic Program");
        okay(session.attachProject(project),"attach project");
        okay(session.analyze(),"analyze synthetic Program");
    };
    const auto read=[](Session& session) {
        std::string output;
        okay(session.runPlugin("names/first","",false,&output),"invoke external command");
        return output;
    };
    const std::string label="sdk_selected";
    {
        Session session;
        open(session);
        okay(session.loadPlugin(command,true),"load command");
        okay(session.loadPlugin(pass,true),"load pass");
        const auto original=read(session);
        const auto before=session.decompiledCFor(entry);
        const auto revision=session.program().revision();
        check(!original.empty() && before.find(label)==std::string::npos,"warm baseline views");
        std::string output;
        check(!session.runPlugin("labels/rename",label,false,&output).ok() && session.program().revision()==revision &&
              read(session)==original,"read-only denial leaves data unchanged");
        check(!session.runPlugin("labels/rename",std::string(65537,'a'),true,&output).ok() &&
              session.program().revision()==revision,"over-limit pass input refused");
        okay(session.runPlugin("labels/rename",label,true,&output),"authorized analysis pass");
        check(read(session)==label && session.decompiledCFor(entry).find(label)!=std::string::npos,
              "command and warm pseudo-C refresh after rename");
        okay(session.undoEdit(false),"undo pass edit");
        check(read(session)==original && session.decompiledCFor(entry)==before,"undo invalidates both views");
        okay(session.undoEdit(true),"redo pass edit");
        check(read(session)==label,"redo refreshes names");
    }
    Session reopened;
    open(reopened);
    std::string output;
    check(!reopened.runPlugin("names/first","",false,&output).ok() &&
          !reopened.runPlugin("labels/rename","different",true,&output).ok(),"no hooks automatically reload");
    okay(reopened.loadPlugin(command,true),"explicit command reload");
    check(read(reopened)==label && reopened.decompiledCFor(entry).find(label)!=std::string::npos,"edit survives reopen");
    okay(reopened.unloadPlugin("names"),"revoke command");
    check(!reopened.runPlugin("names/first","",false,&output).ok(),"revoked command no longer callable");
}

void samples(const char* decodePath,const char* liftPath,const char* abiPath) {
    PluginManager manager;
    okay(manager.load(decodePath,true),"register external decoder");
    okay(manager.load(liftPath,true),"register external lifter");
    okay(manager.load(abiPath,true),"register external ABI");
    Disassembler disasm;
    okay(disasm.open(decoder),"open decoder");
    const u8 bytes[]={0x00,0xff,0x77};
    DecodedInsn out;
    check(disasm.decodeVerbose(entry,{bytes,3},&out) && out.mnemonic=="idle" && out.record.size==1,"decoded toy instruction");
    check(disasm.decodeVerbose(entry+1,{bytes+1,2},&out) && out.record.flow==FlowKind::kReturn,"return flow");
    check(!disasm.decodeVerbose(entry+2,{bytes+2,1},&out) && out.record.flow==FlowKind::kInvalid && out.mnemonic.empty(),
          "undecodable byte cannot reuse the last instruction");
    check(!architecturePluginHasLifter(decoder),"decoder alone supplies no semantic claim");
    const u8 code[]={0x10,42,0xff};
    Lifter lift;
    okay(lift.open(lifter),"open lifter");
    IrFunction fn; fn.arch=lifter;
    IrBuilder builder(&fn);
    check(lift.liftInstruction(entry,{code,1},&builder)==0 && fn.insns.empty(),"truncated immediate is not lifted");
    check(lift.liftInstruction(entry,{code,3},&builder)==2 && fn.insns.size()==1 &&
          fn.insns[0].op==MintOp::kCopy && fn.insns[0].a.offset==42 && fn.insns[0].dest==Varnode::reg(0,8),
          "external lifter produces the declared register assignment");
    std::ofstream("acc.bin",std::ios::binary).write(reinterpret_cast<const char*>(code),sizeof(code));
    Session session;
    okay(session.openRawPath("acc.bin",lifter,entry,entry),"import custom image");
    okay(session.attachProject("acc.mint"),"attach custom project");
    okay(session.analyze(),"analyze custom image");
    check(session.irTextFor(entry).find("0x2a")!=std::string::npos,"external IR reaches Session");
    okay(session.editAnnotation(entry,"prototype","uint64_t(void)"),"declare custom result");
    const auto text=session.decompiledCFor(entry);
    check(text.find("42")!=std::string::npos || text.find("0x2a")!=std::string::npos,"result reaches pseudo-C");
    Session same,changed;
    okay(same.openRawPath("acc.bin",lifter,entry,entry),"reopen with the original external ISA");
    okay(same.attachProject("acc.mint"),"same decoder identity accepts the project");
    okay(changed.openRawPath("acc.bin",decoder,entry,entry),"open same image with different external ISA");
    check(!changed.attachProject("acc.mint").ok(),"changed decoder cannot reuse the first ISA's persistent project");
    UserPrototype prototype;
    AbiModel model;
    okay(parseUserPrototype("uint64_t(uint64_t one, uint64_t two)",&prototype),"parse test signature");
    okay(buildAbiModel(abi,prototype,&model),"resolve external calling convention");
    check(model.parameters.size()==2 && model.parameters[0].pieces.at(0).storage==Varnode::reg(8,8) &&
          model.parameters[1].pieces.at(0).storage==Varnode::reg(24,8) && model.result.pieces.at(0).storage==Varnode::reg(16,8),
          "two arguments and result use distinct declared storage");
    okay(parseUserPrototype("uint64_t(uint64_t one, uint64_t two, uint64_t three)",&prototype),"parse wider signature");
    check(buildAbiModel(abi,prototype,&model).code()==ErrorCode::kUnsupported,"no invented third register or stack slot");
    okay(parseUserPrototype("double(double one)",&prototype),"parse floating signature");
    check(buildAbiModel(abi,prototype,&model).code()==ErrorCode::kUnsupported,"no invented floating convention");
    const u8 ret[]={0xaa};
    Lifter custom;
    okay(custom.open(abi),"open ABI sample lifter");
    IrFunction body;body.arch=abi;
    IrBuilder output(&body);
    check(custom.liftInstruction(entry,{ret,1},&output)==1 && body.insns.size()==2 &&
          body.insns[0].a==Varnode::reg(8,8) && body.insns[0].dest==Varnode::reg(16,8) &&
          body.insns[1].op==MintOp::kReturn,"semantic outputs agree with the declared ABI");
}

// Exercise bad output using copies of the registered example's metadata. The
// sample itself never needs a special test mode. Its original library is pinned.
int badDecode(void*,uint64_t,const uint8_t*,size_t,MintArchitectureInstructionV1* output) {
    output->size=2;std::strcpy(output->mnemonic,"wide");return 0;
}
int badLift(void*,uint64_t,const uint8_t*,size_t,MintSemanticFragmentV2* output) {
    output->operation_count=65;return 0;
}
void malformed(const char* abiPath) {
    void* module=dlopen(abiPath,RTLD_LOCAL|RTLD_NOW);
    check(module,"reopen fixture for negative table copies");
    const auto api=reinterpret_cast<MintArchitecturePluginEntryV2>(dlsym(module,"mint_architecture_plugin_v2"));
    check(api,"external ABI entry");
    auto table=*api();
    auto bases=*table.decoders;
    auto arch=*bases.architectures;
    auto sem=*table.semantics;
    table.decoders=&bases;bases.architectures=&arch;table.semantics=&sem;
    std::strcpy(bases.id,"external-negative");
    std::strcpy(arch.id,"external-negative-architecture");
    sem.architecture=arch.architecture=204;
    sem.argument_offsets[1]=sem.argument_offsets[0];
    check(!registerArchitecturePluginV2(&table).ok(),"duplicate argument registers rejected before registration");
    sem.argument_offsets[1]=24;
    sem.register_count=1025;
    check(!registerArchitecturePluginV2(&table).ok(),"oversized register table refused before indexing");
    sem.register_count=4;
    sem.lift=badLift;
    okay(registerArchitecturePluginV2(&table),"corrected table can claim the unused ID");
    Lifter lifter;
    okay(lifter.open(static_cast<Arch>(204)),"open malformed-output lifter");
    const u8 code[]={0xaa};
    IrFunction fn;fn.arch=static_cast<Arch>(204);
    IrBuilder builder(&fn);
    clearPluginRejections();
    check(lifter.liftInstruction(entry,{code,1},&builder)==1 && fn.insns.size()==1 &&
          fn.insns[0].op==MintOp::kIntrinsic && pluginRejectionText().find("64 operations")!=std::string::npos,
          "excess operations become one visible intrinsic and a diagnostic");
    std::strcpy(bases.id,"external-bad-decoder");
    std::strcpy(arch.id,"external-bad-decoder-arch");
    arch.architecture=205;arch.decode=badDecode;
    okay(registerArchitecturePlugin(&bases),"register decoder with a bounded input");
    Disassembler disasm;
    okay(disasm.open(static_cast<Arch>(205)),"open malformed-output decoder");
    DecodedInsn result;
    check(!disasm.decodeVerbose(entry,{code,1},&result) && result.mnemonic.empty() && result.record.flow==FlowKind::kInvalid,
          "excessive decoder width never propagates");
    dlclose(module);
}
} // namespace
int main(int argc,char** argv) {
    if(argc!=6)return 2;
    edits(argv[1],argv[2]);
    samples(argv[3],argv[4],argv[5]);
    malformed(argv[5]);
    std::cout << checks << " external SDK checks passed\n";
}
