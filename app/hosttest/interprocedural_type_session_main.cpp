#include "mint/session.h"
#include "program_fresh_oracle.h"

#include <cstdlib>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <unistd.h>
#include <vector>

using namespace mint;
namespace {
unsigned checks=0;
void require(bool value,const std::string& label){++checks;if(!value){std::cerr<<"interprocedural type Session: "<<label<<'\n';std::exit(1);}}
std::string temporary(){auto path=(std::filesystem::temp_directory_path()/"mint-type-session-XXXXXX").string();const int fd=mkstemp(path.data());require(fd>=0,"owned temporary file");close(fd);return path;}
struct Files {
    std::string binary=temporary(),project=temporary();
    Files(){unlink(project.c_str());}
    ~Files(){unlink(binary.c_str());unlink(project.c_str());unlink((project+".analysis").c_str());}
};
void open(Session& session,const Files& files){require(session.openRawPath(files.binary,Arch::kAArch64,0x1000,0x1000).ok()&&session.attachProject(files.project).ok()&&session.analyze().ok(),"open persistent type fixture");}
void compareFresh(Session& session, const Files& files, const char* step) {
    const auto status = testing::matchesFreshAnalysis(session, files.project, [&](Session& oracle) {
        return oracle.openRawPath(files.binary, Arch::kAArch64, 0x1000, 0x1000);
    });
    require(status.ok(), std::string(step) + " matches full analysis: " + status.toString());
}
void shape(const std::string& text,bool shifted){
    require(text.find("Interprocedural type evidence:")!=std::string::npos,"ordinary pseudo-C reports interprocedural type evidence");
    require(text.find("layout via")!=std::string::npos&&text.find("field_0")!=std::string::npos&&text.find("field_10")!=std::string::npos,"callee observations join the caller's single local field");
    require((text.find("field_8")!=std::string::npos)==!shifted&&(text.find("field_18")!=std::string::npos)==shifted,"caller layout reflects current callee access offsets");
    require(text.find("from 0x")!=std::string::npos,"imported fields retain native origin evidence");
}
void noImportedShape(const std::string& text,const char* label){require(text.find("field_8")==std::string::npos&&text.find("field_10")==std::string::npos&&text.find("field_18")==std::string::npos,label);}
void memoryContract(const std::string& text,bool transitive){
    // Layout hypotheses never authorize purity. The real wrapper saves LR in memory: only the
    // calling convention says that nothing of the caller lies there, and the text says so too.
    require(text.find("1 read-only calls; 0 selective write calls")!=std::string::npos&&text.find(transitive?" and 1 calls assume":" and 0 calls assume")!=std::string::npos,"type evidence preserves the independent memory-effect contract");
}
void propagatedLayouts(bool transitive){
    Files files;
    std::vector<u32> code(transitive?36:20,0xd503201f);
    // The caller has only field +0 locally. Keep the pointer in x19 across the
    // call and explicitly bind x0 at the call site. The other fields are visible
    // exclusively in the leaf, so their appearance proves cross-body recovery.
    const u32 caller[]={0xa9bf7bf3,0xaa0003f3,0xf9000261,0xaa1303e0,
        0x9400000c,0xf9400260,0xa8c17bf3,0xd65f03c0};
    for(unsigned n=0;n<8;++n)code[n]=caller[n];
    const unsigned leaf=transitive?32:16;
    if(transitive){
        code[16]=0xa9bf7bff; // stp xzr, x30, [sp, #-16]!
        code[17]=0xf9400009; // ldr x9, [x0]: explicit transitive pointer input
        code[18]=0x9400000e; // bl leaf
        code[19]=0xa8c17bff;
        code[20]=0xd65f03c0;
    }
    code[leaf]=0xf9400402; // ldr x2, [x0, #8]
    code[leaf+1]=0xf9400803; // ldr x3, [x0, #16]
    code[leaf+2]=0x8b030040; // add x0, x2, x3
    code[leaf+3]=0xd65f03c0;
    {std::ofstream out(files.binary,std::ios::binary);for(auto word:code)for(unsigned n=0;n<4;++n)out.put(static_cast<char>(word>>(n*8)));require(out.good(),"write native type fixture");}
    const Address leafEntry=0x1000+4*leaf;
    Session session;open(session,files);
    auto text=session.decompiledCFor(0x1000);shape(text,false);memoryContract(text,transitive);
    compareFresh(session, files, "initial inferred layout");
    require(session.editAnnotation(leafEntry,"patch","02 0c 40 f9").ok(),"move callee field access from +8 to +24");
    text=session.decompiledCFor(0x1000);shape(text,true);memoryContract(text,transitive);
    compareFresh(session, files, "callee field patch");
    require(session.undoEdit(false).ok(),"undo callee field patch");shape(session.decompiledCFor(0x1000),false);
    compareFresh(session, files, "field patch undo");
    require(session.undoEdit(true).ok(),"redo callee field patch");shape(session.decompiledCFor(0x1000),true);
    compareFresh(session, files, "field patch redo");
    Session reopened;open(reopened,files);shape(reopened.decompiledCFor(0x1000),true);
    require(testing::hasAnalysisMode(reopened, "restored"), "reopen inferred layout from the derived cache");
    compareFresh(reopened, files, "reopened patched type evidence");

    require(reopened.editAnnotation(leafEntry,"prototype","uint64_t(uint64_t scalar)").ok(),"declare authoritative scalar callee input");
    text=reopened.decompiledCFor(0x1000);noImportedShape(text,"authoritative scalar callee declaration blocks inferred pointer fields");memoryContract(text,transitive);
    compareFresh(reopened, files, "callee prototype edit");
    require(reopened.undoEdit(false).ok(),"undo callee scalar declaration");shape(reopened.decompiledCFor(0x1000),true);
    compareFresh(reopened, files, "callee prototype undo");
    require(reopened.undoEdit(true).ok(),"redo callee scalar declaration");noImportedShape(reopened.decompiledCFor(0x1000),"redo reinstates authoritative callee suppression");
    compareFresh(reopened, files, "callee prototype redo");
    Session declared;open(declared,files);noImportedShape(declared.decompiledCFor(0x1000),"callee declaration and inference suppression survive reopen");
    require(testing::hasAnalysisMode(declared, "restored"), "reuse code discovery with the new callee declaration");
    compareFresh(declared, files, "reopened callee prototype");

    require(reopened.undoEdit(false).ok(),"restore inferred callee input before caller override");
    require(reopened.editAnnotation(0x1000,"prototype","uint64_t(uint64_t scalar, uint64_t value)").ok(),"declare authoritative scalar caller inputs");
    text=reopened.decompiledCFor(0x1000);
    require(text.find("_start(uint64_t scalar, uint64_t value)")!=std::string::npos,"authoritative caller signature wins over inferred pointer kind");
    noImportedShape(text,"authoritative caller parameters suppress imported field hypotheses");
    compareFresh(reopened, files, "caller prototype edit");
    require(reopened.undoEdit(false).ok(),"undo caller declaration");shape(reopened.decompiledCFor(0x1000),true);
    compareFresh(reopened, files, "caller prototype undo");
    require(reopened.undoEdit(true).ok(),"redo caller declaration");noImportedShape(reopened.decompiledCFor(0x1000),"redo restores authoritative caller field suppression");
    compareFresh(reopened, files, "caller prototype redo");
    Session callerDeclared;open(callerDeclared,files);
    text=callerDeclared.decompiledCFor(0x1000);
    require(text.find("_start(uint64_t scalar, uint64_t value)")!=std::string::npos,"caller signature survives persistent reopening");
    noImportedShape(text,"caller declaration keeps imported fields suppressed after reopen");
    compareFresh(callerDeclared, files, "reopened caller prototype");

    require(callerDeclared.defineType("Packet=struct{head:u64;middle:u64;tail:u64;last:u64}").ok(),"define authoritative named layout");
    require(callerDeclared.editAnnotation(0x1000,"prototype","uint64_t(Packet* packet, uint64_t value)").ok(),"bind caller to authoritative named pointer");
    text=callerDeclared.decompiledCFor(0x1000);
    require(text.find("Packet* packet")!=std::string::npos&&text.find("->head")!=std::string::npos,"named authoritative fields retain their existing decompiler rendering");
    noImportedShape(text,"inferred field names do not replace authoritative named layout");
    compareFresh(callerDeclared, files, "user type and caller prototype edit");
    require(callerDeclared.undoEdit(false).ok(), "undo the named pointer binding");
    require(callerDeclared.decompiledCFor(0x1000).find("_start(uint64_t scalar, uint64_t value)") != std::string::npos,
            "undo of the named pointer binding restores the preceding scalar prototype");
    compareFresh(callerDeclared, files, "named pointer prototype undo");
    require(callerDeclared.undoEdit(true).ok(), "redo the named pointer binding");
    require(callerDeclared.decompiledCFor(0x1000).find("->head") != std::string::npos,
            "redo restores access through the authoritative named field");
    compareFresh(callerDeclared, files, "named pointer prototype redo");

    require(testing::corruptDerivedCache(files.project).ok(), "corrupt test-owned type derived cache");
    Session rebuilt;
    open(rebuilt, files);
    require(testing::hasAnalysisMode(rebuilt, "full"), "corrupt type cache falls back to full discovery");
    require(rebuilt.annotation(leafEntry, "patch") == "02 0c 40 f9" &&
            rebuilt.annotation(0x1000, "prototype") == "uint64_t(Packet* packet, uint64_t value)" &&
            !rebuilt.program().types().declarationFor("Packet").empty(),
            "cache repair preserves the confirmed code patch, prototype, and layout definition");
    text = rebuilt.decompiledCFor(0x1000);
    require(text.find("Packet* packet") != std::string::npos && text.find("->head") != std::string::npos,
            "rebuilt type evidence retains the named field");
    noImportedShape(text, "cache repair does not reintroduce stale inferred layouts");
    compareFresh(rebuilt, files, "corrupt type cache recovery");
    Session repaired;
    open(repaired, files);
    require(testing::hasAnalysisMode(repaired, "restored"), "repaired type cache is reusable");
    compareFresh(repaired, files, "restored derived cache after type cache repair");
}
// Fields that a function sees only because of the functions around it: behind a pointer that
// another one returns, and behind an argument, when all callers show them.
void resultsAndCallers() {
    Files files;
    const u32 program[] = {
        // 0x1000: hands its argument to the next three functions and calls the fifth one.
        0xa9bf7bf3, 0xaa0003f3, 0x94000008, 0xaa1303e0, 0x9400000d, 0xaa1303e0, 0x94000012, 0x94000017, 0xa8c17bf3, 0xd65f03c0,
        // 0x1028 and 0x1044: ldr x2, [x0, #8]; ldr x3, [x0, #16]; bl 0x106c
        0xa9bf7bff, 0xf9400402, 0xf9400803, 0x8b030041, 0x9400000d, 0xa8c17bff, 0xd65f03c0,
        0xa9bf7bff, 0xf9400402, 0xf9400803, 0xcb030041, 0x94000006, 0xa8c17bff, 0xd65f03c0,
        // 0x1060: nop; mov x0, #0; ret
        0xd503201f, 0xd2800000, 0xd65f03c0,
        // 0x106c: ldr x4, [x0]; add x0, x4, x1; ret
        0xf9400004, 0x8b010080, 0xd65f03c0,
        // 0x1078: bl 0x1090; ldr x1, [x0]; add x0, x1, #1
        0xa9bf7bff, 0x94000005, 0xf9400001, 0x91000420, 0xa8c17bff, 0xd65f03c0,
        // 0x1090: a pointer from the table; str xzr, [x0, #8]; str xzr, [x0, #16]; ret
        0x100000c8, 0xf9400100, 0xf900041f, 0xf900081f, 0xd65f03c0, 0xd503201f, 0, 0};
    { std::ofstream out(files.binary, std::ios::binary); for (const u32 word : program) for (unsigned n = 0; n < 4; ++n) out.put(static_cast<char>(word >> (n * 8))); require(out.good(), "write the program with two callers"); }
    const Address first = 0x1028, second = 0x1044, third = 0x1060, shared = 0x106c, user = 0x1078, maker = 0x1090;
    const auto fields = [](const std::string& text) {
        std::string found;
        for (const char* name : {"field_0 ", "field_8 ", "field_10 ", "field_18 "}) if (text.find(name) != std::string::npos) found += name;
        return found;
    };
    const auto expect = [&](Session& session, const std::string& behindArgument, const std::string& behindResult, const char* step) {
        const std::string argument = session.decompiledCFor(shared), result = session.decompiledCFor(user);
        require(fields(argument) == behindArgument, std::string(step) + ": the argument has \"" + fields(argument) + "\"");
        require(fields(result) == behindResult, std::string(step) + ": the result has \"" + fields(result) + "\"");
        require((argument.find(" 2 arguments at call sites") != std::string::npos) == !behindArgument.empty() && (result.find(" 1 returned objects") != std::string::npos) == !behindResult.empty(), std::string(step) + ": the text names its evidence");
        compareFresh(session, files, step);
    };
    const std::string before = "field_0 field_8 field_10 ", common = "field_0 field_10 ", after = "field_0 field_10 field_18 ";
    Session session;
    open(session, files);
    expect(session, before, before, "both callers and the returned object");
    require(session.editAnnotation(first + 4, "patch", "02 0c 40 f9").ok(), "one caller reads +24 instead of +8");
    expect(session, common, before, "one caller changed");
    require(session.editAnnotation(second + 4, "patch", "02 0c 40 f9").ok(), "the other caller does the same");
    expect(session, after, before, "both callers changed");
    require(session.editAnnotation(maker + 8, "patch", "1f 0c 00 f9").ok(), "the returned object is written at +24 instead of +8");
    expect(session, after, after, "the callee that returns the object changed");
    require(session.undoEdit(false).ok(), "undo the callee"); expect(session, after, before, "callee undone");
    require(session.undoEdit(false).ok(), "undo one caller"); expect(session, common, before, "caller undone");
    require(session.undoEdit(true).ok() && session.undoEdit(true).ok(), "redo both"); expect(session, after, after, "both redone");
    // The body of the third function now runs into the shared one: a way in that shows nothing.
    require(session.editAnnotation(third, "patch", "03 00 00 14").ok(), "another function jumps into the shared one");
    expect(session, "", after, "a jump from another body");
    {
        Session reopened;
        open(reopened, files);
        require(testing::hasAnalysisMode(reopened, "restored"), "reuse the code discovery with the jump");
        expect(reopened, "", after, "a jump from another body after reopening");
    }
    require(session.undoEdit(false).ok(), "undo the jump"); expect(session, after, after, "jump undone");
    Session reopened;
    open(reopened, files);
    require(testing::hasAnalysisMode(reopened, "restored"), "reuse the code discovery with changed callers");
    expect(reopened, after, after, "reopened");
    require(reopened.editAnnotation(first, "prototype", "uint64_t(uint64_t scalar)").ok(), "one caller is declared to get a number");
    expect(reopened, "", after, "a caller that has a number");
    require(reopened.undoEdit(false).ok(), "undo the declaration of the caller"); expect(reopened, after, after, "caller declaration undone");
    require(reopened.editAnnotation(maker, "prototype", "uint64_t()").ok(), "the callee is declared to return a number");
    expect(reopened, after, "", "a callee that returns a number");
    require(reopened.undoEdit(false).ok(), "undo the declaration of the callee"); expect(reopened, after, after, "callee declaration undone");
}
}
int main(){propagatedLayouts(false);propagatedLayouts(true);resultsAndCallers();std::cout<<checks<<" interprocedural type Session checks passed\n";}
