#include "mint/session.h"
#include "program_fresh_oracle.h"
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>
#include <unistd.h>
using namespace mint;
namespace {
unsigned checks=0;
void require(bool value,const std::string& text){++checks;if(!value){std::cerr<<"interprocedural Session: "<<text<<'\n';std::exit(1);}}
std::string temporary(){auto path=(std::filesystem::temp_directory_path()/"mint-memory-session-XXXXXX").string();int fd=mkstemp(path.data());require(fd>=0,"owned temporary");close(fd);return path;}
struct Files {std::string binary=temporary(),project=temporary();Files(){unlink(project.c_str());}~Files(){unlink(binary.c_str());unlink(project.c_str());unlink((project+".analysis").c_str());}};
void open(Session& session, const Files& files) {
    require(session.openRawPath(files.binary, Arch::kAArch64, 0x1000, 0x1000).ok() &&
        session.attachProject(files.project).ok() && session.analyze().ok(), "open recursive memory fixture");
}
void compareFresh(Session& session, const Files& files, const char* step) {
    const auto status = testing::matchesFreshAnalysis(session, files.project, [&](Session& oracle) {
        return oracle.openRawPath(files.binary, Arch::kAArch64, 0x1000, 0x1000);
    });
    require(status.ok(), std::string(step) + " matches full analysis: " + status.toString());
}
void hiddenRegisterPaths(){
    Files files;
    // x20 is read only by the callee, so it has no ordinary caller SSA use.
    // One path points it at the caller's stored global; the other points away.
    // Pruned SSA need not insert an x20 phi, and copy aliases may be dead in SSA.
    const u32 code[]={0xa9bf7bf3,0xd2840013,0xd2860014,0xf9000260,0xb4000041,
        0xd2840014,0x9400000a,0xf9400260,0xa8c17bf3,0xd65f03c0,
        0xd503201f,0xd503201f,0xd503201f,0xd503201f,0xd503201f,0xd503201f,
        0xf9000280,0xd65f03c0};
    {std::ofstream out(files.binary,std::ios::binary);for(auto word:code)for(unsigned n=0;n<4;++n)out.put(static_cast<char>(word>>(n*8)));require(out.good(),"write hidden register fixture");}
    Session session;require(session.openRawPath(files.binary,Arch::kAArch64,0x1000,0x1000).ok()&&session.attachProject(files.project).ok()&&session.analyze().ok(),"discover hidden register inputs");
    auto text=session.decompiledCFor(0x1000);
    require(text.find("0 exact store/load dependencies")!=std::string::npos,"one potentially aliasing incoming register path prevents a false dependency");
    // Both incoming x20 values are now the same concrete disjoint address.
    // Preserving hidden call-input writes through simplifyIr and SSA aliases
    // lets the bounded effect model prove that the x19 global survives.
    require(session.editAnnotation(0x1014,"patch","14 00 86 d2").ok(),"make hidden input paths agree");
    text=session.decompiledCFor(0x1000);
    require(text.find("1 exact store/load dependencies")!=std::string::npos&&text.find("1 selective write calls")!=std::string::npos,"matching hidden register paths establish disjoint callee write effects");
}
bool has(const std::string& text,const std::string& part){return text.find(part)!=std::string::npos;}
// An ordinary recursive function saves its link register, so the depth of the stack is
// unbounded. Its frames are its own all the same: that is what the convention says, and
// the note has to say so. A stored fact must not outlive the bytes it was derived from.
void recursiveFreshness(bool mutual){
    Files files;
    std::vector<u32> code(mutual?40:24,0xd503201f);
    const u32 caller[]={0xa9bf7bf3,0xd2840013,0xf9000260,0x9400000d,
        0xf9400260,0xa8c17bf3,0xd65f03c0};
    for(unsigned n=0;n<7;++n)code[n]=caller[n];
    // stp x29, x30, [sp, #-16]!; cbz x1, out; nop; nop; sub x1, x1, #1; bl next; out: ldp x29, x30, [sp], #16; ret
    const auto member=[&](unsigned at,unsigned next){
        const u32 body[]={0xa9bf7bfd,0xb40000a1,0xd503201f,0xd503201f,0xd1000421,0x94000000|((next-at-5)&0x3ffffff),0xa8c17bfd,0xd65f03c0};
        for(unsigned n=0;n<8;++n)code[at+n]=body[n];
    };
    member(16,mutual?32:16);
    if(mutual)member(32,16);
    {std::ofstream out(files.binary,std::ios::binary);for(auto word:code)for(unsigned n=0;n<4;++n)out.put(static_cast<char>(word>>(n*8)));require(out.good(),"write recursive fixture");}
    // Both words of the frame of the caller are private; the third fact is the global around the call.
    const char* reads="3 exact store/load dependencies; 0 alias barriers; 0 unresolved accesses; 1 read-only calls; 0 selective write calls; 0 calls that write only what they can reach. 3 dependencies and 1 calls assume the calling convention.";
    const char* writes="2 exact store/load dependencies; 0 alias barriers; 0 unresolved accesses; 0 read-only calls; 1 selective write calls; 0 calls that write only what they can reach. 2 dependencies and 1 calls assume the calling convention.";
    const char* unknown="2 exact store/load dependencies; 0 alias barriers; 0 unresolved accesses; 0 read-only calls; 0 selective write calls; 1 calls that write only what they can reach. 2 dependencies and 1 calls assume the calling convention.";
    Session session;
    open(session, files);
    require(has(session.decompiledCFor(0x1000),reads),mutual?"ordinary decompiler consumes a read-only mutual cycle":"ordinary decompiler consumes a read-only self cycle");
    compareFresh(session, files, "initial read-only recursive component");
    const Address patch=mutual?0x1088:0x1048;
    // movz x9, #0x2000; str x0, [x9]
    require(session.editAnnotation(patch,"patch","09 00 84 d2 20 01 00 f9").ok(),"patch recursive member into a writer of the global");
    require(has(session.decompiledCFor(0x1000),writes),"recursive writes reach ordinary decompiler without stale purity");
    compareFresh(session, files, "recursive writer patch");
    require(session.undoEdit(false).ok(),"undo recursive member write");
    require(has(session.decompiledCFor(0x1000),reads),"undo rebuilds recursive dependencies from effective bytes");
    compareFresh(session, files, "recursive writer undo");
    require(session.undoEdit(true).ok(),"redo recursive member write");
    require(has(session.decompiledCFor(0x1000),writes),"redo reapplies recursive write effects");
    compareFresh(session, files, "recursive writer redo");
    Session reopened;
    open(reopened, files);
    require(testing::hasAnalysisMode(reopened, "restored"), "reopen recursive writer from the derived cache");
    require(has(reopened.decompiledCFor(0x1000),writes),"persistent recursive project rebuilds patched effect summaries");
    compareFresh(reopened, files, "reopened recursive write effects");
    require(reopened.editAnnotation(patch,"patch","40 00 3f d6 1f 20 03 d5").ok(),"replace recursive member write with opaque indirect call");
    require(has(reopened.decompiledCFor(0x1000),unknown),"an unknown effect anywhere in a recursive component can reach the global and not the frame");
    compareFresh(reopened, files, "opaque recursive call patch");
    require(reopened.editAnnotation(0x1000, "comment", "recursive fixture note").ok(),
            "persist unrelated user state alongside the opaque call");
    require(testing::corruptDerivedCache(files.project).ok(), "corrupt test-owned recursive derived cache");
    Session rebuilt;
    open(rebuilt, files);
    require(testing::hasAnalysisMode(rebuilt, "full"), "corrupt recursive cache falls back to full discovery");
    require(rebuilt.annotation(patch, "patch") == "40 00 3f d6 1f 20 03 d5" &&
            rebuilt.annotation(0x1000, "comment") == "recursive fixture note",
            "recursive cache repair keeps the confirmed patch and unrelated user note");
    require(has(rebuilt.decompiledCFor(0x1000),unknown),"recursive cache repair preserves the unknown effect");
    compareFresh(rebuilt, files, "corrupt recursive cache recovery");
    // A register no convention hands over: the member is not such a function, and only
    // what the bytes prove is left.
    require(rebuilt.editAnnotation(patch,"patch","60 02 00 f9 1f 20 03 d5").ok(),"make the member write through a register of its caller");
    const auto text=rebuilt.decompiledCFor(0x1000);
    require(has(text,"General memory: 0 exact store/load dependencies; 1 alias barriers; 0 unresolved accesses; 0 proven read-only calls; 0 selective write calls. */"),"a member that breaks the convention ends every assumption: "+text);
    compareFresh(rebuilt, files, "member outside the convention");
}
// Save/restore the real AAPCS link and callee-saved pointer. The leaf starts
// read-only; a same-size patch then gives it an observable pointer write.
void writeLeaf(const Files& files){
    const u32 code[]={0xa9bf7bf3,0xf9000260,0x94000006,0xf9400260,0xa8c17bf3,0xd65f03c0,0xd503201f,0xd503201f,0xd503201f,0xd65f03c0};
    std::ofstream out(files.binary,std::ios::binary);for(auto word:code)for(unsigned n=0;n<4;++n)out.put(static_cast<char>(word>>(n*8)));require(out.good(),"write raw fixture");
}
// Bodies of callees outlive one decompilation, but not the program they came from.
void anotherProject(){
    Files files,patched;writeLeaf(files);
    {
        Session session;require(session.openRawPath(files.binary,Arch::kAArch64,0x1000,0x1000).ok()&&session.attachProject(patched.project).ok()&&session.analyze().ok()&&
            session.editAnnotation(0x1020,"patch","60 02 00 f9").ok(),"a second project with a leaf that writes");
    }
    Session session;open(session,files);
    require(has(session.decompiledCFor(0x1000),"1 read-only calls"),"the leaf of the first project reads");
    require(session.attachProject(patched.project).ok(),"change to the second project");
    require(has(session.decompiledCFor(0x1000),"1 selective write calls"),"its leaf writes");
    require(session.attachProject(files.project).ok(),"change back");
    require(has(session.decompiledCFor(0x1000),"1 read-only calls"),"the leaf reads again");
}
}
int main(){
    Files files;writeLeaf(files);
    Session session;require(session.openRawPath(files.binary,Arch::kAArch64,0x1000,0x1000).ok()&&session.attachProject(files.project).ok()&&session.analyze().ok(),"discover caller and leaf");
    auto text=session.decompiledCFor(0x1000);require(text.find("1 read-only calls")!=std::string::npos,"ordinary Session decompiler consumes verified callee summaries");
    require(session.editAnnotation(0x1020,"patch","60 02 00 f9").ok(),"patch leaf into pointer writer");
    text=session.decompiledCFor(0x1000);require(text.find("0 proven read-only calls")!=std::string::npos&&text.find("1 selective write calls")!=std::string::npos,"new request never reuses pre-patch purity evidence");
    require(session.undoEdit(false).ok(),"undo write patch");text=session.decompiledCFor(0x1000);require(text.find("1 read-only calls")!=std::string::npos,"undo recomputes effects from current bytes");
    Session reopened;require(reopened.openRawPath(files.binary,Arch::kAArch64,0x1000,0x1000).ok()&&reopened.attachProject(files.project).ok()&&reopened.analyze().ok(),"persistent reopen");
    require(reopened.decompiledCFor(0x1000).find("1 read-only calls")!=std::string::npos,"effect summaries rebuild after reopen rather than serializing trusted purity");
    anotherProject();
    hiddenRegisterPaths();
    recursiveFreshness(false);
    recursiveFreshness(true);
    std::cout<<checks<<" interprocedural Session checks passed\n";
}
