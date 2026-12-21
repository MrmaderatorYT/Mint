#include "mint/plugin/plugin_runtime.h"
#include "mint/plugin/plugin_diagnostics.h"
#include "mint/session.h"
#include <cstdio>
#include <iostream>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>
using namespace mint;
namespace {
constexpr Address kBase=0x8000000000001000ULL,kEntry=0x8000000000001000ULL;
unsigned checks=0;bool okay=true;
void check(bool value,const char* message){++checks;if(!value){okay=false;std::cerr<<"FAIL SDK: "<<message<<'\n';}}
size_t countOf(const std::string& text,const std::string& needle){size_t total=0;for(auto at=text.find(needle);at!=std::string::npos;at=text.find(needle,at+needle.size()))++total;return total;}
int mock(const MintPluginHostV1*,const char*){return 0;}
unsigned observed=0;
int observe(void*,const MintPluginHostV1* api,const MintPluginEventV2* event){++observed;return api->allow_edits||event->kind!=MINT_EVENT_ANALYSIS_COMPLETED?-1:api->output(api->context,"observed\n",9);}
int analyze(void*,const MintPluginHostV1* api,const char*){MintPluginFunctionV1 first{};if(api->function_at(api->context,0,&first))return -1;return api->edit(api->context,first.entry,"comment","extension analysis evidence");}
// Types cross the same declaration parser, layout resolver and atomic library
// transaction as a user `type` command: the plugin only supplies text.
int defineTypes(void*,const MintPluginHostV1* api,const char* argument){
    if(api->define_type(api->context,"sdk_pair = struct { a: u32; b: u32 }"))return -1;
    const std::string kind=argument?argument:"";
    if(kind=="width" && !api->define_type(api->context,"sdk_odd = struct { value: uint24_t }"))return -2;
    if(kind=="range" && !api->define_type(api->context,"sdk_wide = enum : u8 { sdk_over = 300 }"))return -3;
    return 0;
}
// Plugin output is verified by the host, never trusted: the accepted half is
// committed, the impossible widths are refused with a named reason and leave the
// library valid.
void verifiedTypes(Session& session,PluginManager& plugins){
    const MintPluginAnalysisPassV2 typePass{"typed","Define verified types",defineTypes};
    const MintPluginExtensionV2 types{2,sizeof(MintPluginExtensionV2),"types","Type verification fixture",nullptr,nullptr,1,&typePass};
    std::string output;
    check(plugins.registerBuiltinExtension(&types).ok(),"type-checking pass registered");
    clearPluginRejections();
    check(plugins.run(session,"types/typed","",true,&output).ok()&&session.typesText().find("sdk_pair")!=std::string::npos,"a valid plugin type reaches the Program type library");
    check(session.program().types().declarationFor("sdk_pair").size()>0,"the accepted type is a compiled definition, not text");
    check(pluginRejectionText().empty(),"an accepted type leaves no rejection");
    const auto before=session.program().revision();
    check(!plugins.run(session,"types/typed","width",true,&output).ok()&&session.typesText().find("sdk_odd")==std::string::npos,"a type whose width the target has no name for is refused and never half-applies");
    check(plugins.diagnosticsText().find("unknown type 'uint24_t'")!=std::string::npos,(std::string("the refused width names the unknown type: ")+plugins.diagnosticsText()).c_str());
    check(!plugins.run(session,"types/typed","range",true,&output).ok()&&session.typesText().find("sdk_wide")==std::string::npos,"an enumerator that does not fit its declared width is refused");
    check(plugins.diagnosticsText().find("enum value does not fit its integer base")!=std::string::npos,"the refused enumerator names the width rule");
    check(session.program().revision()==before&&session.typesText().find("sdk_pair")!=std::string::npos,"the accepted type stayed committed and the refusals left its revision alone");
    check(session.typesCHeaderText().find("sdk_pair")!=std::string::npos,"the verified library still renders a C header");
}
int throwingCommand(const MintPluginHostV1*,const char*){throw std::runtime_error("command hook threw");}
int throwingPass(void*,const MintPluginHostV1*,const char*){throw std::runtime_error("pass hook threw");}
int throwingObserver(void*,const MintPluginHostV1*,const MintPluginEventV2*){throw std::runtime_error("observer hook threw");}

// SEC-04: trust is a decision per loading call, it is explained from the hooks
// the library actually declares, and it can be taken back. The order below is
// the order a user meets it: refuse, load, unload, refuse again.
void trustBoundary(Session& session,PluginManager& plugins,const char* commandLibrary,const char* extensionLibrary) {
    std::string output;
    // --- refuse: a preview describes, it does not register ------------------
    clearPluginRejections();
    const std::string unregistered=plugins.commandsText();
    check(plugins.load(commandLibrary,false).ok(),"an untrusted load is a preview and succeeds");
    const std::string preview=plugins.commandsText();
    check(preview.find("preview sample - not trusted, nothing registered")!=std::string::npos,(std::string("the preview names the plugin and its state: ")+preview).c_str());
    check(!plugins.run(session,"sample/inventory","",false,&output).ok(),"a previewed command is not callable");
    check(plugins.run(session,"sample/inventory","",false,&output).toString().find("previewed only")!=std::string::npos,"the refusal names the missing trust step instead of 'unknown command'");
    check(preview.find("memory:")!=std::string::npos&&preview.find("code:")!=std::string::npos&&preview.find("ipc:")!=std::string::npos,"the generated text names the reachable surfaces: memory, code, ipc");
    check(preview.find("not a sandbox")!=std::string::npos,"trusted mode is explicitly not called a sandbox");
    check(preview.find("hooks: 1 command")!=std::string::npos,"the hook count comes from the descriptor");
    check(countOf(preview,"\t")==1,"only the previewed id line is tab delimited; a preview is not a registry entry");

    // A preview that fails validation leaves neither a preview nor a registry
    // change and still leaves one diagnostic naming the load.
    check(!plugins.load("relative.so",false).ok(),"a preview still requires an absolute path");
    check(!plugins.load(commandLibrary,false).ok(),"previewing the same path twice is refused while it is held");
    check(plugins.commandsText().find("preview sample - not trusted")!=std::string::npos,"the held preview survived the refusal");
    check(pluginRejectionText().find("load: ")!=std::string::npos,(std::string("a refused load is one diagnostics entry: ")+pluginRejectionText()).c_str());
    check(countOf(pluginRejectionText(),"load: ")==2,"every refusal is recorded exactly once, the surviving preview is not");

    // --- generated text grows with the hook set -----------------------------
    check(plugins.load(extensionLibrary,false).ok(),"an observer/pass library can be previewed too");
    const std::string wider=plugins.commandsText();
    check(wider.find("hooks: 1 analysis pass, 1 lifecycle observer")!=std::string::npos,(std::string("every declared hook is named: ")+wider).c_str());
    check(wider.find("events:")!=std::string::npos,"the observer reach has its own line");
    check(wider.find("no isolated command mode at all")!=std::string::npos,"text says a non-command hook has no isolated equivalent");
    // Compare the two permission blocks inside the same view, so the assertion
    // is about hook sets and not about one more preview existing.
    const auto block=[&](const std::string& text,const std::string& id){const auto at=text.find("plugin "+id+" (");if(at==std::string::npos)return std::string();
        const auto end=text.find("\n  isolation:",at);return text.substr(at,end==std::string::npos?std::string::npos:end-at);};
    check(block(wider,"sample-extension").size()>block(wider,"sample").size(),"more hooks make a longer explanation than one command alone");

    // --- load: the explicit grant -------------------------------------------
    check(plugins.load(commandLibrary,true).ok(),"the same path loads once trust is explicit");
    check(plugins.commandsText().find("preview sample - not trusted")==std::string::npos,"the trusted load replaces its preview");
    check(plugins.commandsText().find("trusted mode is not a sandbox")!=std::string::npos,"the granted text keeps the non-sandbox wording");
    check(plugins.run(session,"sample/inventory","",false,&output).ok(),"the trusted command is callable");
    // A second load of the same ID fails, and the failure must not steal the
    // trust record the first load owns.
    check(!plugins.load(commandLibrary,true).ok(),"a duplicate trusted load is refused");
    check(countOf(plugins.commandsText(),"sample/inventory\t")==1,"the refused duplicate did not register a second command");
    check(plugins.commandsText().find("plugin sample (Mint SDK sample)")!=std::string::npos,"the refused duplicate kept the original permission record");

    // --- unload: the revocation ---------------------------------------------
    check(plugins.unload("sample").ok(),"a trusted command plugin can be unloaded");
    check(plugins.commandsText().find("plugin sample (Mint SDK sample)")==std::string::npos,"the permission record went with the command");
    check(!plugins.run(session,"sample/inventory","",false,&output).ok()&&plugins.run(session,"sample/inventory","",false,&output).toString().find("unknown")!=std::string::npos,"the unloaded command is gone, not merely hidden");
    check(!plugins.unload("sample").ok(),"unloading an absent plugin is refused");
    check(plugins.unload("sample").toString().find("unknown")!=std::string::npos,"the refused unload says why");
    check(!plugins.unload("").ok(),"unload needs an ID");
    // Trust is per call: the next preview is refused again.
    check(plugins.load(commandLibrary,false).ok()&&!plugins.run(session,"sample/inventory","",false,&output).ok(),"after unload the plugin is untrusted again");
    check(plugins.unload("sample").ok(),"a preview can be forgotten");
    check(plugins.unload("sample-extension").ok(),"the second preview can be forgotten too");
    check(plugins.commandsText().find("preview sample - not trusted")==std::string::npos,"the forgotten preview left nothing behind");
    // The engine text before any of this is the body the open contract asserts on.
    check(plugins.commandsText().find('\t')==std::string::npos,("with nothing loaded and nothing previewed the view is tab free again: "+unregistered).c_str());

    // --- a throwing hook in each kind ---------------------------------------
    const MintPluginCommandV1 command{"boom","throws",throwingCommand};
    const MintPluginV1 throwing{1,sizeof(MintPluginV1),"thrower","Throwing fixture",1,&command};
    const MintPluginAnalysisPassV2 pass{"boom","throws",throwingPass};
    const MintPluginExtensionV2 extension{2,sizeof(MintPluginExtensionV2),"thrower-extension","Throwing extension",nullptr,throwingObserver,1,&pass};
    check(plugins.registerBuiltin(&throwing).ok()&&plugins.registerBuiltinExtension(&extension).ok(),"throwing fixture registered");
    clearPluginRejections();
    check(!plugins.run(session,"thrower/boom","",false,&output).ok(),"a throwing command is refused");
    check(plugins.commandsText().find("command hook threw")!=std::string::npos,"the throwing command left the original exception text");
    check(!plugins.dispatchEvent(session,MintPluginEventV2{sizeof(MintPluginEventV2),MINT_EVENT_ANALYSIS_COMPLETED,0,"throw"},&output).ok(),"a throwing observer is refused");
    check(plugins.diagnosticsText().find("observer thrower-extension")!=std::string::npos,(std::string("the throwing observer is named: ")+plugins.diagnosticsText()).c_str());
    check(!plugins.run(session,"thrower-extension/boom","",false,&output).ok(),"a throwing pass is refused");
    check(pluginRejectionCount()==3,"each throw is one diagnostic, not a cascade");
    check(plugins.commandsText().find("thrower/boom")!=std::string::npos&&plugins.commandsText().find("analysis-pass thrower-extension/boom")!=std::string::npos,"a throw does not deregister the hook");
    check(plugins.unload("thrower").ok()&&plugins.unload("thrower-extension").ok(),"the throwing fixture unloads without a library handle");
}


// A trusted native plugin can kill the process, so recovery must not silently
// reload it. The child below really leaves without destructors; the record and
// the notice are the only things that survive, and the opt-in is explicit.
void crashRecovery(const char* rawPath,const char* pluginPath) {
    char project[]="/private/tmp/mint-sdk-crash-XXXXXX";int fd=mkstemp(project);check(fd>=0,"create crashed project name");if(fd>=0)close(fd);unlink(project);
    {Session clean;check(clean.openRawPath(rawPath,Arch::kX86_64,kBase,kEntry).ok()&&clean.attachProject(project).ok()&&clean.analyze().ok(),"open the recovery project");
        {const auto st=clean.loadPlugin(pluginPath,true);check(st.ok()&&clean.pluginRecoveryText().empty(),(std::string("a plugin that is loaded right now is not announced as skipped: ")+st.toString()+" | "+clean.pluginRecoveryText()).c_str());}}
    {Session reopened;check(reopened.openRawPath(rawPath,Arch::kX86_64,kBase,kEntry).ok()&&reopened.attachProject(project).ok()&&reopened.analyze().ok(),"project reopens after a clean exit");
        check(reopened.pluginCommandsText().find("sample/inventory")==std::string::npos,"a clean exit still does not auto-load");
        check(reopened.pluginRecoveryText().empty(),"a clean exit leaves no skip notice");}
    const pid_t pid=fork();check(pid>=0,"fork a crash child");
    if(pid==0) {
        Session child;std::string out;
        const bool ok=child.openRawPath(rawPath,Arch::kX86_64,kBase,kEntry).ok()&&child.attachProject(project).ok()&&child.analyze().ok()&&
                      child.loadPlugin(pluginPath,true).ok()&&child.runPlugin("sample/inventory","rename",true,&out).ok();
        std::_Exit(ok?0:7); // no destructors: exactly what a killed process leaves
    }
    int status=0;check(pid>0&&waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0,"the crashed child did load the plugin and edit the Program");
    const std::string record=std::string(project)+".plugins";
    check(access(record.c_str(),F_OK)==0,"the crash record survives the killed process");
    std::string content;if(FILE* file=fopen(record.c_str(),"rb")){char buffer[512];const size_t count=fread(buffer,1,sizeof(buffer),file);content.assign(buffer,count);fclose(file);}
    {Session recovered;
    check(recovered.openRawPath(rawPath,Arch::kX86_64,kBase,kEntry).ok()&&recovered.attachProject(project).ok()&&recovered.analyze().ok(),"recovery reopens the crashed project without a plugin");
    check(recovered.nameAt(kEntry)=="plugin_entry","the crashed process's Program edit survived");
    check(recovered.pluginCommandsText().find("sample/inventory")==std::string::npos,"the crashed plugin is not loaded again automatically");
    const auto notice=recovered.pluginRecoveryText();
    check(notice.find("previous session did not shut down cleanly")!=std::string::npos,(std::string("recovery reports the unclean exit: ")+notice+" | "+content).c_str());
    check(notice.find(pluginPath)!=std::string::npos&&notice.find("opt in")!=std::string::npos,"recovery names the skipped library and the opt-in");
    check(recovered.loadPlugin(pluginPath,true).ok(),"the user can opt the plugin back in explicitly");
    check(recovered.pluginCommandsText().find("sample/inventory")!=std::string::npos&&recovered.pluginRecoveryText().empty(),"the explicit load restores the command and clears the skip");
    check(recovered.program().revision()>0,"the recovered Program is a real revision, not a replayed empty overlay");}
    {Session afterwards;check(afterwards.openRawPath(rawPath,Arch::kX86_64,kBase,kEntry).ok()&&afterwards.attachProject(project).ok(),"the project keeps opening after the opt-in");
        check(afterwards.pluginRecoveryText().empty(),"the opt-in is remembered rather than re-reported");}
    {Session informed;check(informed.openRawPath(rawPath,Arch::kX86_64,kBase,kEntry).ok()&&informed.attachProject(project).ok(),"the project opens without any plugin at all");
        check(informed.pluginRecoveryText().empty()&&informed.pluginCommandsText().find("sample/inventory")==std::string::npos,"nothing is reported once the skip is resolved");}
    unlink(project);unlink((std::string(project)+".analysis").c_str());unlink(record.c_str());
}
}
int main(int argc,char** argv) {
    if(argc!=2&&argc!=3)return 2;
    char path[]="/private/tmp/mint-sdk-input-XXXXXX";int fd=mkstemp(path);const u8 code[]={0xc3};
    check(fd>=0 && write(fd,code,sizeof(code))==sizeof(code),"create SDK fixture");if(fd>=0)close(fd);
    char project[]="/private/tmp/mint-sdk-project-XXXXXX";fd=mkstemp(project);if(fd>=0){close(fd);unlink(project);}
    Session session;check(session.openRawPath(path,Arch::kX86_64,0x8000000000001000ULL,0x8000000000001000ULL).ok() && session.attachProject(project).ok() && session.analyze().ok(),"open native Program");
    PluginManager plugins;std::string output="old";
    trustBoundary(session,plugins,argv[1],argv[2]);
    check(!plugins.load("relative-plugin.so",true).ok(),"absolute user-selected path only");
    check(plugins.load(argv[1],true).ok(),"load real locally built C-ABI shared plugin");
    check(plugins.commandsText().find("sample/inventory")!=std::string::npos,"discover command metadata");
    check(!plugins.load(argv[1],true).ok(),"reject duplicate plugin ID");
    check(plugins.run(session,"sample/inventory","",false,&output).ok() && output.find("0x8000000000001000")!=std::string::npos,"read-only API keeps exact64-bit addresses");
    const auto revision=session.program().revision();
    check(!plugins.run(session,"sample/inventory","rename",false,&output).ok() && session.program().revision()==revision,"host edit capability denied for read-only invocation");
    check(plugins.run(session,"sample/inventory","rename",true,&output).ok() && session.nameAt(0x8000000000001000ULL)=="plugin_entry","explicit Program edit through SDK");
    check(session.undoEdit(false).ok() && session.annotation(0x8000000000001000ULL,"name").empty(),"SDK edit uses normal undo transaction");
    check(!plugins.run(session,"missing/command","",false,&output).ok(),"unknown command rejected");
    const MintPluginCommandV1 command{"test","test",mock};
    MintPluginV1 descriptor{999,sizeof(MintPluginV1),"invalid","invalid",1,&command};
    check(!plugins.registerBuiltin(&descriptor).ok(),"ABI version checked");descriptor.abi_version=1;descriptor.struct_size=0;
    check(!plugins.registerBuiltin(&descriptor).ok(),"ABI layout size checked");descriptor.struct_size=sizeof(MintPluginV1);descriptor.id="unsafe/id";
    check(!plugins.registerBuiltin(&descriptor).ok(),"plugin identifiers bounded");
    const MintPluginAnalysisPassV2 pass{"tag","Tag first analyzed function",analyze};const MintPluginExtensionV2 extension{2,sizeof(MintPluginExtensionV2),"extension","Lifecycle fixture",nullptr,observe,1,&pass};
    check(plugins.registerBuiltinExtension(&extension).ok()&&plugins.commandsText().find("analysis-pass extension/tag")!=std::string::npos,"ABI2 observer/analysis pass registered");
    const MintPluginEventV2 event{sizeof(MintPluginEventV2),MINT_EVENT_ANALYSIS_COMPLETED,0,"fixture"};check(plugins.dispatchEvent(session,event,&output).ok()&&observed==1&&output=="observed\n","lifecycle event gets bounded read-only host API");
    check(!plugins.runAnalyzer(session,"extension/tag","",false,&output).ok()&&session.annotation(0x8000000000001000ULL,"comment").empty(),"analysis pass cannot mutate without explicit edit grant");
    check(plugins.run(session,"extension/tag","",true,&output).ok()&&session.annotation(0x8000000000001000ULL,"comment")=="extension analysis evidence","registered pass runs through existing command interface with normal Program transactions");check(session.undoEdit(false).ok()&&session.annotation(0x8000000000001000ULL,"comment").empty(),"analysis pass participates in ordinary undo");
    verifiedTypes(session,plugins);
    if(argc==3){check(plugins.load(argv[2],true).ok(),"load real ABI2 lifecycle/analyzer DSO");check(plugins.dispatchEvent(session,event,&output).ok()&&output.find("sample lifecycle observation")!=std::string::npos,"dynamic observer module receives lifecycle events");check(plugins.runAnalyzer(session,"sample-extension/annotate","",true,&output).ok()&&session.annotation(0x8000000000001000ULL,"comment")=="native analysis pass","dynamic analysis pass performs user-authorized Program edit");}
    crashRecovery(path,argv[1]);
    unlink(path);unlink(project);unlink((std::string(project)+".analysis").c_str());
    std::cout<<"Plugin SDK: "<<checks<<" checks, "<<(okay?"passed":"failed")<<'\n';return okay?0:1;
}
