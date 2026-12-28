#include "mint/plugin/plugin_runtime.h"
#include "mint/plugin/architecture_bridge.h"
#include "mint/session.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <iostream>
#include <thread>
#include <unistd.h>

using namespace mint;
namespace {
unsigned checks;
void check(bool ok,const char* what) {
    ++checks;
    if(!ok){std::cerr << "SDK contract: " << what << '\n';std::exit(1);}
}
constexpr Address entry=0x1000;
const MintPluginEventV2 event{sizeof(MintPluginEventV2),MINT_EVENT_ANALYSIS_COMPLETED,entry,"event"};

void negotiation(Session& session,const char* path,const char* badArch) {
    void* lib=dlopen(path,RTLD_NOW|RTLD_LOCAL);
    check(lib,"open fixture counter interface");
    const auto select=reinterpret_cast<void(*)(unsigned)>(dlsym(lib,"sdk_contract_select"));
    const auto tables=reinterpret_cast<unsigned(*)()>(dlsym(lib,"sdk_contract_tables"));
    const auto hooks=reinterpret_cast<unsigned(*)()>(dlsym(lib,"sdk_contract_hooks"));
    check(select && tables && hooks,"fixture counter interface");
    std::string output;
    PluginManager manager;
    for(bool trust:{false,true}) {
        const auto status=manager.load(badArch,trust);
        check(status.code()==ErrorCode::kBadFormat && status.message().find("semantics ABI2")!=std::string::npos,
              "reject missing nested decoder table before reading architecture metadata");
        check(!manager.run(session,"contract/run","",false,&output).ok() &&
              !manager.runAnalyzer(session,"companion/run","",false,&output).ok() &&
              manager.dispatchEvent(session,event,&output).ok() && output.empty(),"no partial mixed-library registration");
    }
    for(unsigned scenario=1;scenario<=10;++scenario)for(bool trust:{false,true}) {
        select(scenario);
        const auto status=manager.load(path,trust);
        check(status.code()==(scenario<=8?ErrorCode::kUnsupported:ErrorCode::kBadFormat),"incompatible requirement or descriptor rejected");
        check(tables()==(scenario<=8?0u:scenario==9?1u:2u),"load ends at the first incompatible table");
        check(!manager.run(session,"contract/run","",false,&output).ok() &&
              !manager.runAnalyzer(session,"companion/run","",false,&output).ok() &&
              manager.dispatchEvent(session,event,&output).ok() && output.empty() && hooks()==0,
              "failed library publishes no commands, passes or event hooks");
    }
    for(const char* id:{"companion","contract"}) {
        select(0);
        check(manager.load(path,false).ok() && hooks()==0,"preview negotiates without invoking a hook");
        check(manager.load(path,true).ok() && hooks()==0,"compatible library registers without starting hooks");
        check(manager.run(session,"contract/run","poll",false,&output).ok() && output=="command","checkpoint polling does not consume the host data budget");
        check(manager.runAnalyzer(session,"companion/run","",false,&output).ok() && output=="pass","pass receives live context");
        check(manager.dispatchEvent(session,event,&output).ok() && output=="observer" && hooks()==3,"read-only observer");
        auto truncated=event;--truncated.struct_size;
        check(!manager.dispatchEvent(session,truncated,&output).ok() && hooks()==3,"short event rejected before callback");
        check(manager.run(session,"contract/run","fail",false,&output).message().find("42")!=std::string::npos,"preserve plugin failure code");
        check(manager.unload(id).ok(),"unload via either owner ID");
        check(!manager.run(session,"contract/run","",false,&output).ok() &&
              !manager.runAnalyzer(session,"companion/run","",false,&output).ok() &&
              manager.dispatchEvent(session,event,&output).ok() && output.empty() && hooks()==4,
              "remove all hooks of the shared library before close");
    }
    select(0);
    check(session.loadPlugin(path,true).ok(),"load through Session");
    session.requestCancel();
    check(session.runPlugin("contract/run","",false,&output).code()==ErrorCode::kCancelled && hooks()==0,"cancel before command");
    check(session.runPlugin("companion/run","",false,&output).ok() && hooks()==1,"fresh invocation after cancelled command");
    session.requestCancel();
    check(session.runPlugin("companion/run","",false,&output).code()==ErrorCode::kCancelled && hooks()==1,"cancel before pass");
    check(session.unloadPlugin("contract").ok(),"unload through Session");
    dlclose(lib);
}

struct CallTest {
    PluginManager* manager;
    Session* session;
    bool passed=false;
};
int probe(void* opaque,const MintPluginHostV1* api,const char* args) {
    auto& test=*static_cast<CallTest*>(opaque);
    test.passed=false;
    std::string nested;
    const auto name=std::string(args);
    if(name=="thread") {
        int other=0;
        std::thread worker([&] {
            uint64_t count=99;
            other=api->function_count(api->context,&count)!=0 && count==99 &&
                !test.manager->run(*test.session,"probe/check","",false,&nested).ok();
        });
        worker.join();
        test.passed=other && !test.manager->unload("probe").ok() &&
            !test.manager->run(*test.session,"probe/check","",false,&nested).ok() && mint_plugin_checkpoint(api)==0;
    } else if(name=="buffer") {
        unsigned char untouched=17;
        if(api->read_memory(api->context,entry,&untouched,0) || untouched!=17)return 1;
        size_t needed=0;
        if(api->query_text(api->context,MINT_QUERY_MEMORY,0,"",nullptr,0,&needed) || !needed)return 1;
        std::vector<char> buffer(needed+1,'!');
        size_t size=0;
        const int code=api->query_text(api->context,MINT_QUERY_MEMORY,0,"",buffer.data(),needed,&size);
        test.passed=code!=0 && size==needed && std::string(buffer.begin(),buffer.end())==std::string(needed+1,'!') &&
            std::strstr(api->last_error(api->context),"too small") && api->output(api->context,"ignored",7)!=0;
    } else if(name=="budget") {
        uint64_t count=0;
        for(unsigned n=0;n<1000;++n)if(api->function_count(api->context,&count))return 1;
        test.passed=count==1 && api->function_count(api->context,&count)!=0;
    } else if(name=="cancel") {
        std::thread worker([&] { test.session->requestCancel(); });
        worker.join();
        test.passed=mint_plugin_checkpoint(api)==MINT_PLUGIN_CANCELLED &&
            api->edit(api->context,entry,"comment","ignored")==MINT_PLUGIN_CANCELLED &&
            std::strstr(api->last_error(api->context),"cancelled");
    }
    return 0; // The host must retain an API error even if the hook ignores it.
}

void invocation(Session& session) {
    PluginManager manager;
    CallTest test{&manager,&session};
    const MintPluginAnalysisPassV2 pass{"check","Check",probe};
    const MintPluginExtensionV2 ext{2,sizeof(ext),"probe","Probe",&test,nullptr,1,&pass};
    check(manager.registerBuiltinExtension(&ext).ok(),"register pass");
    std::string output;
    check(manager.run(session,"probe/check","thread",false,&output).ok() && test.passed,"reject cross-thread API calls and manager reentry");
    check(!manager.run(session,"probe/check","buffer",false,&output).ok() && test.passed && output.empty(),"short buffer reports length and never partially copies");
    check(!manager.run(session,"probe/check","budget",false,&output).ok() && test.passed,"data budget enforced");
    const auto revision=session.program().revision();
    check(manager.run(session,"probe/check","cancel",true,&output).code()==ErrorCode::kCancelled &&
          test.passed && session.program().revision()==revision,"in-flight cancellation prevents later edits");
}
} // namespace

int main(int argc,char** argv) {
    if(argc!=3)return 2;
    char path[]="/tmp/mint-sdk-contract-XXXXXX";
    const int fd=mkstemp(path);
    const u8 bytes[]={0xc3};
    check(fd>=0 && write(fd,bytes,sizeof(bytes))==sizeof(bytes),"write synthetic input");
    close(fd);
    Session session;
    check(session.openRawPath(path,Arch::kX86_64,entry,entry).ok() && session.analyze().ok(),"analyze fixture");
    unlink(path);
    negotiation(session,argv[1],argv[2]);
    invocation(session);
    std::cout << checks << " SDK contract checks passed\n";
}
