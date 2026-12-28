#include "mint/plugin/plugin_runtime.h"
#include "mint/plugin/architecture_bridge.h"
#include "mint/plugin/plugin_diagnostics.h"
#include "mint/session.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <exception>
#include <fstream>
#include <iterator>
#include <map>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <android/dlext.h>
#include <cerrno>
#include <fcntl.h>
#include <linux/memfd.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace mint {
namespace {
constexpr size_t kMaxText=1024*1024;
#ifdef __ANDROID__
// Isolated Android processes may read a Binder-provided app-data FD but SELinux
// forbids executable mappings of app_data_file. Copy code inside the isolated
// worker into its own immutable anonymous file before asking the system linker.
// No executable bytes are mapped or plugin constructors invoked in the parent.
int sealedLibrary(int source, off_t size) {
    const int target=static_cast<int>(syscall(__NR_memfd_create,"mint-plugin",MFD_CLOEXEC|MFD_ALLOW_SEALING));
    if(target<0)return -1;
    char buffer[65536];off_t offset=0;
    while(offset<size) {
        ssize_t count;
        do {count=pread(source,buffer,std::min<off_t>(sizeof(buffer),size-offset),offset);}while(count<0&&errno==EINTR);
        if(count<=0){close(target);return -1;}
        ssize_t written=0;
        while(written<count) {
            ssize_t part;do {part=write(target,buffer+written,count-written);}while(part<0&&errno==EINTR);
            if(part<=0){close(target);return -1;}written+=part;
        }
        offset+=count;
    }
    const int seals=F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL;
    if(fcntl(target,F_ADD_SEALS,seals)!=0 || (fcntl(target,F_GET_SEALS)&seals)!=seals){close(target);return -1;}
    return target;
}
#endif
bool bounded(const char* text,size_t limit){return text && strnlen(text,limit+1)<=limit;}
bool identifier(const char* text) {
    if(!bounded(text,64) || !*text)return false;
    for(const char* at=text;*at;++at)if(!((*at>='a' && *at<='z') || (*at>='A' && *at<='Z') || (*at>='0' && *at<='9') || *at=='_' || *at=='-'))return false;
    return true;
}
struct Context {
    Session& session;bool allowEdits;std::string& output;std::string error;unsigned calls=0;
    const char* fatal=nullptr;
    int fail(const std::string& message){error=message;return -1;}
    bool budget(){if(calls>=1000){fail("plugin native call budget exceeded");return false;}++calls;return true;}
};
thread_local Context* activeContext = nullptr;
struct Invocation {
    explicit Invocation(Context& context) { activeContext = &context; }
    ~Invocation() { activeContext = nullptr; }
};
// A plugin cannot unload its own library, recursively run a hook or race the
// current invocation. Never block a second caller waiting on plugin code.
struct Activity {
    std::atomic_bool& busy;
    const bool acquired;
    explicit Activity(std::atomic_bool& flag) : busy(flag), acquired(!activeContext && !busy.exchange(true)) {}
    ~Activity() { if (acquired) busy.store(false); }
};
Status busyStatus() { return Status::error(ErrorCode::kUnsupported,"plugin manager is already active"); }
Status cancelled() { return Status::error(ErrorCode::kCancelled,"plugin invocation cancelled"); }
int count(void* opaque,uint64_t* output){auto& c=*static_cast<Context*>(opaque);if(!c.budget())return -1;if(!output)return c.fail("missing function count output");*output=c.session.analyzer().functions().size();return 0;}
int function(void* opaque,uint64_t index,MintPluginFunctionV1* output) {
    auto& c=*static_cast<Context*>(opaque);if(!c.budget())return -1;
    if(!output)return c.fail("missing function output");
    const auto& functions=c.session.analyzer().functions();if(index>=functions.size())return c.fail("function index is out of range");
    const auto& source=functions[index];MintPluginFunctionV1 candidate{};candidate.entry=source.entry;candidate.instruction_count=source.instructions.size();
    candidate.origin=static_cast<uint32_t>(source.origin);candidate.incomplete=source.incomplete;
    const auto name=c.session.nameAt(source.entry);std::snprintf(candidate.name,sizeof(candidate.name),"%s",name.c_str());*output=candidate;return 0;
}
int read(void* opaque,uint64_t address,void* output,size_t size) {
    auto& c=*static_cast<Context*>(opaque);if(!c.budget())return -1;
    if(!output || size>65536)return c.fail("read must use a caller buffer of at most 64 KiB");
    if(!size)return 0;
    std::vector<u8> candidate(size);
    if(!c.session.image().memory().read(address,candidate.data(),size))return c.fail("read crosses unmapped memory");
    std::memcpy(output,candidate.data(),size);return 0;
}
int query(void* opaque,uint32_t kind,uint64_t address,const char* argument,char* output,size_t capacity,size_t* needed) {
    auto& c=*static_cast<Context*>(opaque);
    if(kind==MINT_QUERY_CHECKPOINT) {
        if(!needed || capacity || output || !argument || *argument || address)return c.fail("invalid cancellation checkpoint");
        *needed=0;return 0;
    }
    if(!c.budget())return -1;
    if(!needed || !bounded(argument,65536) || capacity>kMaxText+1 || (capacity && !output))return c.fail("invalid text query buffer");
    std::string text;
    switch(kind) {
        case MINT_QUERY_ANNOTATION:text=c.session.annotation(address,argument);break;
        case MINT_QUERY_REFERENCES:text=c.session.referencesText(address);break;
        case MINT_QUERY_SEARCH:text=c.session.searchText(argument);break;
        case MINT_QUERY_DECOMPILE:text=c.session.decompiledCFor(address, RenderUse::kBackground);break;
        case MINT_QUERY_IR:text=c.session.irTextFor(address, RenderUse::kBackground);break;
        case MINT_QUERY_CFG:text=c.session.cfgTextFor(address, RenderUse::kBackground);break;
        case MINT_QUERY_TYPES:text=c.session.typesText();break;
        case MINT_QUERY_MEMORY:text=c.session.memoryBlocksText();break;
        case MINT_QUERY_DWARF:text=c.session.debugInfoText();break;
        default:return c.fail("unknown query kind");
    }
    if(text.size()>kMaxText)return c.fail("query result exceeds1 MiB");
    *needed=text.size();if(!capacity)return 0;if(capacity<=text.size())return c.fail("query buffer too small");
    std::memcpy(output,text.c_str(),text.size()+1);return 0;
}
int edit(void* opaque,uint64_t address,const char* kind,const char* value) {
    auto& c=*static_cast<Context*>(opaque);if(!c.budget())return -1;
    if(!c.allowEdits)return c.fail("plugin invocation is read-only");
    if(!bounded(kind,32) || !bounded(value,65536))return c.fail("invalid edit arguments");
    // The write goes through the same Program transaction as a user edit, so the
    // plugin inherits its validation, history and rollback instead of a bypass.
    const auto status=c.session.editAnnotation(address,kind,value);
    if(!status.ok())notePluginRejection("edit",std::string("annotation ")+(kind?kind:"?")+": "+status.toString());
    return status.ok()?0:c.fail(status.toString());
}
int type(void* opaque,const char* declaration) {
    auto& c=*static_cast<Context*>(opaque);if(!c.budget())return -1;
    if(!c.allowEdits)return c.fail("plugin invocation is read-only");
    if(!bounded(declaration,16384))return c.fail("invalid type declaration");
    // Same declaration parser, layout resolver, cycle/width budget and atomic
    // type-library transaction as a user `type` command.
    const auto status=c.session.defineType(declaration);
    if(!status.ok())notePluginRejection("type",status.toString());
    return status.ok()?0:c.fail(status.toString());
}
int output(void* opaque,const char* bytes,size_t length) {
    auto& c=*static_cast<Context*>(opaque);if(!c.budget())return -1;
    if(!bytes || length>kMaxText-c.output.size())return c.fail("plugin output exceeds1 MiB");
    c.output.append(bytes,length);return 0;
}
const char* error(void* opaque) noexcept {
    if(!activeContext || opaque!=activeContext)return "host API outside the invoking thread";
    if(activeContext->session.cancellationRequested())return "plugin invocation cancelled";
    return activeContext->fatal?activeContext->fatal:activeContext->error.c_str();
}
template<class Function> int guarded(void* opaque,Function call) noexcept {
    if(!activeContext || opaque!=activeContext)return -1;
    if(activeContext->session.cancellationRequested())return MINT_PLUGIN_CANCELLED;
    if(activeContext->fatal || !activeContext->error.empty())return -1;
    try{return call();}catch(...){activeContext->fatal="host callback failed (allocation or native exception)";return -1;}
}
int safeCount(void* c,uint64_t* out) noexcept{return guarded(c,[&]{return count(c,out);});}
int safeFunction(void* c,uint64_t i,MintPluginFunctionV1* out) noexcept{return guarded(c,[&]{return function(c,i,out);});}
int safeRead(void* c,uint64_t a,void* out,size_t n) noexcept{return guarded(c,[&]{return read(c,a,out,n);});}
int safeQuery(void* c,uint32_t k,uint64_t a,const char* arg,char* out,size_t cap,size_t* need) noexcept{return guarded(c,[&]{return query(c,k,a,arg,out,cap,need);});}
int safeEdit(void* c,uint64_t a,const char* k,const char* value) noexcept{return guarded(c,[&]{return edit(c,a,k,value);});}
int safeType(void* c,const char* text) noexcept{return guarded(c,[&]{return type(c,text);});}
int safeOutput(void* c,const char* text,size_t n) noexcept{return guarded(c,[&]{return output(c,text,n);});}
template<class Hook>
Status invoke(Context& context,const std::string& label,const char* kind,Hook hook) {
    if(context.session.cancellationRequested())return cancelled();
    const MintPluginHostV1 api{MINT_PLUGIN_ABI_V1,sizeof(MintPluginHostV1),&context,
        safeCount,safeFunction,safeRead,safeQuery,safeEdit,safeType,safeOutput,error,context.allowEdits?1u:0u};
    int code=-1;
    Invocation scope(context);
    try { code=hook(&api); }
    catch(const std::exception& failure){context.error=label+" threw: "+failure.what();}
    catch(...){context.error=label+" threw an exception";}
    if(context.session.cancellationRequested())return cancelled();
    if(!code && !context.fatal && context.error.empty())return Status::success();
    const std::string message=context.fatal?context.fatal:context.error.empty()?label+" failed ("+std::to_string(code)+")":context.error;
    notePluginRejection(kind,label+": "+message);
    return Status::error(ErrorCode::kBadFormat,message);
}
}
struct PluginManager::Impl {
    struct Command {std::string title;MintPluginRunV1 run;};
    struct Pass {std::string title;MintPluginAnalyzeV2 run;void* context;};
    struct Observer {MintPluginObserveV2 run;void* context;};
    // Which host hooks a descriptor declares. The rights text is derived from
    // this and from nothing else, so a bigger hook set cannot keep a smaller
    // explanation.
    struct Hooks {
        unsigned commands=0,passes=0,decoders=0,lifters=0;bool observer=false;
        unsigned total() const {return commands+passes+decoders+lifters+(observer?1u:0u);}
        // Commands are the only hook with an isolated command-mode equivalent.
        bool inProcessOnly() const {return passes||observer||decoders||lifters;}
    };
    struct Trusted {void* library=nullptr;std::string path;Hooks hooks;std::string permissions;std::string extensionId;};
    struct Preview {std::string path,id,title,permissions;std::vector<std::string> commandIds,passIds;};
    std::map<std::string,Command> commands;std::map<std::string,std::string> plugins;
    std::map<std::string,Pass> passes;std::map<std::string,Observer> observers;
    std::map<std::string,Trusted> trusted;        // by plugin ID
    std::map<std::string,Preview> previewed;      // by path, forgotten on trust
    std::atomic_bool busy{false};
    Status run(Session&,const std::string&,const std::string&,bool,std::string*,bool);
    // crash record. A trusted native plugin runs inside this process and can take
    // the whole process down, so the project it was loaded for keeps a small
    // sibling file naming the libraries that were live. The record only *names*
    // them: loading stays explicit. It is written when a library is loaded or a
    // project is bound, and marked clean when the Session is destroyed, so a
    // killed process leaves the record behind saying it never shut down.
    std::string recordPath;std::vector<std::string> loaded,skipped;bool recordedDeath=false;
    ~Impl(){for(const auto& item:trusted)if(item.second.library)dlclose(item.second.library);}
    // live   - libraries were loaded and this process has not exited yet
    // skipped- an earlier death was reported already; they are still not loaded
    // clean  - the user opted out of all of them, nothing to report
    enum class RecordState { kAbsent,kClean,kSkipped,kLive };
    static const char* recordText(RecordState state) {
        switch(state){case RecordState::kLive:return "live";case RecordState::kSkipped:return "skipped";case RecordState::kClean:return "clean";default:return "";}
    }
    RecordState readRecord() {
        skipped.clear();
        if(recordPath.empty())return RecordState::kAbsent;
        std::ifstream input(recordPath,std::ios::binary);
        if(!input)return RecordState::kAbsent;
        std::string magic,version,state;input>>magic>>version>>state;
        if(magic!="MINTPLG" || version!="1" || (state!="live" && state!="skipped" && state!="clean"))return RecordState::kAbsent;
        const RecordState parsed=state=="live"?RecordState::kLive:state=="skipped"?RecordState::kSkipped:RecordState::kClean;
        // A clean exit already opted out of everything it lists; only a death or
        // an earlier report leaves entries that still have to be skipped.
        if(parsed==RecordState::kClean)return parsed;
        std::string path;
        while(input>>path && skipped.size()<32) {
            if(path.empty() || path.size()>4096 || path[0]!='/')continue;
            if(std::find(skipped.begin(),skipped.end(),path)==skipped.end())skipped.push_back(path);
        }
        return parsed;
    }
    // Best effort by design: a project in a read-only directory must still open.
    void writeRecord(RecordState state) {
        if(recordPath.empty())return;
        std::vector<std::string> paths=skipped;
        for(const auto& path:loaded)if(std::find(paths.begin(),paths.end(),path)==paths.end())paths.push_back(path);
        if(state==RecordState::kClean && paths.empty()){unlink(recordPath.c_str());return;}
        std::string data=std::string("MINTPLG 1\n")+recordText(state)+"\n";
        for(const auto& path:paths)data+=path+'\n';
        const std::string temporary=recordPath+".tmp.XXXXXX";
        std::vector<char> name(temporary.begin(),temporary.end());name.push_back('\0');
        const int fd=mkstemp(name.data());
        if(fd<0)return;
        size_t written=0;
        while(written<data.size()){const auto count=write(fd,data.data()+written,data.size()-written);if(count<=0){close(fd);unlink(name.data());return;}written+=static_cast<size_t>(count);}
        if(fsync(fd)!=0 || close(fd)!=0){unlink(name.data());return;}
        if(std::rename(name.data(),recordPath.c_str())!=0)unlink(name.data());
    }
    // The rights text a trust decision is made from. Every reachable host hook
    // adds its own line, so the explanation cannot stay smaller than the code
    // that is being granted, and the three reachable surfaces a plugin has
    // (process memory, code, IPC) are always named.
    static std::string permissionText(const std::string& id,const std::string& title,const Hooks& hooks) {
        std::string text="plugin "+id+" ("+title+")\n  hooks: ";
        if(!hooks.total())text+="none";
        const auto part=[&](unsigned count,const char* one,const char* many){
            if(!count)return;if(text.back()!=' ')text+=", ";text+=std::to_string(count);text+=' ';text+=count==1?one:many;};
        part(hooks.commands,"command","commands");
        part(hooks.passes,"analysis pass","analysis passes");
        part(hooks.decoders,"decoder","decoders");
        part(hooks.lifters,"IR lifter","IR lifters");
        if(hooks.observer){if(text.back()!=' ')text+=", ";text+="1 lifecycle observer";}
        text+="\n  memory: read_memory may read up to 64 KiB of mapped image memory per call; its own code addresses any memory Mint can\n  code: ";
        if(hooks.decoders||hooks.lifters)text+="decodes borrowed bounded views and returns verified MintIR fragments";
        else text+="consumes Mint's analysis instead of producing instructions";
        text+="\n  host data: functions and names, annotation text, pseudo-C, IR, CFG, type library, memory map, DWARF report\n"
              "  edits: annotations and type declarations through the same Program transaction as a user edit, only when the invocation carries the edit grant\n";
        if(hooks.observer)text+="  events: synchronous callbacks on analysis completion, annotation change and before/after decompile\n";
        text+="  ipc: none; the call is synchronous inside Mint's own process\n  isolation: none; trusted mode is not a sandbox, and ";
        if(hooks.inProcessOnly())text+="passes, observers, decoders and lifters have no isolated command mode at all, so they always run in Mint's process\n";
        else text+="only a command can be re-run in the isolated command mode, under a different rights set\n";
        return text;
    }
    Status prepare(const MintPluginV1* descriptor, std::map<std::string,Command>* nextCommands,
                   std::map<std::string,std::string>* nextPlugins) const {
        auto bad=[](const std::string& text){return Status::error(ErrorCode::kBadFormat,"plugin: "+text);};
        if(!descriptor || descriptor->abi_version!=MINT_PLUGIN_ABI_V1 || descriptor->struct_size!=sizeof(MintPluginV1) ||
           !identifier(descriptor->id) || !bounded(descriptor->title,256) || !descriptor->command_count || descriptor->command_count>64 || !descriptor->commands)
            return bad("invalid descriptor/ABI");
        if(plugins.size()>=32 || plugins.count(descriptor->id))return bad("plugin budget exceeded or duplicate ID");
        *nextCommands=commands;*nextPlugins=plugins;
        for(uint32_t i=0;i<descriptor->command_count;++i) {
            const auto& command=descriptor->commands[i];
            if(!identifier(command.id) || !bounded(command.title,256) || !command.run)return bad("invalid command");
            const auto id=std::string(descriptor->id)+"/"+command.id;
            if(!nextCommands->emplace(id,Command{command.title,command.run}).second)return bad("duplicate command");
        }
        nextPlugins->emplace(descriptor->id,descriptor->title);return Status::success();
    }
    Status prepareExtension(const MintPluginExtensionV2* descriptor,std::map<std::string,Pass>* nextPasses,std::map<std::string,Observer>* nextObservers,std::map<std::string,std::string>* nextPlugins)const{
        if(!descriptor||descriptor->abi_version!=MINT_PLUGIN_EXTENSION_ABI_V2||descriptor->struct_size!=sizeof(*descriptor)||!identifier(descriptor->id)||!bounded(descriptor->title,256)||descriptor->pass_count>64||(descriptor->pass_count&&!descriptor->passes)||(!descriptor->observe&&!descriptor->pass_count))return Status::error(ErrorCode::kBadFormat,"plugin: invalid extension ABI2 descriptor");
        if(plugins.count(descriptor->id)||plugins.size()>=32)return Status::error(ErrorCode::kBadFormat,"plugin: duplicate extension ID or plugin limit");*nextPasses=passes;*nextObservers=observers;*nextPlugins=plugins;
        for(u32 i=0;i<descriptor->pass_count;++i){const auto& pass=descriptor->passes[i];if(!identifier(pass.id)||!bounded(pass.title,256)||!pass.run||!nextPasses->emplace(std::string(descriptor->id)+"/"+pass.id,Pass{pass.title,pass.run,descriptor->context}).second)return Status::error(ErrorCode::kBadFormat,"plugin: invalid/duplicate analysis pass");}
        if(descriptor->observe)nextObservers->emplace(descriptor->id,Observer{descriptor->observe,descriptor->context});nextPlugins->emplace(descriptor->id,descriptor->title);return Status::success();
    }
};
PluginManager::PluginManager():impl_(std::make_unique<Impl>()){}
PluginManager::~PluginManager()=default;
PluginManager::PluginManager(PluginManager&&) noexcept=default;
PluginManager& PluginManager::operator=(PluginManager&&) noexcept=default;
Status PluginManager::registerBuiltin(const MintPluginV1* descriptor) {
    Activity activity(impl_->busy);if(!activity.acquired)return busyStatus();
    std::map<std::string,Impl::Command> commands;std::map<std::string,std::string> plugins;
    try {const auto status=impl_->prepare(descriptor,&commands,&plugins);if(!status.ok())return status;}
    catch(...){return Status::error(ErrorCode::kInternalError,"plugin command registration allocation failed");}
    impl_->commands.swap(commands);impl_->plugins.swap(plugins);return Status::success();
}
Status PluginManager::registerBuiltinArchitecture(const MintArchitecturePluginV1* descriptor) {
    Activity activity(impl_->busy);if(!activity.acquired)return busyStatus();
    return registerArchitecturePlugin(descriptor);
}
Status PluginManager::registerBuiltinExtension(const MintPluginExtensionV2* descriptor){
    Activity activity(impl_->busy);if(!activity.acquired)return busyStatus();
    std::map<std::string,Impl::Pass> passes;std::map<std::string,Impl::Observer> observers;std::map<std::string,std::string> plugins;
    try{auto status=impl_->prepareExtension(descriptor,&passes,&observers,&plugins);if(!status.ok())return status;}
    catch(...){return Status::error(ErrorCode::kInternalError,"plugin extension preparation allocation failed");}
    impl_->passes.swap(passes);impl_->observers.swap(observers);impl_->plugins.swap(plugins);return Status::success();
}
Status PluginManager::load(const std::string& path,bool trustNativeCode,int descriptor) {
    Activity activity(impl_->busy);if(!activity.acquired)return busyStatus();
    // A refusal is a fact about a file the user picked, so it is recorded even
    // when it never reaches the loader.
    const auto refuse=[&](ErrorCode code,const std::string& reason) {
        notePluginRejection("load",path+": "+reason);
        return Status::error(code,reason);
    };
    if(path.empty() || path[0]!='/' || path.size()>4096 || path.find('\0')!=std::string::npos)return refuse(ErrorCode::kBadFormat,"plugin requires an explicit absolute library path");
    // One pending preview per path: a second untrusted load of the same file
    // would otherwise silently replace the rights the user is looking at.
    if(!trustNativeCode && impl_->previewed.count(path))return refuse(ErrorCode::kBadFormat,"plugin is already previewed; load it with trust or forget the preview");
    struct stat info{};if((descriptor>=0?fstat(descriptor,&info):stat(path.c_str(),&info))!=0 || !S_ISREG(info.st_mode) || info.st_size<=0 || info.st_size>16*1024*1024)
        return refuse(ErrorCode::kBadFormat,"plugin must be a regular library of at most16 MiB");
    void* library=nullptr;
    if(descriptor>=0) {
#ifdef __ANDROID__
        const int code=sealedLibrary(descriptor,info.st_size);
        if(code<0)return Status::error(ErrorCode::kUnsupported,"cannot create immutable isolated plugin image");
        android_dlextinfo options{};options.flags=ANDROID_DLEXT_USE_LIBRARY_FD;options.library_fd=code;
        library=android_dlopen_ext(path.c_str(),RTLD_NOW|RTLD_LOCAL,&options);
        close(code);
#else
        return Status::error(ErrorCode::kUnsupported,"descriptor plugin loading requires Android");
#endif
    } else library=dlopen(path.c_str(),RTLD_NOW|RTLD_LOCAL);
    if(!library){const char* failure=dlerror();return Status::error(ErrorCode::kUnsupported,failure?failure:"cannot load plugin for this host ABI");}
    const auto requirements=reinterpret_cast<MintPluginRequirementsEntryV1>(dlsym(library,"mint_plugin_requirements_v1"));
    const auto entry=reinterpret_cast<MintPluginEntryV1>(dlsym(library,"mint_plugin_v1"));
    const auto architectureEntry=reinterpret_cast<MintArchitecturePluginEntryV1>(dlsym(library,"mint_architecture_plugin_v1"));
    const auto semanticEntry=reinterpret_cast<MintArchitecturePluginEntryV2>(dlsym(library,"mint_architecture_plugin_v2"));
    const auto extensionEntry=reinterpret_cast<MintPluginExtensionEntryV2>(dlsym(library,"mint_plugin_extension_v2"));
    if(!entry && !architectureEntry && !semanticEntry&&!extensionEntry){dlclose(library);return Status::error(ErrorCode::kBadFormat,"plugin has no command or architecture entry");}
    Status status;
    std::map<std::string,Impl::Command> commands;std::map<std::string,std::string> plugins;
    std::map<std::string,Impl::Pass> passes;std::map<std::string,Impl::Observer> observers;std::map<std::string,std::string> extensionPlugins;
    Impl::Hooks hooks;std::string permissions,pluginId,pluginTitle,extensionId;
    std::map<std::string,Impl::Trusted> trusted;
    try {
        // Validate every ABI prefix before reading a single trailing field.
        if (requirements) {
            const auto* r = requirements();
            if (!r || r->abi_version != MINT_PLUGIN_ABI_V1 || r->struct_size != sizeof(*r) ||
                !r->minimum_host_abi || r->minimum_host_abi > MINT_PLUGIN_ABI_V1 ||
                r->maximum_host_abi < MINT_PLUGIN_ABI_V1 || r->host_size != sizeof(MintPluginHostV1) ||
                r->function_size != sizeof(MintPluginFunctionV1) || r->event_size != sizeof(MintPluginEventV2) ||
                (r->required_features & ~MINT_PLUGIN_FEATURE_CHECKPOINT))
                status = Status::error(ErrorCode::kUnsupported,"incompatible plugin host ABI, layout or required features");
        }
        if (status.ok() && entry) {
            const auto* table = entry();
            status = impl_->prepare(table,&commands,&plugins);
            if (status.ok()) {
                hooks.commands=table->command_count;
                pluginId=table->id;pluginTitle=table->title;
            }
        }
        if (status.ok() && extensionEntry) {
            const auto* table = extensionEntry();
            status=impl_->prepareExtension(table,&passes,&observers,&extensionPlugins);
            if (status.ok()) {
                hooks.passes=table->pass_count;hooks.observer=table->observe!=nullptr;
                if (!entry) {pluginId=table->id;pluginTitle=table->title;}
                else {
                    extensionId=table->id;
                    if (!extensionPlugins.emplace(pluginId,pluginTitle).second)
                        status=Status::error(ErrorCode::kBadFormat,"plugin: command and extension IDs must be distinct");
                }
                if (extensionPlugins.size()>32) status=Status::error(ErrorCode::kTooLarge,"combined command/extension plugin count exceeds 32");
            }
        }
        const MintArchitecturePluginV1* decoders=nullptr;
        const MintArchitecturePluginV2* semantics=nullptr;
        if (status.ok() && (semanticEntry || architectureEntry)) {
            if (semanticEntry) semantics=semanticEntry();
            else decoders=architectureEntry();
            status=validateArchitecturePlugin(decoders,semantics);
            if (status.ok()) {
                if (semantics) {decoders=semantics->decoders;hooks.lifters=semantics->semantics_count;}
                hooks.decoders=decoders->architecture_count;
                if (pluginId.empty()) {pluginId=decoders->id;pluginTitle=decoders->title;}
            }
        }
        if (status.ok()) permissions=Impl::permissionText(pluginId,pluginTitle,hooks);
        if (status.ok() && trustNativeCode) {
            // The library has one owner even when it exports both command and
            // extension IDs. Prepare all allocations before permanent publication.
            trusted=impl_->trusted;
            if (!trusted.emplace(pluginId,Impl::Trusted{decoders?nullptr:library,path,hooks,permissions,extensionId}).second)
                status=Status::error(ErrorCode::kBadFormat,"duplicate trusted plugin ID");
            if (status.ok() && decoders)
                status=semantics?registerArchitecturePluginV2(semantics,library):registerArchitecturePlugin(decoders,library);
        }
    } catch(...){status=Status::error(ErrorCode::kBadFormat,"plugin entry or preparation threw an exception");}
    if(!status.ok()){
        dlclose(library);
        notePluginRejection("load",path+": "+status.toString());
        return status;
    }
    if(!trustNativeCode) {
        // A preview is held in memory only: no hook is registered, so nothing
        // the plugin provides can be invoked yet. Registering the description
        // would make a trusted and an untrusted load indistinguishable.
        Impl::Preview preview;preview.path=path;preview.id=pluginId;preview.title=pluginTitle;preview.permissions=permissions;
        try {
            for(const auto& item:commands)if(!impl_->commands.count(item.first))preview.commandIds.push_back(item.first);
            for(const auto& item:passes)if(!impl_->passes.count(item.first))preview.passIds.push_back(item.first);
            impl_->previewed[path]=std::move(preview);
        } catch(...) {impl_->previewed.erase(path);dlclose(library);return Status::error(ErrorCode::kInternalError,"plugin preview allocation failed");}
        dlclose(library);
        return Status::success();
    }
    if(entry){impl_->commands.swap(commands);impl_->plugins.swap(plugins);}
    if(extensionEntry){impl_->passes.swap(passes);impl_->observers.swap(observers);impl_->plugins.swap(extensionPlugins);}
    impl_->trusted.swap(trusted);
    impl_->previewed.erase(path);
    // An explicit load is the opt-in: the path stops being "skipped" and becomes
    // part of the crash record for the bound project.
    try {
        impl_->loaded.erase(std::remove(impl_->loaded.begin(),impl_->loaded.end(),path),impl_->loaded.end());
        impl_->loaded.push_back(path);
        impl_->skipped.erase(std::remove(impl_->skipped.begin(),impl_->skipped.end(),path),impl_->skipped.end());
        impl_->writeRecord(Impl::RecordState::kLive);
    } catch(...) {}
    return Status::success();
}
Status PluginManager::unload(const std::string& id) {
    Activity activity(impl_->busy);if(!activity.acquired)return busyStatus();
    if(id.empty())return Status::error(ErrorCode::kBadFormat,"plugin unload needs a plugin ID");
    const auto plugin=impl_->plugins.find(id);
    if(plugin==impl_->plugins.end()) {
        for(auto preview=impl_->previewed.begin();preview!=impl_->previewed.end();++preview)
            if(preview->second.id==id){impl_->previewed.erase(preview);return Status::success();}
        if(architecturePluginsText().find("\n"+id+"\t")!=std::string::npos)
            return Status::error(ErrorCode::kUnsupported,"architecture decoders and lifters stay pinned for the process lifetime");
        return Status::error(ErrorCode::kNotFound,"unknown plugin ID");
    }
    const auto trusted=std::find_if(impl_->trusted.begin(),impl_->trusted.end(),[&](const auto& item) {
        return item.first==id || item.second.extensionId==id;
    });
    const auto removeHooks=[&](const std::string& owner) {
        const std::string prefix=owner+"/";
        for(auto item=impl_->commands.begin();item!=impl_->commands.end();)item=item->first.compare(0,prefix.size(),prefix)==0?impl_->commands.erase(item):std::next(item);
        for(auto item=impl_->passes.begin();item!=impl_->passes.end();)item=item->first.compare(0,prefix.size(),prefix)==0?impl_->passes.erase(item):std::next(item);
        impl_->observers.erase(owner);
        impl_->plugins.erase(owner);
    };
    std::string path;
    if(trusted!=impl_->trusted.end()) {
        path=trusted->second.path;
        removeHooks(trusted->first);
        if(!trusted->second.extensionId.empty())removeHooks(trusted->second.extensionId);
        if(trusted->second.library)dlclose(trusted->second.library);
        impl_->trusted.erase(trusted);
    } else removeHooks(id);
    try {
        if(!path.empty()) {
            impl_->loaded.erase(std::remove(impl_->loaded.begin(),impl_->loaded.end(),path),impl_->loaded.end());
            impl_->writeRecord(Impl::RecordState::kLive);
        }
    } catch(...) {}
    return Status::success();
}
void PluginManager::bindProject(const std::string& projectPath) {
    if(projectPath.empty())return;
    try {
        const std::string target=projectPath+".plugins";
        // Re-reading on every call would pull back the entries a load just
        // cleared, because the load already rewrote the file it would read.
        // In-memory state is authoritative while the project stays bound.
        if(impl_->recordPath!=target) {
            // A project this Session no longer owns cannot stay marked as crashed.
            if(!impl_->recordPath.empty())impl_->writeRecord(impl_->skipped.empty()?Impl::RecordState::kClean:Impl::RecordState::kSkipped);
            impl_->recordPath=target;
            const auto state=impl_->readRecord();
            // Report a death once; afterwards the entry stays "skipped" until the
            // user loads the library again, which is what removes it.
            impl_->recordedDeath=state==Impl::RecordState::kLive;
            if(impl_->recordedDeath)impl_->writeRecord(Impl::RecordState::kSkipped);
        }
    } catch(...) {}
}
void PluginManager::noteCleanExit() { try {impl_->writeRecord(impl_->skipped.empty()?Impl::RecordState::kClean:Impl::RecordState::kSkipped);} catch(...) {} }
std::string PluginManager::recoveryText() const {
    if(impl_->skipped.empty())return {};
    std::string text="plugin recovery: ";
    text+=impl_->recordedDeath?"the previous session did not shut down cleanly; ":"an earlier session did not shut down cleanly; ";
    text+=std::to_string(impl_->skipped.size())+" plugin";
    text+=impl_->skipped.size()==1?" is ":" are ";
    text+="not loaded again:\n";
    for(const auto& path:impl_->skipped)text+="  skipped "+path+" - load it explicitly (--plugin "+path+" --trust-native) to opt in\n";
    return text;
}
std::string PluginManager::diagnosticsText() const { return pluginRejectionText(); }
std::string PluginManager::commandsText() const {
    std::string result=recoveryText();
    // The two modes with their guarantees next to each other, because the old
    // single line ("not sandboxed") let the isolated command mode read as if it
    // covered every hook.
    result+="Plugin SDK ABI1/ABI2. Two modes, different guarantees:\n"
            "  trusted native (load with trust): unrestricted code inside Mint's own process, app permissions, no IPC, not a sandbox.\n"
            "  isolated command (Android 10+): separate UID process over Binder for one command on the original binary and a plugin copy, no Program state;\n"
            "  its wait deadline is not a CPU or RAM quota, no hard CPU or RAM limit is enforced, and it never falls back to trusted loading.\n";
    for(const auto& plugin:impl_->trusted)result+=plugin.second.permissions;
    for(const auto& command:impl_->commands)result+=command.first+"\t"+command.second.title+'\n';
    for(const auto& pass:impl_->passes)result+="analysis-pass "+pass.first+"\t"+pass.second.title+'\n';
    for(const auto& observer:impl_->observers)result+="observer "+observer.first+" (read-only lifecycle events)\n";
    result+=architecturePluginsText();
    // A preview answers "what would this get", not "what can it do": its ids are
    // listed without the registry entry a run would need.
    for(const auto& preview:impl_->previewed) {
        result+="preview "+preview.second.id+" - not trusted, nothing registered: "+preview.second.path+'\n';
        for(const auto& id:preview.second.commandIds)result+="  previewed "+id+"\t(load with trust to call it)\n";
        for(const auto& id:preview.second.passIds)result+="  previewed analysis-pass "+id+"\t(load with trust to call it)\n";
        result+=preview.second.permissions;
    }
    if(const auto rejected=diagnosticsText();!rejected.empty())result+="last rejected plugin facts:\n"+rejected;
    return result;
}
Status PluginManager::Impl::run(Session& session,const std::string& id,const std::string& arguments,bool allowEdits,
                                std::string* result,bool passOnly) {
    Activity activity(busy);
    if(!activity.acquired)return busyStatus();
    if(!result || !session.analyzed() || session.isDexLike() || arguments.size()>65536 || arguments.find('\0')!=std::string::npos)
        return Status::error(ErrorCode::kBadFormat,"plugin command requires a native Program, bounded arguments and output");
    result->clear();
    Context context{session,allowEdits,*result,{},0};
    if(const auto pass=passes.find(id);pass!=passes.end())
        return invoke(context,"analysis pass","pass",[&](const auto* api){
            return pass->second.run(pass->second.context,api,arguments.c_str());
        });
    if(!passOnly) {
        if(const auto command=commands.find(id);command!=commands.end())
            return invoke(context,"plugin command","command",[&](const auto* api){
                return command->second.run(api,arguments.c_str());
            });
    }
    for(const auto& preview:previewed) {
        for(const auto& item:preview.second.commandIds)if(item==id)return Status::error(ErrorCode::kUnsupported,"plugin command is previewed only; load it with explicit native trust");
        for(const auto& item:preview.second.passIds)if(item==id)return Status::error(ErrorCode::kUnsupported,"analysis pass is previewed only; load it with explicit native trust");
    }
    return Status::error(ErrorCode::kNotFound,passOnly?"unknown native analysis pass":"unknown plugin command");
}
Status PluginManager::run(Session& session,const std::string& id,const std::string& arguments,bool allowEdits,std::string* result) {
    return impl_->run(session,id,arguments,allowEdits,result,false);
}
Status PluginManager::runAnalyzer(Session& session,const std::string& id,const std::string& arguments,bool allowEdits,std::string* result) {
    return impl_->run(session,id,arguments,allowEdits,result,true);
}
Status PluginManager::dispatchEvent(Session& session,const MintPluginEventV2& event,std::string* result) {
    // An edit or a query inside a hook can itself generate a lifecycle event.
    // Never recursively enter plugin code on the same invocation.
    if(activeContext && &activeContext->session==&session)return Status::success();
    Activity activity(impl_->busy);
    if(!activity.acquired)return busyStatus();
    if(!result || !session.analyzed() || session.isDexLike() || event.struct_size!=sizeof(event) ||
       event.kind<MINT_EVENT_ANALYSIS_COMPLETED || event.kind>MINT_EVENT_AFTER_DECOMPILE || !bounded(event.detail,65536))
        return Status::error(ErrorCode::kBadFormat,"invalid native lifecycle event");
    result->clear();
    for(const auto& observer:impl_->observers) {
        Context context{session,false,*result,{},0};
        const auto status=invoke(context,"observer "+observer.first,"observer",[&](const auto* api){
            return observer.second.run(observer.second.context,api,&event);
        });
        if(!status.ok())return status;
    }
    return Status::success();
}
} // namespace mint
