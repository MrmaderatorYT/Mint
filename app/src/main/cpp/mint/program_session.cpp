#include "mint/analysis/no_return.h"
#include "mint/types/runtime_observation.h"
#include <chrono>
#include "mint/session.h"
#include "mint/base/log.h"
#ifdef MINT_HOST_TEST_SESSION_EDIT
#include "session_edit_test_hook.h"
#endif
#ifdef MINT_HOST_TEST_PROJECT_IO
#include "project_io_test_hook.h"
#endif
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <sstream>
#include <tuple>
#include <fstream>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <cerrno>
#include <functional>
#ifdef __ANDROID__
#include <linux/fs.h>
#include <sys/syscall.h>
#endif
#include "mint/analysis/demangle.h"
#include "mint/analysis/reference_analysis.h"
#include "mint/loader/image_text.h"
#include "mint/ssa/ssa_builder.h"
#include "mint/ir/normalize.h"
#include "mint/analysis/abi_model.h"

namespace mint {
#ifdef MINT_HOST_TEST_SESSION_EDIT
namespace {
thread_local testing::SessionEditHooks sessionEditHooksStorage;
}
void testing::setSessionEditHooks(testing::SessionEditHooks hooks) { sessionEditHooksStorage = std::move(hooks); }
const testing::SessionEditHooks& testing::sessionEditHooks() { return sessionEditHooksStorage; }
#endif
#ifdef MINT_HOST_TEST_PROJECT_IO
namespace {
thread_local testing::ProjectIoHooks projectIoHooksStorage;
}
void testing::setProjectIoHooks(testing::ProjectIoHooks hooks) { projectIoHooksStorage = std::move(hooks); }
const testing::ProjectIoHooks& testing::projectIoHooks() { return projectIoHooksStorage; }
#endif
namespace {
int publishExport(const char* temporary, const char* destination) {
#if defined(__ANDROID__)
#if defined(__NR_renameat2) && defined(RENAME_NOREPLACE)
    // Android app storage may deny hard links. Use the kernel entry point so
    // this works without a Bionic renameat2 symbol at Mint's minimum API level.
    return static_cast<int>(::syscall(__NR_renameat2, AT_FDCWD, temporary,
                                      AT_FDCWD, destination, RENAME_NOREPLACE));
#else
    errno = ENOSYS;
    return -1;
#endif
#else
    return ::link(temporary, destination);
#endif
}

std::string hex(Address a) { char b[32]; std::snprintf(b,sizeof(b),"%llx",static_cast<unsigned long long>(a)); return b; }
std::string lower(std::string s) { for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c))); return s; }
std::string oneLine(std::string s) { for (char& c : s) if (c == '\n' || c == '\r' || c == '\t') c = ' '; return s; }
Status patchBytes(const std::string& text,std::vector<u8>* result) {
    result->clear();std::istringstream input(text);std::string token;
    while(input>>token) {
        if(token.size()!=2 || !std::isxdigit(static_cast<unsigned char>(token[0])) || !std::isxdigit(static_cast<unsigned char>(token[1])))return Status::error(ErrorCode::kBadFormat,"patch requires hex bytes, e.g. 1f 20 03 d5");
        result->push_back(static_cast<u8>(std::stoul(token,nullptr,16)));if(result->size()>1024)return Status::error(ErrorCode::kTooLarge,"patch exceeds 1024 bytes");
    }
    return Status::success();
}
u64 cstringSize(const MemoryMap& memory,Address address) {
    const auto bytes=memory.viewAt(address,4096);
    for(size_t i=0;i<bytes.size();++i)if(bytes.data()[i]==0)return i+1;
    return 0;
}
// The two temporary patterns `Program::save` and `AnalysisCache::save` create
// next to their target. Nothing else in the directory is reported. `readdir`
// order is not promised, so the cap is applied after sorting: with more matches
// than the cap the reported set must still be the first ones by name.
std::vector<std::string> leftoverTemporaries(const std::string& path) {
    std::vector<std::string> result;
    if(path.empty())return result;
    const auto slash=path.find_last_of('/');
    const auto parent=slash==std::string::npos?".":slash==0?"/":path.substr(0,slash);
    const auto base=slash==std::string::npos?path:path.substr(slash+1);
    DIR* directory=::opendir(parent.c_str());if(!directory)return result;
    const auto project=base+".tmp.", cache=base+".analysis.tmp.";
    while(const dirent* entry=::readdir(directory)) {
        const std::string name=entry->d_name;
        if(name.rfind(project,0)!=0 && name.rfind(cache,0)!=0)continue;
        result.push_back(name);
    }
    ::closedir(directory);
    std::sort(result.begin(),result.end());
    if(result.size()>32)result.resize(32);
    return result;
}
}
u64 Session::dataSize(Address address,const std::string& type,const DataTypeManager& types) const {
    if(type=="cstring")return cstringSize(image_.memory(),address);
    DataTypeLayout layout;return types.resolve(type,&layout).ok()?layout.size:0;
}
Status Session::openRawPath(const std::string& path,Arch arch,Address base,Address entry,ByteOrder order, const cancellation::Probe& stop) try {
    beginOpen();
    cancellation::Scope scope(cancel_, stop);
    cancellation::checkpoint();
    auto status=file_.open(path);if(!status.ok())return status;
    status=image_.loadRaw(file_.view(),arch,base,entry,order);if(!status.ok())return status;
    status=renderer_.open(arch);if(!status.ok())return status;
    if(lifter_.ready() && lifter_.arch()!=arch)lifter_.open(arch);
    loadDebugInfo();
    cancellation::checkpoint();
    kind_=InputKind::kElf;loaded_=true;return Status::success();
} catch (const cancellation::Stopped&) {
    return Status::error(ErrorCode::kCancelled, "open cancelled");
}
Status Session::attachProject(const std::string& path, const cancellation::Probe& stop) try {
    cancellation::Scope scope(cancel_, stop);
    cancellation::checkpoint();
    bool debugStateAccepted = false;
    struct DebugRollback {
        DwarfReport& current;
        std::string& digest;
        std::vector<SourceRoot>& roots;
        DwarfReport old;
        std::string oldDigest;
        std::vector<SourceRoot> oldRoots;
        bool& accepted;
        ~DebugRollback() {
            if (accepted) return;
            current = std::move(old);
            digest = std::move(oldDigest);
            roots = std::move(oldRoots);
        }
    } debugRollback{debugInfo_, externalDebugDigest_, sourceRoots_, debugInfo_,
                    externalDebugDigest_, sourceRoots_, debugStateAccepted};
    const auto debugStatus = restoreExternalDebug(path); if (!debugStatus.ok()) return debugStatus;
    // The folders only help to show source text; a damaged list must not keep a project closed.
    if (const auto roots = restoreSourceRoots(path); !roots.ok()) MINT_LOGW("source folders ignored: %s", roots.toString().c_str());
    // A stable fingerprint is an accidental-mismatch guard, not a security hash.
    u64 fingerprint = 14695981039346656037ull;
    const auto bytes = file_.view();
    for (size_t i = 0; i < bytes.size(); ++i) {
        cancellation::poll(i);
        fingerprint ^= bytes.data()[i];
        fingerprint *= 1099511628211ull;
    }
    // Keep legacy builtin fingerprints, but never bind different external
    // decoders through archName(custom) == "unknown". The registry is immutable
    // within a process; its stable ID and interpretation metadata survive reopen.
    std::string architecture=archName(image_.arch());
    if(static_cast<u8>(image_.arch())>=128) {
        ArchitectureDescription description;
        if(!architectureDescription(image_.arch(),&description))return Status::error(ErrorCode::kUnsupported,"project decoder is not registered");
        architecture=description.id+"#"+std::to_string(static_cast<u8>(description.architecture))+"/"+
            std::to_string(description.pointerSize)+"/"+std::to_string(description.minInstructionSize)+"/"+
            std::to_string(description.maxInstructionSize)+"/"+std::to_string(description.instructionAlignment)+"/"+
            std::to_string(description.elfMachine)+"/"+std::to_string(description.elfClass);
    }
    if(image_.format()==ImageFormat::kRaw && image_.memory().byteOrder()==ByteOrder::kBig)architecture+=":be";
    const auto source=std::string(image_.formatName())+":"+architecture+":"+hex(image_.entryPoint())+":"+hex(image_.imageBase())+":"+hex(fingerprint);
    Program candidate(image_.pointerSize());auto status=candidate.setImportedTypes(importedDebugTypes());if(!status.ok())return status;
    ElfImage trial;
    SignatureLibrary signatures;
    status = candidate.open(path, source, [&](const auto& annotations, const auto& types) {
        if (isDexLike()) return Status::success();
        return prepareUserImage(annotations, types, &trial, &signatures);
    });
    if (!status.ok()) return status;
    cancellation::checkpoint();
    scope.finish();
    // Everything below adopts the candidate. The previous binding is kept so a
    // failure in the half a caller can still lose — the image rebuild and the
    // republication of the analysis — returns the session to the project it had.
    const std::string previousPath=program_.path();
    const bool previousAnalyzed=analyzed_;
    program_=std::move(candidate);debugStateAccepted=true;
    if (!isDexLike()) {
        image_ = std::move(trial);
        program_.bindMemory(image_.memory());
        signatures_ = std::move(signatures);
    }
    analysisCachePath_=isDexLike()?"":path+".analysis";
    // The plugin crash record belongs to the project, so it is bound only once the
    // project is accepted: a killed process then leaves the loaded names behind.
    plugins_.bindProject(path);
    // The adopted overlay and image replace the previous revision, so nothing
    // rendered from it may be served afterwards, whatever the caller does next.
    invalidateAllArtifacts("import");
    allowCacheRestore_=true;analysisCacheDiagnostic_.clear();
    prototypeEvidence_ = {};
    prototypeEvidenceBuilt_ = false;
    // Leftovers of a killed save sit next to this Project; note them so the
    // reopen reports an unfinished operation instead of silently forgetting it.
    interrupted_=leftoverTemporaries(path);
    if(!previousAnalyzed) return Status::success();
    analyzed_=false;programReport_={};
#ifdef MINT_HOST_TEST_PROJECT_IO
    if(testing::projectIoHooks().beforeImportCommit && !testing::projectIoHooks().beforeImportCommit("import"))
        status=Status::error(ErrorCode::kInternalError,"injected derived publication failure at import");
    else
      status=analyze();
#else
    status=analyze();
#endif
    return status.ok()?status:rollbackImport(previousPath,status);
} catch (const cancellation::Stopped&) {
    return Status::error(ErrorCode::kCancelled, "project load cancelled");
}
Status Session::rollbackImport(const std::string& previousPath,Status cause) {
    // The imported file itself stays a complete, valid revision: rename already
    // committed it. What is restored is the session, which must never be left
    // showing the abandoned project's overlay next to no analysis.
    if(previousPath.empty()) {
        analyzed_=false;analysisPhase_.store(AnalysisPhase::kIdle);
        interrupted_.clear();
        analysisMode_="unavailable";
        analysisReason_="import failed and there was no previous program to return to: "+cause.toString();
        return Status::error(ErrorCode::kInternalError,cause.message()+"; no previous program to restore");
    }
    Program previous(image_.pointerSize());
    // Decode only: this path restores a Program that something just failed on,
    // so it must not add a second storage requirement of its own. The next
    // ordinary open migrates the older revision.
    auto status=previous.open(previousPath, {}, {}, false);
    if(status.ok())program_=std::move(previous);
    const auto debugStatus=restoreExternalDebug(previousPath);
    // applyUserModel rebuilds the patched image and the signature library from
    // the restored overlay instead of from the abandoned one.
    if(status.ok())status=applyUserModel();
    analysisCachePath_=previousPath+".analysis";
    plugins_.bindProject(previousPath);
    interrupted_=leftoverTemporaries(previousPath);
    analysisCacheDiagnostic_.clear();programReport_={};
    invalidateAllArtifacts("import-rollback");
    prototypeEvidence_={};prototypeEvidenceBuilt_=false;
    if(status.ok()) {
        // The failed import may have republished the cache for its own overlay,
        // so recompute rather than trust a store keyed by the project path.
        const bool cache=allowCacheRestore_;allowCacheRestore_=false;cancel_.store(false);
        status=analyze();allowCacheRestore_=cache;
    }
    const std::string note="; import rolled back, previous program preserved";
    if(status.ok()) {
        if(!debugStatus.ok()){status=debugStatus;}
        else {
            analysisReason_+="; previous program restored after a failed import";
            return Status::error(cause.code(),cause.message()+note);
        }
    }
    analyzed_=false;analysisPhase_.store(AnalysisPhase::kIdle);
    analysisMode_="unavailable";
    analysisReason_="import failed and the previous program could not be restored: "+status.toString();
    return Status::error(ErrorCode::kInternalError,cause.message()+"; previous program not restored: "+status.message());
}
std::string Session::recoveryText() const {
    // The policy, not only the state: the committed Project is authoritative, the
    // leftovers of a killed process are ignored, and history is session-only.
    std::string out=namesNote_+"recovery: ";
    if(program_.path().empty())out+="no project bound";
    else if(interrupted_.empty())out+="no unfinished save or cache write";
    else {
        out+=std::to_string(interrupted_.size())+" unfinished save/cache file";
        if(interrupted_.size()!=1)out+='s';
        out+=" ignored, never read; the last published revision is kept whole:";
        for(const auto& name:interrupted_)out+=' '+name;
    }
    out+="; undo/redo history is session-only and is not restored (at most "+
        std::to_string(Program::kHistoryDepth)+" steps are kept)\n";
    return out;
}
Status Session::openMachOPath(const std::string& path,Arch architecture, const cancellation::Probe& stop) try {
    beginOpen();
    cancellation::Scope scope(cancel_, stop);
    cancellation::checkpoint();
    auto status=file_.open(path);if(!status.ok())return status;
    status=image_.load(file_.view());if(!status.ok())return status;
    if(image_.format()!=ImageFormat::kMachO64)return Status::error(ErrorCode::kBadFormat,"explicit slice import requires Mach-O");
    if(image_.arch()!=architecture){status=image_.loadMachOSlice(file_.view(),architecture);if(!status.ok())return status;}
    if(image_.arch()!=architecture)return Status::error(ErrorCode::kUnsupported,"requested Mach-O architecture is absent");
    status=renderer_.open(architecture);if(!status.ok())return status;loadDebugInfo();
    cancellation::checkpoint();
    kind_=InputKind::kElf;loaded_=true;return Status::success();
} catch (const cancellation::Stopped&) {
    return Status::error(ErrorCode::kCancelled, "open cancelled");
}
Status Session::applyUserModel() {
    if(isDexLike())return Status::success();
    ElfImage trial;
    SignatureLibrary signatures;
    auto status = prepareUserImage(program_.annotations(), program_.types(), &trial, &signatures);
    if (!status.ok()) return status;
    image_=std::move(trial);program_.bindMemory(image_.memory());
    signatures_ = std::move(signatures);
    return Status::success();
}
Status Session::prepareUserImage(const std::vector<ProgramAnnotation>& annotations,
                                 const DataTypeManager& types, ElfImage* result, SignatureLibrary* signatures) const {
    *result=image_;result->resetPatches();std::vector<std::pair<Address,Address>> patchRanges;
    for(const auto& entry:annotations)if(entry.kind=="patch") {
        cancellation::checkpoint();
        std::vector<u8> bytes;auto status=patchBytes(entry.value,&bytes);if(!status.ok())return status;
        status=result->applyPatch(entry.address,ByteView(bytes.data(),bytes.size()));if(!status.ok())return status;
        patchRanges.push_back({entry.address,entry.address+bytes.size()});
    }
    std::sort(patchRanges.begin(),patchRanges.end());for(size_t i=1;i<patchRanges.size();++i)if(patchRanges[i].first<patchRanges[i-1].second)return Status::error(ErrorCode::kBadFormat,"overlapping persisted patches");
    std::vector<std::pair<Address,Address>> dataRanges;
    for(const auto& entry:annotations) {
        cancellation::tick();
        if(entry.kind!="type-library" && entry.kind!="signature-library" && entry.kind!="source" && !result->memory().isMapped(entry.address))return Status::error(ErrorCode::kBadFormat,"persisted annotation address is not mapped");
        if (entry.kind == "signature-library") {
            SignatureLibrary library;
            auto status = library.deserialize(entry.value);
            if (!status.ok()) return status;
            status = library.validateFor(*result);
            if (!status.ok()) return status;
            if (signatures) *signatures = std::move(library);
        }
        if(entry.kind=="function" && (entry.value!="code" || !result->memory().isExecutable(entry.address) || (result->arch()==Arch::kAArch64 && entry.address%4)))return Status::error(ErrorCode::kBadFormat,"invalid persisted function seed");
        if(entry.kind=="data") {
            u64 size=0;
            if(entry.value=="cstring")size=cstringSize(result->memory(),entry.address);
            else {DataTypeLayout layout;auto status=types.resolve(entry.value,&layout);if(!status.ok())return status;size=layout.size;}
            const auto* segment=result->memory().segmentAt(entry.address);
            if(!segment || !size || size>segment->end()-entry.address)return Status::error(ErrorCode::kBadFormat,"invalid persisted data range");
            dataRanges.push_back({entry.address,entry.address+size});
        }
    }
    std::sort(dataRanges.begin(),dataRanges.end());
    for(size_t i=1;i<dataRanges.size();++i)if(dataRanges[i].first<dataRanges[i-1].second)return Status::error(ErrorCode::kBadFormat,"overlapping persisted data ranges");
    for(const auto& entry:annotations)if(entry.kind=="function") {
        auto it=std::upper_bound(dataRanges.begin(),dataRanges.end(),std::make_pair(entry.address,~Address{0}));
        if(it!=dataRanges.begin()){--it;if(entry.address<it->second)return Status::error(ErrorCode::kBadFormat,"function seed lies inside defined data");}
    }
    return Status::success();
}
Status Session::reanalyze() {
    // A model replacement enters here. The rendered artifacts of the previous revision
    // must not survive it even though the overlay is unchanged: a reanalyze can
    // follow a rolled-back import or a discarded cache, and serving the earlier
    // rendering next to the new analysis is exactly the stale read this contract
    // exists to prevent.
    invalidateAllArtifacts("reanalyze");
    prototypeEvidence_={};prototypeEvidenceBuilt_=false;
    analyzed_=false;cancel_.store(false);programReport_={};program_.invalidateReferences();
    auto status=applyUserModel();if(!status.ok())return status;
    const bool previous=allowCacheRestore_;allowCacheRestore_=false;
    analysisCacheDiagnostic_.clear();status=analyze();allowCacheRestore_=previous;return status;
}
Status Session::defineType(const std::string& declaration) {
    auto types=program_.types();auto status=types.define(declaration);if(!status.ok())return status;
    return editAnnotation(0,"type-library",types.serialize());
}
Status Session::observeType(Address runtimeAddress, const std::string& declaration, u8 confidence) {
    if(isDexLike())return Status::error(ErrorCode::kUnsupported,"observed types require a native Program");
    auto types=program_.types();
    // Record the local observation time. A disconnected caller can provide a
    // sample, but a missing process or image identity must stay unknown.
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto dependencies = observationDependencies(debugger_.snapshot(),
            debugger_.runtimeMappingState(runtimeAddress), runtimeAddress,
            std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
    auto status=types.observe(declaration,dependencies,confidence);if(!status.ok())return status;
    return editAnnotation(0,"type-library",types.serialize());
}
Status Session::importLibrary(const std::string& text,bool signatures) {
    if(isDexLike())return Status::error(ErrorCode::kUnsupported,"libraries require a native Program");
    if(signatures) {
        SignatureLibrary library;auto status=library.deserialize(text);if(!status.ok())return status;
        status=library.validateFor(image_);if(!status.ok())return status;
        return editAnnotation(0,"signature-library",library.serialize());
    }
    DataTypeManager incoming(image_.pointerSize());auto status=incoming.deserialize(text);if(!status.ok())return status;
    // Merge as one candidate so imported forward/recursive pointers are atomic.
    std::string merged="MINT_TYPES 1 "+std::to_string(image_.pointerSize())+'\n';
    for(const auto& definition:program_.types().definitions())if(incoming.declarationFor(definition.name).empty())merged+=definition.declaration+'\n';
    for(const auto& definition:incoming.definitions())merged+=definition.declaration+'\n';
    DataTypeManager candidate(image_.pointerSize());status=candidate.deserialize(merged);if(!status.ok())return status;
    return editAnnotation(0,"type-library",candidate.serialize());
}
Status Session::eraseType(const std::string& name) {
    if(!importedDebugTypes().declarationFor(name).empty())return Status::error(ErrorCode::kUnsupported,"DWARF-derived types are reproduced on reopen; replace the definition rather than silently erasing imported evidence");
    auto types=program_.types();auto status=types.erase(name);if(!status.ok())return status;
    return editAnnotation(0,"type-library",types.serialize());
}
Status Session::validateAnnotation(const EditRequest& edit, std::vector<ProgramAnnotation>& overlay,
                                   const DataTypeManager& types) {
    const Address address = edit.address;
    const std::string& kind = edit.kind;
    const std::string& value = edit.value;
    if (kind=="source")return Status::error(ErrorCode::kBadFormat,"source identity is read-only");
    if (kind!="type-library" && kind!="signature-library" && !image_.memory().isMapped(address)) return Status::error(ErrorCode::kNotFound,"address is not mapped");
    if (kind=="function" && !value.empty() && (value!="code" || !image_.memory().isExecutable(address)))return Status::error(ErrorCode::kBadFormat,"function seed requires executable address and value 'code'");
    if(kind=="function" && !value.empty()) {
        if(image_.arch()==Arch::kAArch64 && address%4)return Status::error(ErrorCode::kBadFormat,"AArch64 function entry must be 4-byte aligned");
        for(const auto& e:overlay)if(e.kind=="data" && address>=e.address && address-e.address<dataSize(e.address,e.value,types))return Status::error(ErrorCode::kBadFormat,"function seed lies inside defined data");
    }
    if (kind=="patch" && !value.empty()) {
        std::vector<u8> bytes;auto status=patchBytes(value,&bytes);if(!status.ok())return status;
        u64 offset;if(bytes.empty() || !image_.fileOffsetAt(address,bytes.size(),&offset))return Status::error(ErrorCode::kBadFormat,"patch must be uniquely mapped and file-backed");
        for(const auto& e:overlay)if(e.kind=="patch" && e.address!=address) {
            std::vector<u8> other;patchBytes(e.value,&other);
            if(e.address<address+bytes.size() && address<e.address+other.size())return Status::error(ErrorCode::kBadFormat,"patch overlaps another patch");
        }
    }
    if (kind == "prototype" && !value.empty()) {
        UserPrototype prototype; auto status=parseUserPrototype(value,&prototype); if (!status.ok()) return status;
        prototype=effectivePrototype(std::move(prototype));
        ImportBinding import;
        if (!analyzer_.functionAt(address) && !image_.importBehind(address,&import)) return Status::error(ErrorCode::kNotFound,"prototype requires a function entry");
        const auto mode=architectureAt(address);
        AbiModel model;status=buildAbiModel(mode,prototype,&model,[&](const std::string& type,DataTypeLayout* layout){return types.resolve(type,layout);});
        if(!status.ok())return status;
    }
    if(kind=="signature-library" && !value.empty()) {
        SignatureLibrary library;auto status=library.deserialize(value);if(!status.ok())return status;
        status=library.validateFor(image_);if(!status.ok())return status;
    }
    if (kind == "data" && !value.empty()) {
        u64 width = dataSize(address,value,types);
        if(!width || width>16*1024*1024)return Status::error(ErrorCode::kBadFormat,"invalid/oversized data type");
        if (value == "cstring") {
            std::string text;
            if (!image_.memory().readCString(address,&text,4096)) return Status::error(ErrorCode::kBadFormat,"cstring must terminate within 4096 bytes");
            width = text.size()+1;
        }
        const auto* segment = image_.memory().segmentAt(address);
        if (width > segment->end() - address) return Status::error(ErrorCode::kTruncated,"data crosses a memory segment");
        for(const auto& e:overlay)if(e.kind=="function" && e.address>=address && e.address-address<width)return Status::error(ErrorCode::kBadFormat,"data overlaps an explicit function seed");
        for (const auto& entry : overlay) if (entry.kind == "data") {
            u64 other = dataSize(entry.address,entry.value,types);
            if (entry.value == "cstring") { std::string text; if (image_.memory().readCString(entry.address,&text,4096)) other = text.size()+1; }
            if (entry.address != address && entry.address < address + width && address < entry.address + other)
                return Status::error(ErrorCode::kBadFormat,"data overlaps another definition");
        }
    }
    if(kind=="type-library") {
        DataTypeManager library(image_.pointerSize());auto status=library.deserialize(value);if(!status.ok())return status;
        std::vector<std::pair<Address,u64>> ranges;
        for(const auto& e:overlay)if(e.kind=="data") {
            const auto width=dataSize(e.address,e.value,library);const auto* segment=image_.memory().segmentAt(e.address);
            if(!segment || !width || width>segment->end()-e.address)return Status::error(ErrorCode::kBadFormat,"type edit would invalidate a mapped data definition");
            for(const auto& seed:overlay)if(seed.kind=="function" && seed.address>=e.address && seed.address-e.address<width)return Status::error(ErrorCode::kBadFormat,"type edit would overlap a function seed");
            ranges.push_back({e.address,e.address+width});
        }
        std::sort(ranges.begin(),ranges.end());for(size_t i=1;i<ranges.size();++i)if(ranges[i].first<ranges[i-1].second)return Status::error(ErrorCode::kBadFormat,"type edit would overlap data definitions");
        // An explicit prototype that maps today must still map afterwards: losing
        // its ABI would silently drop the user's bindings at every call site. One
        // that is already unmappable must not block the edit that could repair it.
        auto effective=importedDebugTypes();if(!effective.mergeLibrary(value).ok())effective=library;
        for(const auto& e:overlay)if(e.kind=="prototype") {
            UserPrototype prototype;if(!parseUserPrototype(e.value,&prototype).ok())continue;
            prototype=effectivePrototype(std::move(prototype));const auto mode=architectureAt(e.address);
            const auto mapped=[&](const DataTypeManager& model) {
                AbiModel abi;return buildAbiModel(mode,prototype,&abi,[&](const std::string& type,DataTypeLayout* layout){return model.resolve(type,layout);});
            };
            if(!mapped(types).ok())continue;
            const auto after=mapped(effective);
            if(!after.ok())return Status::error(ErrorCode::kBadFormat,"type edit would invalidate the explicit prototype at 0x"+hex(e.address)+": "+after.message());
        }
    }
    return Status::success();
}
Status Session::editAnnotation(Address address, const std::string& kind, const std::string& value) {
    return editAnnotations({{address, kind, value}});
}
Status Session::editAnnotations(const std::vector<EditRequest>& edits) {
    if (isDexLike()) return Status::error(ErrorCode::kUnsupported,"program edits require a native binary");
    if (edits.empty()) return Status::error(ErrorCode::kBadFormat,"an edit needs at least one record");
    if (edits.size() > Program::kMaxBatchRecords)
        return Status::error(ErrorCode::kTooLarge,
            "an atomic edit carries at most " + std::to_string(Program::kMaxBatchRecords) + " records");
    // Every record is validated against the tentative overlay of the records
    // before it, so "record two is invalid" is a refusal of the whole batch
    // rather than a half-applied revision.
    auto entries = program_.annotations();
    // The effective type model for a tentative overlay: the imported facts plus
    // the library the batch builds up, exactly as Program::validate will see it.
    auto effectiveTypes = [&](const std::vector<ProgramAnnotation>& overlay) {
        DataTypeManager types = importedDebugTypes();
        for (const auto& entry : overlay)
            if (entry.kind=="type-library") { auto candidate = types; if (candidate.mergeLibrary(entry.value).ok()) types = std::move(candidate); }
        return types;
    };
    bool structural = false;
    for (const auto& edit : edits) {
        auto status = validateAnnotation(edit, entries, effectiveTypes(entries));
        if (!status.ok()) return status;
        if (invalidation::invalidatesDiscovery(edit.kind)) structural = true;
        entries.erase(std::remove_if(entries.begin(), entries.end(),
            [&](const auto& entry){ return entry.address==edit.address && entry.kind==edit.kind; }), entries.end());
        if (!edit.value.empty()) entries.push_back({edit.address, edit.kind, edit.value});
    }
    // One image is prepared for the whole batch: the derived half is a single
    // republication, never one per record.
    ElfImage trial;
    if (structural) {
        auto status=prepareUserImage(entries,effectiveTypes(entries),&trial);if(!status.ok())return status;
    }
    // Everything above validated a tentative revision without touching live
    // state. The checkpoint below is what makes the commit below reversible.
    Program::Checkpoint checkpoint;
    auto status=program_.checkpoint(&checkpoint);if(!status.ok())return status;
    const auto before=checkpoint.annotations();
    std::vector<Program::Edit> records;
    records.reserve(edits.size());
    for (const auto& edit : edits) records.push_back({edit.address, edit.kind, edit.value});
    status=program_.editMany(records);
    if(!status.ok())return status;
    const char* stage = edits.size() > 1 ? "edit-batch" : "edit";
    status=refreshAfterCommit(stage,before,structural?&trial:nullptr);
    if(status.ok())for(const auto& edit:edits)notifyPluginEvent(MINT_EVENT_ANNOTATION_CHANGED,edit.address,edit.kind);
    else status=rollbackEdit(checkpoint,status);
    return status;
}
Status Session::editBatchText(const std::string& spec) {
    if (spec.size() > 65536) return Status::error(ErrorCode::kTooLarge,"edit batch exceeds 64 KiB");
    std::vector<EditRequest> edits;
    size_t start = 0;
    while (start <= spec.size()) {
        auto end = spec.find_first_of(";\n", start);
        if (end == std::string::npos) end = spec.size();
        std::string line = spec.substr(start, end - start);
        start = end + 1;
        if (!line.empty() && line.back()=='\r') line.pop_back();
        const auto first = line.find_first_not_of(" \t");
        if (first == std::string::npos || line[first]=='#') continue;
        std::istringstream fields(line.substr(first));
        std::string textAddress, kind;
        if (!(fields >> textAddress >> kind))
            return Status::error(ErrorCode::kBadFormat,"edit batch record " + std::to_string(edits.size() + 1) + " requires an address and a kind");
        char* parsed = nullptr;
        const auto address = std::strtoull(textAddress.c_str(), &parsed, 0);
        if (parsed == textAddress.c_str() || *parsed != '\0' || textAddress.empty())
            return Status::error(ErrorCode::kBadFormat,"edit batch address '" + textAddress + "' is not a number");
        std::string value;
        std::getline(fields, value);
        if (!value.empty() && value[0]==' ') value.erase(0,1);
        if (edits.size() >= Program::kMaxBatchRecords)
            return Status::error(ErrorCode::kTooLarge,"an atomic edit carries at most " + std::to_string(Program::kMaxBatchRecords) + " records");
        edits.push_back({static_cast<Address>(address), kind, value});
    }
    if (edits.empty()) return Status::error(ErrorCode::kBadFormat,"edit batch carries no record");
    return editAnnotations(edits);
}
Status Session::undoEdit(bool redo) {
    Program::Checkpoint checkpoint;
    auto status=program_.checkpoint(&checkpoint);if(!status.ok())return status;
    const auto before=checkpoint.annotations();
    status = redo ? program_.redo() : program_.undo();
    if(!status.ok())return status;
    status=refreshAfterCommit(redo?"redo":"undo",before,nullptr);
    return status.ok()?status:rollbackEdit(checkpoint,status);
}
Status Session::refreshAfterCommit(const std::string& stage,const std::vector<ProgramAnnotation>& before,ElfImage* prepared) {
#ifdef MINT_HOST_TEST_SESSION_EDIT
    if(testing::sessionEditHooks().beforeRefresh && !testing::sessionEditHooks().beforeRefresh(stage))
        return Status::error(ErrorCode::kInternalError,"injected derived publication failure at "+stage);
#endif
    return updateAfterEdit(before,prepared);
}
std::string Session::nameAt(Address address) const {
    auto name = program_.get(address,"name");
    if (!name.empty()) return name;
    for(const auto& debug:debugInfo_.functions)if(debug.entry==address) {
        if(!debug.linkageName.empty())return debug.linkageName;
        if(!debug.name.empty())return debug.name;
    }
    const auto* function = analyzer_.functionAt(address);
    if (function && !function->name.empty()) return function->name;
    return image_.describeAddress(address);
}
std::string Session::displayNameAt(Address address) const { return demangleSymbol(nameAt(address)); }
std::string Session::calleeNameAt(Address address) const {
    ImportBinding import;
    if(!program_.get(address,"name").empty() || !image_.importBehind(address,&import))return nameAt(address);
    // Mach-O shows symbols with the underscore of the format, its own and those of the stubs.
    std::string name=image_.format()==ImageFormat::kMachO64?import.name:image_.importName(address);
    // This image can have a function of its own under that name.
    const auto* own=image_.findSymbol(name);
    return own && !own->undefined ? name+"_import" : name;
}
std::string Session::memoryBlocksText() const {
    std::string out="Format: "+std::string(image_.formatName())+" | "+architectureName(image_.arch())+" | revision "+std::to_string(program_.revision())+"\n";
    out+="Data byte order: "+std::string(image_.memory().byteOrder()==ByteOrder::kBig?"big-endian":"little-endian")+"\n";
    if(!image_.patchedMetadata().empty()) {
        out+="Patched bytes land in original-container metadata (not re-read):";
        for(const auto& region:image_.patchedMetadata())out+=' '+region;
        out+='\n';
        if(image_.patchedHeader())out+="Header patch: entry point, segment layout, section list and table counts are still the original file's\n";
    }
    out+=analysisStatusText();
    for(const auto& block:program_.memory().segments()) {
        out+=hex(block.start)+"\t"+block.name+" [0x"+hex(block.start)+", 0x"+hex(block.end())+") ";
        out+=(block.flags&kMemRead)?"r":"-";out+=(block.flags&kMemWrite)?"w":"-";out+=block.executable()?"x":"-";
        out+=" | file-backed "+std::to_string(block.data.size())+" / "+std::to_string(block.size)+" bytes\n";
    }
    return out;
}
std::string Session::provenanceText(Address address) const {
    const Function* fn=analyzer_.functionContaining(address);
    if(!fn)return "No discovered function contains this address.\n";
    std::string out="Function: "+displayNameAt(fn->entry)+" @ 0x"+hex(fn->entry)+"\nOrigin: "+functionOriginName(fn->origin)+"\n";
    out+="Entry evidence: "+std::string(entryEvidenceName(fn->entryEvidence))+" ("+
        (fn->entryEvidence==EntryEvidence::kProven
             ? "authoritative metadata or an exact call target"
             : fn->entryEvidence==EntryEvidence::kShared
             ? "these bytes are also interior code of another function"
             : fn->entryEvidence==EntryEvidence::kTailExit
             ? "no caller; a neighbour only falls off its end into this entry"
             : fn->entryEvidence==EntryEvidence::kLooksLikeData
             ? "unproved, and the body has no control transfer at all"
             : "heuristic root, not proved")+")\n";
    if(!fn->exitedTo.empty()) {
        out+="Falls off its end into:";
        for(Address exit:fn->exitedTo)out+=" 0x"+hex(exit);
        out+='\n';
    }
    const auto named=analyzer_.addressEvidence().find(fn->entry);
    const bool named_=named!=analyzer_.addressEvidence().end() && named->second.origin==fn->origin;
    const bool byAddress=named_ && fn->origin!=FunctionOrigin::kCallTarget;
    if(named_)out+=(byAddress?"Named by: 0x":"Called from: 0x")+hex(named->second.site)+(fn->origin==FunctionOrigin::kAddress
        ? " (an instruction that computes this address and hands it on)\n" : fn->origin==FunctionOrigin::kRelocation
        ? " (a word of the data that the loader corrects)\n" : " (code that only a computed goto leads to)\n");
    out+="Confidence: "+std::string(fn->origin==FunctionOrigin::kLinearSweep || byAddress?"heuristic":"metadata, direct reachability, or explicit user decision")+" (not a proof of semantics)\n";
    out+="Incomplete flow: "+std::string(fn->incomplete?"yes":"no")+"\nIndirect jumps: "+std::to_string(fn->indirectJumps)+"; recovered sites: "+std::to_string(fn->resolvedIndirectJumps.size())+"\nUndecodable sites: "+std::to_string(fn->undecodableSites)+"\n";
    if(const auto& decided=fn->cfg.decidedJumps();!decided.empty())
        out+="Jumps whose condition never changes: "+std::to_string(decided.size())+" ("+decidedJumpsText(decided,64)+"); their other way is not followed\n";
    const auto evidence=analyzer_.indirectFlowReports().find(fn->entry);
    if(evidence!=analyzer_.indirectFlowReports().end())for(const auto& site:evidence->second.sites) {
        out+="\n0x"+hex(site.address)+(site.call?" indirect call":" indirect branch")+": "+(site.complete?"closed static target set":site.importSlot!=kNoAddress?"import":site.pointerExit?"a call through a pointer that ends the function":"partial / unresolved")+"\n";
        for(const auto& target:site.targets)out+="  target 0x"+hex(target.address)+" ("+archName(target.decodeArch)+"; raw pointer 0x"+hex(target.rawPointer)+")\n";
        for(const auto& source:site.provenance)out+="  evidence: "+source+"\n";
        for(const auto& range:site.dependencies)out+="  dependency [0x"+hex(range.start)+", 0x"+hex(range.end)+")\n";
        if(!site.reason.empty())out+="  "+site.reason+'\n';
    }
    out+="Memory SSA/aliasing and indirect calls are not fully modeled; pseudo-C remains an analysis view.\n";
    return out;
}
Status Session::exportPatchedCopy(const std::string& path) const {
    if(isDexLike() || !loaded_)return Status::error(ErrorCode::kUnsupported,"patched export requires native input");
    // Build and sync a sibling temporary, then publish it atomically without
    // replacing an existing name. An interrupted export leaves the requested
    // name absent or complete and preserves the original input.
    if(::access(path.c_str(),F_OK)==0)return Status::error(ErrorCode::kIoError,"export destination must be a new writable file");
    std::string temporary=path+".tmp.XXXXXX";
    int fd=::mkstemp(temporary.data());
    if(fd<0)return Status::error(ErrorCode::kIoError,
        std::string("export transaction: create temporary file: ")+std::strerror(errno));
    ::fcntl(fd,F_SETFD,FD_CLOEXEC);
    const char* stage="write export";
    int failure=0;bool ok=true;
    auto abandon=[&]{ ::unlink(temporary.c_str());
        return Status::error(ErrorCode::kIoError,std::string("export transaction: ")+stage+": "+std::strerror(failure)); };
#ifdef MINT_HOST_TEST_PROJECT_IO
    const auto writeBytes=testing::projectIoHooks().write?testing::projectIoHooks().write: ::write;
    const auto syncFile=testing::projectIoHooks().sync?testing::projectIoHooks().sync: ::fsync;
    const auto publish=testing::projectIoHooks().publish?testing::projectIoHooks().publish:publishExport;
#else
    const auto writeBytes=::write;const auto syncFile=::fsync;const auto publish=publishExport;
#endif
    size_t written=0;
    while(written<file_.size()) {
        auto n=writeBytes(fd,file_.view().data()+written,std::min<size_t>(file_.size()-written,1024*1024));
        if(n<0 && errno==EINTR)continue;if(n<=0){failure=n==0?EIO:errno;ok=false;break;}written+=static_cast<size_t>(n);
    }
    for(const auto& entry:program_.annotations())if(ok && entry.kind=="patch") {
        std::vector<u8> bytes;u64 offset=0;
        ok=patchBytes(entry.value,&bytes).ok() && image_.fileOffsetAt(entry.address,bytes.size(),&offset);
        if(!ok){failure=EIO;stage="resolve patch";break;}
        size_t at=0;
        while(ok && at<bytes.size()) {
            auto n=::pwrite(fd,bytes.data()+at,bytes.size()-at,static_cast<off_t>(offset+at));
            if(n<0 && errno==EINTR)continue;if(n<=0){failure=n==0?EIO:errno;ok=false;break;}at+=static_cast<size_t>(n);
        }
        stage="write patch";
    }
    if(ok){stage="sync export";if(syncFile(fd)!=0){failure=errno;ok=false;}}
    if(::close(fd)!=0&&ok){failure=errno;stage="close export";ok=false;}
    if(ok){stage="publish export";if(publish(temporary.c_str(),path.c_str())!=0){failure=errno;ok=false;}}
    if(!ok)return abandon();
#ifdef MINT_HOST_TEST_PROJECT_IO
    const auto afterPublish=testing::projectIoHooks().afterPublish;
#else
    void (*const afterPublish)()=nullptr;
#endif
    // Link publication leaves the staging name behind. Android's rename consumes it.
#if !defined(__ANDROID__) || defined(MINT_HOST_TEST_PROJECT_IO)
    ::unlink(temporary.c_str());
#endif
    if(afterPublish)afterPublish();
    // Publication is the commit point. A directory sync failure cannot roll the
    // export back, so the entry is best effort exactly as in Program::save.
    const auto slash=path.find_last_of('/');
    const auto parent=slash==std::string::npos?".":slash==0?"/":path.substr(0,slash);
    const int directory=::open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(directory>=0){::fsync(directory);::close(directory);}
    return Status::success();
}
UserPrototype Session::effectivePrototype(UserPrototype prototype) const {
    prototype.byteOrder=image_.memory().byteOrder();
    if(prototype.valid() && prototype.callingConvention.empty())prototype.callingConvention=image_.defaultCallingConvention();
    return prototype;
}
UserPrototype Session::prototypeAt(Address address, bool* named) const {
    UserPrototype result;const auto user=program_.get(address,"prototype");
    auto effective=[&](UserPrototype candidate){if(named)*named=!candidate.callingConvention.empty();return effectivePrototype(std::move(candidate));};
    if(!user.empty()){parseUserPrototype(user,&result);return effective(result);}
    for(const auto& function:debugInfo_.functions)if(function.entry==address && !function.prototype.empty()) {
        const auto mode=architectureAt(address);
        UserPrototype candidate;AbiModel model;
        if(parseUserPrototype(function.prototype,&candidate).ok()) {candidate=effective(candidate);
            if(buildAbiModel(mode,candidate,&model,[this](const std::string& type,DataTypeLayout* layout){return program_.types().resolve(type,layout);}).ok())return candidate;}
    }
    if(signatures_.abi()!=SignatureAbi::kUnknown) {
        for(const auto& symbol:image_.symbols())if(!symbol.undefined && symbol.value==address){auto candidate=signatures_.prototypeFor(symbol.name);if(candidate.valid())return effective(candidate);}
    }
    // A stub, a thunk and a slot all stand for the import.
    if(const std::string import=image_.importName(address);!import.empty()) {
        if(signatures_.abi()!=SignatureAbi::kUnknown){auto candidate=signatures_.prototypeFor(import);if(candidate.valid())return effective(candidate);}
        if(const char* contract=noReturnImportPrototype(import,image_.format()==ImageFormat::kPe64)){parseUserPrototype(contract,&result);return effective(result);}
    }
    return result;
}
const UserPrototype& Session::declarationAt(Address address) const {
    const auto [known,added]=declarations_.try_emplace(address);
    if(added)known->second=prototypeAt(address);
    return known->second;
}
std::vector<Session::ListingRow> Session::dexListing(Address start, size_t limit) const {
    std::vector<ListingRow> rows;
    const u32 index = dexMethodIndex(start);
    if (index >= dex_.methods().size()) return rows;
    const std::vector<u16>& code = dex_.methods()[index].code;
    // An instruction can be found only by going through the ones in front of it.
    for (u32 unit = 0; unit < std::min<size_t>(code.size(), kDexMethodUnits) && rows.size() < limit;) {
        DexInstruction instruction;
        const bool known = dexInstructionAt(code, unit, &instruction);
        ListingRow row;
        row.address = dexCodeAddress(index, unit);
        row.size = (known ? instruction.units : 1) * 2;
        unit += row.size / 2;
        if (row.address + row.size <= start) continue;
        row.text = known ? dexInstructionText(instruction, index) : ".short 0x" + hex(code[unit - 1]);
        if (known && instruction.target >= 0 && instruction.target < static_cast<i64>(code.size())) row.target = dexCodeAddress(index, static_cast<u32>(instruction.target));
        if (!known) row.flow = FlowKind::kInvalid;
        else if (instruction.isGoto()) row.flow = FlowKind::kJump;
        else if (instruction.isTest()) row.flow = FlowKind::kCondJump;
        else if (instruction.isSwitch()) row.flow = FlowKind::kCondIndirectJump;
        else if (instruction.ends()) row.flow = instruction.isReturn() ? FlowKind::kReturn : FlowKind::kTrap;
        else if (instruction.kind == DexIndex::kMethod && instruction.index < dex_.methods().size()) {
            row.flow = FlowKind::kCall;
            row.comment = nameOfDexMethod(dexMethodAddress(instruction.index));
            if (!dex_.methods()[instruction.index].code.empty()) row.target = dexMethodAddress(instruction.index);  // Others are not in the file.
        } else if (instruction.kind == DexIndex::kString && instruction.index < dex_.strings().size()) row.comment = quotedText(dex_.strings()[instruction.index]);
        rows.push_back(std::move(row));
    }
    return rows;
}
std::string Session::nameOfDexMethod(Address address) const {
    const u32 index = dexMethodIndex(address);
    if (index >= dex_.methods().size() || address != dexMethodAddress(index)) return {};
    return dex_.methods()[index].classDescriptor + "->" + dex_.methods()[index].name;
}
std::vector<Session::ListingRow> Session::programListing(Address start, size_t limit) {
    std::vector<ListingRow> rows;
    if (!analyzed_) return rows;
    limit = std::min<size_t>(limit,4096);
    if (isDexLike()) return dexListing(start, limit);
    const auto& memory = image_.memory(); Address cursor = start;
    for (const auto& segment : memory.segments()) {
        if (cursor >= segment.end()) continue;
        cursor = std::max(cursor,segment.start);
        while (cursor < segment.end() && rows.size() < limit) {
            ListingRow row; row.address = cursor;
            const auto* insn = analyzer_.code().find(cursor);
            auto type = program_.get(cursor,"data");
            if (insn) {
                row.size = insn->size; row.flow = insn->flow; row.target = insn->target;
                DecodedInsn decoded; row.text = renderInstruction(cursor,&decoded) ? decoded.text() : "(bad)";
                row.comment = commentFor(*insn);
            } else {
                row.size = type.empty()?1:static_cast<u32>(dataSize(cursor,type,program_.types()));
                if(!row.size)row.size=1;
                row.size = static_cast<u32>(std::min<u64>(row.size,segment.end()-cursor));
                if (type == "cstring") {
                    std::string value;
                    if (memory.readCString(cursor,&value,4096)) {
                        row.size = static_cast<u32>(value.size()+1);
                        row.text = "cstring \"" + oneLine(value) + "\"";
                    } else row.text = "cstring (unterminated; byte shown)";
                }
                if (row.text.empty()) {
                    u64 value = 0; memory.readUnsigned(cursor,std::min<u32>(row.size,8),&value);
                    row.text = (type.empty() ? "db" : type) + " 0x" + hex(value);
                }
                DataTypeLayout layout;
                if (!type.empty() && program_.types().resolve(type,&layout).ok() && layout.kind==DataTypeKind::kPointer && layout.size==image_.pointerSize()) {
                    Address target;
                    if (image_.resolvePointer(cursor,&target)) { row.target = target; row.comment = nameAt(target); }
                }
            }
            const auto label = program_.get(cursor,"name");
            if (!label.empty()) row.text = label + ":  " + row.text;
            const auto comment = program_.get(cursor,"comment");
            if (!comment.empty()) row.comment += (row.comment.empty() ? "" : " | ") + comment;
            const auto bookmark = program_.get(cursor,"bookmark");
            if (!bookmark.empty()) row.comment += " [bookmark: " + bookmark + "]";
            const auto source=sourceLocationText(cursor);
            if(!source.empty())row.comment+=std::string(row.comment.empty()?"":" | ")+"DWARF "+source;
            u8 bytes[24]{}; const size_t count = std::min<size_t>(row.size,sizeof(bytes));
            if (memory.read(cursor,bytes,count)) {
                std::string prefix; char byte[4];
                for (size_t i=0;i<count;++i) { std::snprintf(byte,sizeof(byte),"%02x ",bytes[i]); prefix += byte; }
                row.text = prefix + "  " + row.text;
            }
            rows.push_back(std::move(row)); cursor += rows.back().size;
        }
        if (rows.size() == limit) break;
    }
    return rows;
}
Program::ReferenceGroup Session::globalReferences() const {
    Program::ReferenceGroup group;
    for (const auto& reloc : image_.relocations()) {
        Address target; if (image_.resolvePointer(reloc.offset,&target) && image_.memory().isMapped(target))
            group.references.push_back({reloc.offset,target,"relocation"});
    }
    for(const auto& entry:program_.annotations())if(entry.kind=="data") {
        DataTypeLayout layout;if(!program_.types().resolve(entry.value,&layout).ok() || layout.kind!=DataTypeKind::kPointer || layout.size!=image_.pointerSize())continue;
        Address target;if(image_.resolvePointer(entry.address,&target))group.references.push_back({entry.address,target,"user pointer"});
    }
    return group;
}
Program::ReferenceGroup Session::functionReferences(const Function& function) {
    Program::ReferenceGroup group;group.owner=function.entry;
    const auto indirect=analyzer_.indirectFlowReports().find(function.entry);
    if(indirect!=analyzer_.indirectFlowReports().end())for(const auto& site:indirect->second.sites) {
        for(const auto& dependency:site.dependencies)group.dependencies.push_back({dependency.start,dependency.end});
        if(site.importSlot!=kNoAddress)group.references.push_back({site.address,site.importSlot,site.call?"import call":"import branch"});
        for(const auto& target:site.targets)group.references.push_back({site.address,target.address,
            std::string(site.call?"indirect call":"indirect branch")+(site.complete?" (closed static set)":" (candidate)")});
    }
    for(auto address:function.instructions)if(const auto* insn=analyzer_.code().find(address)) {
        group.dependencies.push_back({address,address+insn->size});
        if(insn->hasKnownTarget())group.references.push_back({address,image_.canonicalAddress(insn->target),insn->flow==FlowKind::kCall?"call":insn->neverTaken()?"branch (never taken)":"branch"});
    }
    if(!lifter_.ready() || lifter_.arch()!=function.decodeArch) {
        if(!lifter_.open(function.decodeArch).ok()){group.conservative=true;return group;}
    }
    IrFunction ir;if(!lifter_.liftFunction(function,image_.memory(),&ir).ok()){group.conservative=true;return group;}
    for(const auto& insn:ir.insns)for(const auto& operand:{insn.a,insn.b,insn.c})
        if(operand.isConstant() && operand.size>=4 && operand.offset && image_.memory().isMapped(operand.offset))
            group.references.push_back({insn.address,operand.offset,"address candidate"});
    if(ir.insns.size()>100000){group.conservative=true;return group;}
    normalizeRegisterAccesses(&ir);SsaFunction ssa;
    if(buildSsa(ir,&ssa).ok())collectSsaReferences(ssa,image_,&group);
    else group.conservative=true;
    return group;
}
void Session::buildReferences() {
    if(program_.referencesReady() || !analyzed_ || isDexLike())return;
    std::vector<Program::ReferenceGroup> groups;groups.push_back(globalReferences());
    for(const auto& function:analyzer_.functions()) {
        if(cancel_.load())return;
        groups.push_back(functionReferences(function));
    }
    referenceGroupsUpdated_=analyzer_.functions().size();
    program_.setReferenceGroups(std::move(groups));
    saveAnalysisCache();
}
void Session::refreshReferences(const std::vector<CodeAnalyzer::AddressRange>& dirty) {
    if(program_.referenceGroups().empty())return;
    auto groups=program_.referenceGroups();referenceGroupsUpdated_=0;
    for(auto& group:groups) {
        if(cancel_.load()){program_.invalidateReferences();return;}
        if(group.owner==kNoAddress){group=globalReferences();continue;}
        bool affected=group.conservative;
        for(const auto& dependency:group.dependencies)for(const auto& range:dirty)
            if(dependency.start<range.end && range.start<dependency.end)affected=true;
        if(affected) {
            const auto* function=analyzer_.functionAt(group.owner);
            if(!function){program_.invalidateReferences();return;}
            group=functionReferences(*function);++referenceGroupsUpdated_;
        }
    }
    program_.setReferenceGroups(std::move(groups));
}
std::string Session::referencesText(Address address) {
    buildReferences(); std::string out;
    for (const auto& r:program_.referencesAt(address)) {
        out += hex(r.from) + "\t" + r.kind + " -> 0x" + hex(r.to) + " " + nameAt(r.to) + "\n";
    }
    return out.empty() ? "No indexed references at this address. Indirect/computed references may be unresolved.\n" : out;
}
std::string Session::searchText(const std::string& query, size_t limit, const cancellation::Probe& stop) {
    if (!analyzed_ || isDexLike() || query.empty() || limit == 0) return {};
    if (query.size() > 1024) return "Search query exceeds 1024 bytes\n";
    auto stopped = [&] { return stop && stop(); };
    if (stopped()) return {};
    limit = std::min<size_t>(limit, 500);
    std::string out;
    size_t count = 0;
    auto hit = [&](Address address, const std::string& text) {
        if (count >= limit) return;
        // Keep the JNI result bounded and do not split a UTF-8 character.
        size_t end = std::min<size_t>(text.size(), 1024);
        while (end < text.size() && end && (text[end] & 0xc0) == 0x80) --end;
        out += hex(address) + "\t" + oneLine(text.substr(0, end)) + (end < text.size() ? "...\n" : "\n");
        ++count;
    };
    const auto needle = lower(query);
    if (needle.rfind("0x", 0) == 0 && needle.size() > 2 &&
            needle.find_first_not_of("0123456789abcdef", 2) == std::string::npos) {
        if (needle.size() > 18) return "Address exceeds 64 bits\n";
        const Address address = std::strtoull(needle.c_str() + 2, nullptr, 16);
        if (image_.memory().isMapped(address)) hit(address, "address " + nameAt(address));
    }
    if (needle.rfind("bytes:", 0) == 0) {
        std::istringstream input(query.substr(6));
        std::string token;
        std::vector<u8> pattern;
        while (input >> token) {
            if (token.size() != 2 || token.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
                return "Byte pattern: bytes: 7f 45 4c 46\n";
            pattern.push_back(static_cast<u8>(std::stoul(token, nullptr, 16)));
            if (pattern.size() > 256) return "Byte pattern exceeds 256 bytes\n";
        }
        if (pattern.empty()) return "Byte pattern: bytes: 7f 45 4c 46\n";
        for (const auto& segment : image_.memory().segments()) {
            for (size_t i = 0; i + pattern.size() <= segment.data.size() && count < limit; ++i) {
                if ((i & 4095) == 0 && stopped()) return {};
                if (std::equal(pattern.begin(), pattern.end(), segment.data.data() + i))
                    hit(segment.start + i, "byte pattern");
            }
            if (count == limit) break;
        }
        return out;
    }
    for (const auto& function : analyzer_.functions()) {
        if (count == limit) return out;
        if (stopped()) return {};
        const auto name = displayNameAt(function.entry);
        if (lower(name).find(needle) != std::string::npos || lower(nameAt(function.entry)).find(needle) != std::string::npos)
            hit(function.entry, "function " + name);
    }
    for (const auto& symbol : image_.symbols()) {
        if (count == limit) return out;
        if (stopped()) return {};
        if (symbol.undefined) continue;
        const auto name = demangleSymbol(symbol.name);
        if (lower(symbol.name).find(needle) != std::string::npos || lower(name).find(needle) != std::string::npos)
            hit(symbol.value, "symbol " + name);
    }
    for (const auto& entry : program_.annotations()) {
        if (count == limit) return out;
        if (stopped()) return {};
        if (lower(entry.value).find(needle) != std::string::npos)
            hit(entry.address, entry.kind + ": " + entry.value);
    }
    // Stream a single printable run without allocating a second copy. Bound work
    // even on very long strings with many overlapping near-matches.
    std::vector<size_t> prefix(needle.size());
    for (size_t i = 1, matched = 0; i < needle.size(); ++i) {
        while (matched && needle[i] != needle[matched]) matched = prefix[matched - 1];
        if (needle[i] == needle[matched]) ++matched;
        prefix[i] = matched;
    }
    for (const auto& segment : image_.memory().segments()) {
        const auto* data = segment.data.data();
        for (size_t i = 0; i < segment.data.size() && count < limit; ) {
            if ((i & 4095) == 0 && stopped()) return {};
            const size_t start = i;
            size_t matched = 0;
            while (i < segment.data.size() && data[i] >= 32 && data[i] <= 126) {
                if ((i & 4095) == 0 && stopped()) return {};
                if (matched < needle.size()) {
                    const char c = static_cast<char>(std::tolower(data[i]));
                    while (matched && c != needle[matched]) matched = prefix[matched - 1];
                    if (c == needle[matched]) ++matched;
                }
                ++i;
            }
            if (i - start >= 4 && matched == needle.size())
                hit(segment.start + start, "string " + std::string(reinterpret_cast<const char*>(data + start),
                                                                      std::min<size_t>(i - start, 512)));
            if (i < segment.data.size()) ++i;
        }
        if (count == limit) break;
    }
    return out;
}
} // namespace mint
