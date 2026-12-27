#include "mint/session.h"
#include "mint/db/analysis_cache.h"
#include "mint_analysis_engine_id.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <map>
#include <sstream>
#include <set>
#include <tuple>
#include <unistd.h>

namespace mint {
namespace {
size_t patchSize(const std::string& text) {
    std::istringstream input(text); std::string token; size_t size=0;
    while(input>>token) ++size;
    return size;
}
constexpr size_t artifactIndex(invalidation::Artifact artifact) { return static_cast<size_t>(artifact); }
}

CodeAnalyzer::Options Session::analysisOptions() {
    CodeAnalyzer::Options options;
    options.cancel=&cancel_;
    options.progress=&progress_;
    options.followCalls=analysisOption("follow-calls");
    options.linearSweepFallback=analysisOption("linear-sweep");
    for(const auto& function:debugInfo_.functions)
        if(!function.declaration && function.entry!=kNoAddress && image_.memory().isExecutable(function.entry))
            options.debugFunctionEntries.push_back(function.entry);
    for(const auto& entry:program_.annotations()) {
        if(entry.kind=="function" && entry.value=="code") options.userFunctionEntries.push_back(entry.address);
        if(entry.kind=="data") {
            const auto size=dataSize(entry.address,entry.value,program_.types());
            if(size) options.excludedRanges.push_back({entry.address,entry.address+size});
        }
    }
    return options;
}

bool Session::analysisOption(const std::string& name) const {
    const auto found=analysisOverrides_.find(name);
    if(found!=analysisOverrides_.end()) return found->second;
    if(name=="follow-calls") return true;
    if(name=="linear-sweep") return true;
    return false;
}

Status Session::setAnalysisOption(const std::string& name, bool enabled) {
    if(name!="follow-calls" && name!="linear-sweep")
        return Status::error(ErrorCode::kUnsupported,"unknown analysis option: "+name);
    const auto found=analysisOverrides_.find(name);
    if(found!=analysisOverrides_.end() && found->second==enabled) return Status::success();
    if(!loaded_) return Status::error(ErrorCode::kInternalError,"session has no open file");
    analysisOverrides_[name]=enabled;
    // Options are not overlay state, so there is no file commit to roll back to;
    // the transaction here is only the derived half.
    invalidateArtifacts("option");
    // An option can drop (or add) discovered functions, and a kept reference group
    // of a function discovery no longer reaches is a stale candidate that no later
    // incremental refresh dirties. The index is rebuilt from the new analysis
    // instead of being retained.
    program_.invalidateReferences();
    if(artifactStale(invalidation::Artifact::kPseudoC) || artifactStale(invalidation::Artifact::kSummaries))
        programReport_={};
    if(artifactStale(invalidation::Artifact::kSummaries) || artifactStale(invalidation::Artifact::kTypeBindings)) {
        prototypeEvidence_={};prototypeEvidenceBuilt_=false;
    }
    analyzed_=false;cancel_.store(false);
    const bool previous=allowCacheRestore_;allowCacheRestore_=false;
    const auto status=analyze();
    allowCacheRestore_=previous;
    if(status.ok()) analysisReason_="analysis option "+name+" changed; full discovery";
    return status;
}

void Session::invalidateArtifacts(const std::string& kind, Address address, size_t patchLength) {
    auto edit=invalidation::classify(kind);
    std::vector<Address> functions;
    if(address!=kNoAddress) {
        if(const auto* containing=analyzer_.functionContaining(address)) functions.push_back(containing->entry);
        if(const auto* at=analyzer_.functionAt(address)) functions.push_back(at->entry);
        // Include every owner of a shared tail and every function overlapped by
        // a patch, including edits that begin in the middle of an instruction.
        for(const auto& candidate:analyzer_.functions()) {
            if(address<candidate.highAddress &&
               (candidate.lowAddress<=address || candidate.lowAddress-address<patchLength))
                functions.push_back(candidate.entry);
        }
        std::sort(functions.begin(),functions.end());
        functions.erase(std::unique(functions.begin(),functions.end()),functions.end());
    }
    if(edit==invalidation::EditClass::kCodePatch && address!=kNoAddress) {
        // Data between instructions may feed recovered jump tables anywhere in
        // the program, including when the same patch also changes code.
        const auto& code=analyzer_.code();
        const Address end=address+patchLength;
        Address covered=address;
        while(code.finalized() && covered<end) {
            const auto* instruction=code.covering(covered);
            if(!instruction || instruction->next()<=covered) break;
            covered=instruction->next();
        }
        if(functions.empty() || covered<end) edit=invalidation::EditClass::kTablePatch;
    }
    const auto evictOwned=[&functions](auto& cache) {
        for(auto it=cache.begin();it!=cache.end();) {
            if(std::binary_search(functions.begin(),functions.end(),it->first.second)) it=cache.erase(it);
            else ++it;
        }
    };
    for(size_t i=0;i<invalidation::kArtifactCount;++i) {
        const auto artifact=static_cast<invalidation::Artifact>(i);
        const auto extent=invalidation::extentOf(edit,artifact);
        if(extent==invalidation::Extent::kNone) continue;
        // These are found again when a text needs them, so nothing old is ever left.
        if(artifact==invalidation::Artifact::kCalleeFacts) {dropDerivedBodies();continue;}
        artifactStale_[i]=true;
        artifactCause_[i]=invalidation::row(edit).name;
        artifactStaleAt_[i]=program_.revision();
        if(extent==invalidation::Extent::kProgram || functions.empty()) {
            ++artifactEpoch_[i];
            artifactStaleFunctions_[i].clear();
            continue;
        }
        // A rebuild clears the stale flag for the owner, so every cached
        // address for that owner must independently miss on its next read.
        if(artifact==invalidation::Artifact::kIr) evictOwned(renderedIr_);
        if(artifact==invalidation::Artifact::kPseudoC) evictOwned(renderedReports_);
        if(artifact==invalidation::Artifact::kCfg) evictOwned(renderedCfg_);
        auto& stale=artifactStaleFunctions_[i];
        for(const Address function:functions)
            if(std::find(stale.begin(),stale.end(),function)==stale.end()) stale.push_back(function);
    }
}

void Session::markArtifactCurrent(invalidation::Artifact artifact, Address function) {
    const auto i=artifactIndex(artifact);
    auto& stale=artifactStaleFunctions_[i];
    if(function==kNoAddress) stale.clear();
    else {
        stale.erase(std::remove(stale.begin(),stale.end(),function),stale.end());
        // One function read does not clear the artifact for the others.
        if(!stale.empty()) return;
    }
    artifactStale_[i]=false;
    artifactBuiltAt_[i]=program_.revision();
}

void Session::invalidateAllArtifacts(const std::string& cause) {
    for(size_t i=0;i<invalidation::kArtifactCount;++i) {
        artifactStaleFunctions_[i].clear();
        ++artifactEpoch_[i];
        artifactStale_[i]=true;
        artifactCause_[i]=cause;
        artifactStaleAt_[i]=program_.revision();
    }
    renderedIr_.clear();renderedCfg_.clear();renderedReports_.clear();dropDerivedBodies();
    markArtifactCurrent(invalidation::Artifact::kCalleeFacts);
}

void Session::markAnalysisArtifactsCurrent() {
    markArtifactCurrent(invalidation::Artifact::kDiscovery);
    // SSA has no session-level cache; it is rebuilt from the analysis on demand,
    // so a finished run makes it current together with discovery.
    markArtifactCurrent(invalidation::Artifact::kSsa);
    markArtifactCurrent(invalidation::Artifact::kReferences);
    markArtifactCurrent(invalidation::Artifact::kSummaries);
    markArtifactCurrent(invalidation::Artifact::kTypeBindings);
    markArtifactCurrent(invalidation::Artifact::kCaseTables);
}

Session::ArtifactState Session::artifactState(invalidation::Artifact artifact) const {
    const auto i=artifactIndex(artifact);
    ArtifactState state;
    state.current=!artifactStale_[i];
    state.builtRevision=artifactBuiltAt_[i];
    state.staleRevision=artifactStaleAt_[i];
    state.cause=artifactCause_[i];
    return state;
}

std::string Session::derivedStatusText() const {
    std::ostringstream out;
    out<<"revision="<<program_.revision();
    if(invalidation::disabled()) out<<" invalidation=disabled";
    out<<'\n';
    out<<"renders ir="<<artifactBuilds(invalidation::Artifact::kIr)
       <<" pseudo-c="<<artifactBuilds(invalidation::Artifact::kPseudoC)
       <<" cfg="<<artifactBuilds(invalidation::Artifact::kCfg)<<'\n';
    const auto effects=memoryBodies_.known?memoryBodies_.known->effectStatistics():CalleeCache::Statistics{};
    const auto types=memoryBodies_.known?memoryBodies_.known->typeStatistics():CalleeCache::Statistics{};
    out<<"callees bodies="<<memoryBodies_.functions.size()<<" signatures="<<signatureFacts_.size()<<" effects="<<effects.solved<<'+'<<effects.reused
       <<" types="<<types.solved<<'+'<<types.reused<<'\n';
    for(size_t i=0;i<invalidation::kArtifactCount;++i) {
        const auto artifact=static_cast<invalidation::Artifact>(i);
        const auto state=artifactState(artifact);
        out<<invalidation::artifactName(artifact)<<' ';
        if(state.current) out<<"current built@"<<state.builtRevision<<"\n";
        else out<<"STALE by "<<state.cause<<" at revision "<<state.staleRevision
               <<" built@"<<state.builtRevision<<"\n";
    }
    out<<"table:\n"<<invalidation::tableText();
    return out.str();
}

std::string Session::analysisDependencyKey() const {
    // Version the engine/loader contract independently of the user overlay.
    // These hashes guard accidental staleness; they do not authenticate files.
    u64 model=14695981039346656037ull;
    auto byte=[&](u8 value){model^=value;model*=1099511628211ull;};
    auto number=[&](u64 value){for(unsigned i=0;i<8;++i)byte(static_cast<u8>(value>>(i*8)));};
    auto string=[&](const std::string& value){number(value.size());for(unsigned char c:value)byte(c);};
    string(externalDebugDigest_);
    for(const auto& entry:program_.annotations()) if(invalidation::invalidatesReferences(entry.kind)) {
        number(entry.address);string(entry.kind);string(entry.value);
    }
    for(const auto& block:image_.memory().segments()) {
        number(block.start);number(block.size);number(block.flags);number(block.data.size());string(block.name);
    }
    const CodeAnalyzer::Options defaults;
    // The effective values, not the defaults: an option the session overrides has
    // to change the key or a cache written under the other value would restore.
    number(analysisOption("follow-calls"));number(analysisOption("linear-sweep"));
    number(defaults.maxInstructions);number(defaults.maxFunctions);
    std::ostringstream key;
    key<<"mint-native-analysis-1|"<<MINT_ANALYSIS_ENGINE_ID<<"|"<<program_.get(0,"source")<<"|"<<std::hex<<model;
    return key.str();
}

bool Session::restoreAnalysisCache(const CodeAnalyzer::Options& options) {
    if(analysisCachePath_.empty() || !allowCacheRestore_) return false;
    if(static_cast<u8>(image_.arch())>=static_cast<u8>(Arch::kPluginFirst))return false;
    CachedAnalysis cached;
    auto status=AnalysisCache::load(analysisCachePath_,analysisDependencyKey(),&cached);
    if(!status.ok()) {analysisCacheDiagnostic_="cache not used: "+status.toString();return false;}
    // References are derived, never authoritative user state. Reject impossible
    // source addresses before adopting any part of a cached snapshot.
    for(const auto& reference:cached.references) {
        if(!image_.memory().isMapped(reference.from) || reference.kind.empty()) {
            analysisCacheDiagnostic_="cache not used: invalid reference source";return false;
        }
    }
    status=analyzer_.restore(image_,options,cached.analysis);
    if(!status.ok()) {analysisCacheDiagnostic_="cache not used: "+status.toString();return false;}
    // A group must belong to this snapshot and every retained dependency must
    // remain mapped. A bad dependency cache is a miss, not trusted user state.
    std::set<Address> owners;std::vector<Program::Reference> flattened;
    for(const auto& group:cached.referenceGroups) {
        if(group.owner!=kNoAddress && !analyzer_.functionAt(group.owner))return false;
        owners.insert(group.owner);
        for(const auto& range:group.dependencies) {
            const auto* segment=image_.memory().segmentAt(range.start);
            if(!segment || range.end>segment->end())return false;
        }
        for(const auto& reference:group.references)if(!image_.memory().isMapped(reference.from))return false;
        flattened.insert(flattened.end(),group.references.begin(),group.references.end());
    }
    if(cached.referencesReady && !cached.referenceGroups.empty()) {
        if(!owners.count(kNoAddress))return false;
        for(const auto& function:analyzer_.functions())if(!owners.count(function.entry))return false;
        auto key=[](const auto& reference){return std::tie(reference.from,reference.to,reference.kind);};
        std::sort(flattened.begin(),flattened.end(),[&](const auto& a,const auto& b){return key(a)<key(b);});
        flattened.erase(std::unique(flattened.begin(),flattened.end(),[&](const auto& a,const auto& b){return key(a)==key(b);}),flattened.end());
        if(flattened.size()!=cached.references.size())return false;
        for(size_t i=0;i<flattened.size();++i)if(key(flattened[i])!=key(cached.references[i]))return false;
    }
    if(cached.referencesReady && !cached.referenceGroups.empty())program_.setReferenceGroups(std::move(cached.referenceGroups));
    else if(cached.referencesReady) program_.setReferences(std::move(cached.references));
    else program_.invalidateReferences();
    analysisMode_="restored";analysisFunctionsUpdated_=0;
    analysisReason_="validated source/model/version snapshot";
    analysisCacheDiagnostic_.clear();
    progress_.store(100,std::memory_order_relaxed);
    return true;
}

void Session::saveAnalysisCache() {
    if(analysisCachePath_.empty() || !analyzed_ || isDexLike() || cancel_.load()) return;
    if(static_cast<u8>(image_.arch())>=static_cast<u8>(Arch::kPluginFirst))return;
    if (analyzer_.discardedSwitchProposals()) {
        // Replay re-proves switch candidates. A conservative fallback that
        // discarded provisional edges is not a useful replay snapshot.
        return;
    }
    CachedAnalysis cached;
    cached.analysis=analyzer_.snapshot();
    cached.referencesReady=program_.referencesReady();
    if(cached.referencesReady) {cached.references=program_.references();cached.referenceGroups=program_.referenceGroups();}
    const auto status=AnalysisCache::save(analysisCachePath_,analysisDependencyKey(),cached);
    if(!status.ok()) analysisCacheDiagnostic_="derived cache could not be saved: "+status.toString();
}

Status Session::discardDerivedCache() {
    if(analysisCachePath_.empty() || isDexLike())
        return Status::error(ErrorCode::kUnsupported,"derived cache discard requires a native Program with a project");
    // Only derived state: the overlay, its revision and the analysis in memory
    // stay valid for this revision. The file is the dependency of the next open,
    // and its absence is what makes that open a full analysis.
    if(::unlink(analysisCachePath_.c_str())!=0 && errno!=ENOENT)
        return Status::error(ErrorCode::kIoError,
            std::string("derived cache discard: ")+std::strerror(errno));
    analysisCacheDiagnostic_="derived cache discarded; the next analysis is a full one";
    return Status::success();
}

std::string Session::analysisStatusText() const {
    std::string out="mode="+analysisMode_+" functions="+std::to_string(analysisFunctionsUpdated_)+" reason="+analysisReason_+"\n";
    out+="Derived references: "+std::string(program_.referencesReady()?"ready":"lazy / not built")+"; groups updated="+std::to_string(referenceGroupsUpdated_)+"\n";
    if(!analysisCacheDiagnostic_.empty()) out+=analysisCacheDiagnostic_+"\n";
    if (analyzed_ && !analysisCachePath_.empty() && analyzer_.discardedSwitchProposals()) {
        out += "derived cache not written: switch case discovery remained incomplete\n";
    }
    return out;
}

Status Session::updateAfterEdit(const std::vector<ProgramAnnotation>& before,ElfImage* prepared) {
    using Key=std::pair<Address,std::string>;
    std::map<Key,std::pair<std::string,std::string>> changes;
    for(const auto& entry:before) changes[{entry.address,entry.kind}].first=entry.value;
    for(const auto& entry:program_.annotations()) changes[{entry.address,entry.kind}].second=entry.value;
    bool structural=false,onlyPatches=true,changed=false;
    std::string cause;
    std::vector<CodeAnalyzer::AddressRange> dirty;
    for(const auto& change:changes) {
        if(change.second.first==change.second.second) continue;
        changed=true;
        const auto& kind=change.first.second;
        const auto edit=invalidation::classify(kind);
        if(cause.empty()) cause=invalidation::row(edit).name;
        if(invalidation::invalidatesDiscovery(kind)) structural=true;
        if(!invalidation::retainsReferenceGroups(kind)) onlyPatches=false;
        const auto size=edit==invalidation::EditClass::kCodePatch
            ?std::max(patchSize(change.second.first),patchSize(change.second.second)):0;
        if(size) dirty.push_back({change.first.first,change.first.first+size});
        invalidateArtifacts(kind,change.first.first,size);
    }
    if(!changed) return Status::success();
    signatures_=SignatureLibrary{};const auto signatureText=program_.get(0,"signature-library");
    if(!signatureText.empty()){const auto status=signatures_.deserialize(signatureText);if(!status.ok())return status;}
    // The two whole-program reports and the prototype evidence are exactly the
    // artifacts the table names; an edit whose row does not reach them keeps them.
    if(artifactStale(invalidation::Artifact::kPseudoC) || artifactStale(invalidation::Artifact::kSummaries))
        programReport_={};
    if(artifactStale(invalidation::Artifact::kSummaries) || artifactStale(invalidation::Artifact::kTypeBindings)) {
        prototypeEvidence_={};prototypeEvidenceBuilt_=false;
    }
    if(!structural) {
        analysisMode_="metadata";analysisFunctionsUpdated_=0;
        analysisReason_=cause+" edited; discovery and references preserved by the invalidation table";
        return Status::success();
    }
    const auto discoveryCause=artifactCause_[artifactIndex(invalidation::Artifact::kDiscovery)];
    const bool hadAnalysis=analyzed_;
    ElfImage trial;
    if(!prepared) {
        auto status=prepareUserImage(program_.annotations(),program_.types(),&trial);
        if(!status.ok()) return status;
        prepared=&trial;
    }
    image_=std::move(*prepared);program_.bindMemory(image_.memory());
    program_.invalidateReferences(onlyPatches);analyzed_=false;cancel_.store(false);
    analysisCacheDiagnostic_.clear();
    if(hadAnalysis && onlyPatches && !dirty.empty()) {
        CodeAnalyzer::IncrementalResult result;
        const auto status=analyzer_.reanalyzeChanged(image_,analysisOptions(),dirty,&result);
        if(!status.ok()) return status;
        analyzed_=true;analysisMode_=result.used?"incremental":"full";
        analysisFunctionsUpdated_=result.functionsReanalyzed;analysisReason_=result.reason;
        if(result.used) refreshReferences(dirty);
        else {
            // Full discovery can change functions outside the dirty ranges.
            invalidateAllArtifacts(discoveryCause);
            program_.invalidateReferences();
        }
        detectorFindings_.clear();
        if(image_.format()==ImageFormat::kElf64) detectorFindings_=runDetectors(image_);
        markAnalysisArtifactsCurrent();
        saveAnalysisCache();
        return Status::success();
    }
    invalidateAllArtifacts(discoveryCause);
    const bool previous=allowCacheRestore_;allowCacheRestore_=false;
    auto status=analyze();allowCacheRestore_=previous;
    if(status.ok()) {
        analysisReason_=cause+" changed the code, boundaries or type model; full discovery";
    }
    return status;
}
Status Session::rollbackEdit(const Program::Checkpoint& checkpoint,Status cause) {
    // The overlay is restored first and on disk, so even a crash during recovery
    // leaves the previous valid revision rather than the half-published one.
    const auto restored=program_.restore(checkpoint);
    // Everything the failed revision may have written into derived state goes.
    programReport_={};prototypeEvidence_={};prototypeEvidenceBuilt_=false;
    if(!restored.ok()) {
        // The overlay could not be written back, so the abandoned annotation
        // stays in memory but its derived revision does not. Reporting the
        // session unanalyzed is the only way to keep stale functions,
        // references or pseudo-C from being read as current.
        analyzed_=false;analysisPhase_.store(AnalysisPhase::kIdle);
        invalidateAllArtifacts("rollback");
        analysisMode_="unavailable";
        analysisReason_="edit failed and the previous revision could not be restored: "+restored.toString();
        return Status::error(ErrorCode::kInternalError,
            cause.message()+"; previous revision not restored: "+restored.message());
    }
    // applyUserModel rebuilds the image and the signature library from the
    // restored overlay, which is exactly the pair editAnnotation prepared for
    // the failed revision.
    auto recovery=applyUserModel();
    analysisCacheDiagnostic_.clear();
    if(recovery.ok() && !analyzed_) {
        // The failed revision had already invalidated the analysis (or replaced
        // the image). Recompute the previous one from scratch: a restored
        // overlay next to the analyzer state of the failed revision is the
        // mixture this transaction exists to prevent. The cache is not restored
        // because it may have been written for the abandoned revision.
        const bool previous=allowCacheRestore_;allowCacheRestore_=false;
        cancel_.store(false);
        recovery=analyze();
        allowCacheRestore_=previous;
    }
    if(recovery.ok()) {
        analysisReason_+="; previous revision restored after a failed edit";
        return Status::error(cause.code(),cause.message()+"; edit rolled back, previous revision preserved");
    }
    analyzed_=false;analysisPhase_.store(AnalysisPhase::kIdle);
    invalidateAllArtifacts("rollback");
    analysisMode_="unavailable";
    analysisReason_="previous revision restored but analysis failed: "+recovery.toString();
    return Status::error(ErrorCode::kInternalError,
        cause.message()+"; edit rolled back and previous revision restored, but analysis failed: "+recovery.toString());
}
} // namespace mint
