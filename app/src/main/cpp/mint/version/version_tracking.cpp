#include "mint/version/version_tracking.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

#include "mint/session.h"

namespace mint {
namespace {
constexpr size_t kMaxPairs=20000,kMaxTransfers=100000,kMaxFile=16*1024*1024;
constexpr u8 kMagic[8]={'M','I','N','T','V','T','0','1'};
Status bad(const std::string& message){return Status::error(ErrorCode::kBadFormat,"version tracking: "+message);}
Status io(const std::string& message){return Status::error(ErrorCode::kIoError,"version tracking: "+message+": "+std::strerror(errno));}
std::string hex(Address value){char text[32];std::snprintf(text,sizeof(text),"0x%llx",static_cast<unsigned long long>(value));return text;}
bool digestText(const std::string& value){if(value.size()!=64)return false;for(char c:value)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;return true;}
bool identityText(const std::string& value){return value.size()==79&&value.compare(0,15,"mint-version-1:")==0&&digestText(value.substr(15));}
// Classes with a transfer contract. Everything else stays out until it has its
// own proof, which is why the list is explicit rather than "not structural".
bool transferable(const std::string& kind){return kind=="name"||kind=="comment"||kind=="bookmark"||kind=="prototype"||kind=="patch"||kind=="type-library";}
size_t valueLimit(const std::string& kind){return kind=="type-library"?1024*1024:4096;}
u32 checksum(const u8* bytes,size_t size){u32 crc=0xffffffffu;for(size_t i=0;i<size;++i){crc^=bytes[i];for(unsigned bit=0;bit<8;++bit)crc=(crc>>1)^((crc&1)?0xedb88320u:0);}return crc^0xffffffffu;}
void integer(std::vector<u8>* data,u64 value,unsigned width){for(unsigned i=0;i<width;++i)data->push_back(static_cast<u8>(value>>(i*8)));}
void string(std::vector<u8>* data,const std::string& value){integer(data,value.size(),4);data->insert(data->end(),value.begin(),value.end());}
struct Reader{
    const std::vector<u8>& bytes;size_t pos=0;
    bool integer(unsigned width,u64* out){if(width>8||pos>bytes.size()||width>bytes.size()-pos)return false;u64 value=0;for(unsigned i=0;i<width;++i)value|=u64(bytes[pos++])<<(i*8);*out=value;return true;}
    bool string(std::string* out,size_t limit){u64 size=0;if(!integer(4,&size)||size>limit||size>bytes.size()-pos)return false;std::string value(reinterpret_cast<const char*>(bytes.data()+pos),static_cast<size_t>(size));pos+=static_cast<size_t>(size);if(value.find('\0')!=std::string::npos)return false;*out=std::move(value);return true;}
};
Status identities(const Session& source,const Session& target,const std::string& sourceId,const std::string& targetId){
    std::string actual;Status status=binaryIdentity(source,&actual);if(!status.ok())return status;if(actual!=sourceId)return bad("source binary/configuration/analysis changed");
    status=binaryIdentity(target,&actual);if(!status.ok())return status;if(actual!=targetId)return bad("target binary/configuration/analysis changed");return Status::success();
}
Status portable(const TrackingState& state){
    if(!identityText(state.sourceIdentity)||!identityText(state.targetIdentity)||state.confirmed.empty()||state.confirmed.size()>kMaxPairs)return bad("invalid identity or confirmed-pair count");
    std::set<Address> sources,targets;
    for(const auto& pair:state.confirmed){
        if(pair.source==kNoAddress||pair.target==kNoAddress||!sources.insert(pair.source).second||!targets.insert(pair.target).second||
            !digestText(pair.sourceCode)||!digestText(pair.targetCode)||!digestText(pair.sourceTopology)||!digestText(pair.targetTopology))return bad("invalid/non-one-to-one confirmed pair");
    }return Status::success();
}
// Maps an address inside a proved instruction to the same byte of its target
// instruction and reports the anchor the proof came from. A byte offset must
// stay inside the instruction width, never beyond it.
bool correspondingAddress(const std::vector<InstructionCorrespondence>& correspondence,Address address,Address* mapped,std::string* anchor){
    auto after=std::upper_bound(correspondence.begin(),correspondence.end(),address,[](Address address,const InstructionCorrespondence& pair){return address<pair.source;});
    if(after==correspondence.begin())return false;const auto& pair=*(after-1);
    if(address-pair.source>=pair.size||pair.target>std::numeric_limits<Address>::max()-(address-pair.source))return false;
    *mapped=pair.target+(address-pair.source);if(anchor)*anchor=pair.evidence;return true;
}
size_t patchWidth(const std::string& value){
    std::istringstream input(value);std::string token;size_t count=0;
    while(input>>token){if(token.size()!=2||!std::isxdigit(static_cast<unsigned char>(token[0]))||!std::isxdigit(static_cast<unsigned char>(token[1])))return 0;++count;if(count>1024)return 0;}
    return count;
}
// A patch replaces the instruction at `address`, so that instruction is not an
// anchor any more. The location is proved by a neighbouring proved instruction
// plus byte-identical original file content on both sides: the same instruction
// is being rewritten, not a look-alike at a guessed offset.
Address patchDestination(const Session& source,const Session& target,const std::vector<InstructionCorrespondence>& correspondence,Address address,const std::string& value,std::string* evidence){
    const size_t width=patchWidth(value);if(!width)return kNoAddress;
    const Function* function=source.analyzer().functionAt(address);if(!function)return kNoAddress;
    const InsnRecord* record=source.analyzer().code().find(address);if(!record||!record->size)return kNoAddress;
    u64 sourceOffset=0;if(!source.image().fileOffsetAt(address,width,&sourceOffset))return kNoAddress;
    const ByteView original=source.file().view();if(sourceOffset+width>original.size())return kNoAddress;
    const ByteView other=target.file().view();
    // Nearest proved instruction on either side of the patched one, because the
    // patched instruction's own block context is no longer identical. The byte
    // comparison below is what accepts the arithmetic.
    std::vector<Address> candidates;
    for(const auto& entry:correspondence){
        if(entry.source>address&&entry.target>=entry.source-address)candidates.push_back(entry.target-(entry.source-address));
        else if(entry.source+entry.size<=address)candidates.push_back(entry.target+(address-entry.source));
    }
    for(Address destination:candidates){
        if(!target.image().memory().isMapped(destination)||!target.image().memory().isExecutable(destination))continue;
        u64 targetOffset=0;if(!target.image().fileOffsetAt(destination,width,&targetOffset))continue;
        if(targetOffset+width>other.size())continue;
        if(std::memcmp(original.data()+sourceOffset,other.data()+targetOffset,width))continue;
        *evidence="patch: neighbouring proved instruction + identical original file bytes";
        return destination;
    }
    return kNoAddress;
}
}  // namespace

Status validateTracking(const Session& source,const Session& target,const TrackingState& state){
    Status status=portable(state);if(!status.ok())return status;status=identities(source,target,state.sourceIdentity,state.targetIdentity);if(!status.ok())return status;
    for(const auto& pair:state.confirmed){
        FunctionFingerprint left,right;status=fingerprintFunction(source,pair.source,&left);if(!status.ok())return status;status=fingerprintFunction(target,pair.target,&right);if(!status.ok())return status;
        if(left.architecture!=right.architecture||left.normalizedHash!=pair.sourceCode||right.normalizedHash!=pair.targetCode||left.topologyHash!=pair.sourceTopology||right.topologyHash!=pair.targetTopology)return bad("confirmed function code/topology/mode changed");
    }return Status::success();
}
Status confirmFunctionMatch(const Session& source,const Session& target,Address sourceEntry,Address targetEntry,TrackingState* state){
    if(!state)return bad("missing tracking output");
    TrackingState prepared=*state;
    if(prepared.confirmed.empty()){
        Status status=binaryIdentity(source,&prepared.sourceIdentity);if(!status.ok())return status;status=binaryIdentity(target,&prepared.targetIdentity);if(!status.ok())return status;
    }else{Status status=validateTracking(source,target,prepared);if(!status.ok())return status;}
    for(const auto& pair:prepared.confirmed){
        if(pair.source==sourceEntry&&pair.target==targetEntry)return Status::success();
        if(pair.source==sourceEntry||pair.target==targetEntry)return bad("manual match would not be one-to-one");
    }
    if(prepared.confirmed.size()>=kMaxPairs)return Status::error(ErrorCode::kTooLarge,"version tracking confirmed-pair limit");
    FunctionFingerprint left,right;Status status=fingerprintFunction(source,sourceEntry,&left);if(!status.ok())return status;status=fingerprintFunction(target,targetEntry,&right);if(!status.ok())return status;
    if(left.architecture!=right.architecture)return bad("manual matches require the same instruction architecture/mode");
    prepared.confirmed.push_back({sourceEntry,targetEntry,left.normalizedHash,right.normalizedHash,left.topologyHash,right.topologyHash});
    std::sort(prepared.confirmed.begin(),prepared.confirmed.end(),[](const ConfirmedFunctionMatch& a,const ConfirmedFunctionMatch& b){return a.source<b.source;});
    *state=std::move(prepared);return Status::success();
}
Status saveTracking(const Session& source,const Session& target,const TrackingState& state,const std::string& path){
    Status status=validateTracking(source,target,state);if(!status.ok())return status;
    if(path.empty()||path.size()>4000||path.find('\0')!=std::string::npos)return bad("invalid destination path");
    std::vector<u8> payload;string(&payload,state.sourceIdentity);string(&payload,state.targetIdentity);integer(&payload,state.confirmed.size(),4);
    for(const auto& pair:state.confirmed){integer(&payload,pair.source,8);integer(&payload,pair.target,8);string(&payload,pair.sourceCode);string(&payload,pair.targetCode);string(&payload,pair.sourceTopology);string(&payload,pair.targetTopology);}
    if(payload.size()>kMaxFile-24)return Status::error(ErrorCode::kTooLarge,"version tracking file limit");
    std::vector<u8> bytes(kMagic,kMagic+8);integer(&bytes,1,4);integer(&bytes,payload.size(),8);integer(&bytes,checksum(payload.data(),payload.size()),4);bytes.insert(bytes.end(),payload.begin(),payload.end());
    std::string candidate=path+".candidate-XXXXXX";int fd=::mkstemp(candidate.data());if(fd<0)return io("create candidate");
    bool ok=true;size_t written=0;
    while(written<bytes.size()){const ssize_t count=::write(fd,bytes.data()+written,bytes.size()-written);if(count<0&&errno==EINTR)continue;if(count<=0){ok=false;break;}written+=static_cast<size_t>(count);}
    if(ok&&::fsync(fd)!=0)ok=false;if(::close(fd)!=0)ok=false;
    if(!ok){const auto error=io("write candidate");::unlink(candidate.c_str());return error;}
    // Hard-link publication is atomic and create-only, unlike rename-overwrite.
    if(::link(candidate.c_str(),path.c_str())!=0){const auto error=io("publish new tracking file (destination must not exist)");::unlink(candidate.c_str());return error;}
    ::unlink(candidate.c_str());return Status::success();
}
Status loadTracking(const Session& source,const Session& target,const std::string& path,TrackingState* state){
    if(!state)return bad("missing tracking output");
    if(path.empty()||path.size()>4000||path.find('\0')!=std::string::npos)return bad("invalid source path");
    const int fd=::open(path.c_str(),O_RDONLY|O_CLOEXEC);if(fd<0)return io("open tracking file");
    struct stat metadata{};
    if(::fstat(fd,&metadata)!=0||!S_ISREG(metadata.st_mode)||metadata.st_size<24||static_cast<u64>(metadata.st_size)>kMaxFile){::close(fd);return bad("tracking file size/type limit");}
    std::vector<u8> bytes(static_cast<size_t>(metadata.st_size));size_t read=0;bool ok=true;
    while(read<bytes.size()){const ssize_t count=::read(fd,bytes.data()+read,bytes.size()-read);if(count<0&&errno==EINTR)continue;if(count<=0){ok=false;break;}read+=static_cast<size_t>(count);}
    u8 extra=0;ssize_t count;do{count=::read(fd,&extra,1);}while(count<0&&errno==EINTR);if(count!=0)ok=false;::close(fd);
    if(!ok)return bad("tracking file was truncated/changed while reading");
    if(!std::equal(kMagic,kMagic+8,bytes.begin()))return bad("tracking magic mismatch");
    Reader reader{bytes,8};u64 version=0,size=0,crc=0;
    if(!reader.integer(4,&version)||version!=1||!reader.integer(8,&size)||size!=bytes.size()-24||!reader.integer(4,&crc)||crc!=checksum(bytes.data()+24,bytes.size()-24))return bad("tracking version/length/checksum mismatch");
    TrackingState prepared;u64 pairs=0;
    if(!reader.string(&prepared.sourceIdentity,256)||!reader.string(&prepared.targetIdentity,256)||!reader.integer(4,&pairs)||!pairs||pairs>kMaxPairs)return bad("tracking identity/pair count");
    for(u64 i=0;i<pairs;++i){ConfirmedFunctionMatch pair;if(!reader.integer(8,&pair.source)||!reader.integer(8,&pair.target)||!reader.string(&pair.sourceCode,64)||!reader.string(&pair.targetCode,64)||!reader.string(&pair.sourceTopology,64)||!reader.string(&pair.targetTopology,64))return bad("truncated/invalid confirmed pair");prepared.confirmed.push_back(std::move(pair));}
    if(reader.pos!=bytes.size())return bad("trailing tracking data");
    Status status=validateTracking(source,target,prepared);if(!status.ok())return status;*state=std::move(prepared);return Status::success();
}
Status planAnnotationTransfer(const Session& source,const Session& target,const TrackingState& state,TransferPlan* plan,bool acceptCandidates){
    if(!plan)return bad("missing transfer plan output");
    Status status=validateTracking(source,target,state);if(!status.ok())return status;
    // The preview carries its own acceptance flag, so a caller may set it on the
    // plan it already holds instead of threading a second parameter through.
    const bool accepted=acceptCandidates||plan->acceptCandidates;
    TransferPlan prepared;prepared.sourceIdentity=state.sourceIdentity;prepared.targetIdentity=state.targetIdentity;prepared.authorization=state;prepared.acceptCandidates=accepted;
    // One identity binding per confirmed pair: the pair itself, whether its
    // entry instruction is exactly corresponded, and the linkage symbol the two
    // share (if any). A pair without entry proof only ever offers a name.
    struct PairBinding{Address source=0,target=0;bool entryProven=false;bool sharedSymbol=false;std::vector<InstructionCorrespondence> mapping;};
    std::vector<PairBinding> bindings(state.confirmed.size());size_t totalMappings=0;bool allEntriesProven=true;
    for(size_t i=0;i<state.confirmed.size();++i){
        const auto& pair=state.confirmed[i];PairBinding& binding=bindings[i];binding.source=pair.source;binding.target=pair.target;
        status=correspondInstructions(source,target,pair.source,pair.target,&binding.mapping);if(!status.ok())return status;
        totalMappings+=binding.mapping.size();if(totalMappings>1000000)return Status::error(ErrorCode::kTooLarge,"version tracking correspondence budget exceeded");
        for(const auto& pairMapping:binding.mapping)if(pairMapping.source==pair.source){binding.entryProven=pairMapping.target==pair.target;break;}
        FunctionFingerprint left,right;status=fingerprintFunction(source,pair.source,&left);if(!status.ok())return status;status=fingerprintFunction(target,pair.target,&right);if(!status.ok())return status;
        binding.sharedSymbol=!left.symbol.empty()&&left.symbol==right.symbol;
        if(!binding.entryProven)allEntriesProven=false;
    }
    // The automatic diff is preview evidence only: it offers the ambiguity groups
    // that still have no confirmed pair, with every candidate spelled out.
    std::set<Address> confirmedSources;for(const auto& pair:state.confirmed)confirmedSources.insert(pair.source);
    BinaryDiff diff;status=compareBinaries(source,target,&diff);
    if(!status.ok()){
        AmbiguousTransfer note;note.reason="automatic ambiguity preview unavailable: "+status.message();prepared.ambiguous.push_back(std::move(note));
    }else{
        for(const auto& group:diff.ambiguous){
            bool annotated=false;for(Address candidate:group.sources)if(!confirmedSources.count(candidate)&&!source.program().annotations().empty()){annotated=true;break;}
            if(!annotated)continue;
            bool unconfirmed=false;for(Address candidate:group.sources)if(!confirmedSources.count(candidate))unconfirmed=true;
            if(!unconfirmed)continue;
            AmbiguousTransfer offer;offer.sources=group.sources;offer.targets=group.targets;offer.reason=group.reason;prepared.ambiguous.push_back(std::move(offer));
        }
    }
    std::set<std::pair<Address,std::string>> scheduled;size_t mappingChecks=0;
    auto conflict=[&](const ProgramAnnotation& annotation,TransferConflictKind reasonKind,const std::string& reason,std::vector<Address> candidates,Address existingAt=kNoAddress){
        TransferConflict entry;entry.source=annotation.address;entry.kind=annotation.kind;entry.reasonKind=reasonKind;entry.reason=reason;entry.candidates=std::move(candidates);entry.incoming=annotation.value;
        if(existingAt!=kNoAddress)entry.existing=target.annotation(existingAt,annotation.kind);
        prepared.conflicts.push_back(std::move(entry));
    };
    auto row=[&](const ProgramAnnotation& annotation,const PairBinding* binding,Address destination,TransferBinding kind,const std::string& evidence)->bool{
        if(!scheduled.insert({destination,annotation.kind}).second){conflict(annotation,TransferConflictKind::kDuplicateDestination,"duplicate destination annotation",{destination});return false;}
        AnnotationTransfer transfer;transfer.source=annotation.address;transfer.target=destination;transfer.kind=annotation.kind;transfer.value=annotation.value;transfer.binding=kind;transfer.evidence=evidence;
        if(binding){transfer.sourceMatch=binding->source;transfer.targetMatch=binding->target;}else transfer.sourceMatch=transfer.targetMatch=kNoAddress;
        if(kind==TransferBinding::kProvenIdentity)prepared.edits.push_back(std::move(transfer));
        else{prepared.candidates.push_back(std::move(transfer));if(accepted)prepared.edits.push_back(prepared.candidates.back());}
        return true;
    };
    for(const auto& annotation:source.program().annotations()){
        if(annotation.kind=="data"||annotation.kind=="function"||annotation.kind=="source")continue;
        if(!transferable(annotation.kind)){prepared.skipped.push_back({annotation.address,kNoAddress,annotation.kind,"kind stays outside the transfer contract"});continue;}
        if(prepared.edits.size()+prepared.skipped.size()+prepared.conflicts.size()>=kMaxTransfers)return Status::error(ErrorCode::kTooLarge,"version tracking annotation budget exceeded");
        if(annotation.value.empty()){prepared.skipped.push_back({annotation.address,kNoAddress,annotation.kind,"empty value"});continue;}
        if(annotation.value.size()>valueLimit(annotation.kind)){prepared.skipped.push_back({annotation.address,kNoAddress,annotation.kind,"value exceeds the transfer limit"});continue;}
        if(annotation.kind=="type-library"){
            // The library is project-level, so it is bound to no function. Only a
            // plan whose every confirmed entry is exactly corresponded proves it.
            if(!target.annotation(0,"type-library").empty()){conflict(annotation,TransferConflictKind::kOccupiedTarget,"existing target type library preserved",{},0);continue;}
            if(!allEntriesProven){
                std::vector<Address> fuzzy;for(const auto& binding:bindings)if(!binding.entryProven)fuzzy.push_back(binding.target);
                conflict(annotation,TransferConflictKind::kUnprovenIdentity,"project-level type library is bound to no function; approximate match is not proof",std::move(fuzzy));
                continue;
            }
            row(annotation,nullptr,0,TransferBinding::kProvenIdentity,"project-level type library; every confirmed entry is exactly corresponded");
            continue;
        }
        std::vector<Address> candidates;std::vector<const PairBinding*> candidateBindings;std::vector<std::string> evidences;std::vector<TransferBinding> kinds;
        for(const auto& binding:bindings){
            if(++mappingChecks>8000000)return Status::error(ErrorCode::kTooLarge,"version tracking instruction-offset mapping budget exceeded");
            Address destination=0;TransferBinding kind=TransferBinding::kProvenIdentity;std::string evidence;
            if(annotation.kind=="name"&&annotation.address==binding.source){
                // A name is display metadata: an exact entry proof applies it, a
                // manual pair without one offers it.
                destination=binding.target;kind=binding.entryProven?TransferBinding::kProvenIdentity:TransferBinding::kManualCandidate;
                evidence=binding.entryProven?"function entry: exact decoded entry instruction corresponds":"approx: manually confirmed entry pair without exact proof at the entry";
                if(!binding.entryProven&&!binding.sharedSymbol)evidence+="; no shared linkage symbol";
            }else if(annotation.kind=="prototype"&&annotation.address==binding.source&&binding.entryProven){
                destination=binding.target;evidence="prototype location: both function entries exactly correspond";
            }else if(annotation.kind=="patch"){
                // A patch rewrote the instruction, so that instruction itself has
                // no anchor left. The proof is the neighbouring anchor plus the
                // identical original bytes: only then is the patch the same edit.
                destination=patchDestination(source,target,binding.mapping,annotation.address,annotation.value,&evidence);
                if(destination==kNoAddress)destination=0;
            }else{
                if(annotation.kind=="prototype")continue;
                if(!correspondingAddress(binding.mapping,annotation.address,&destination,&evidence))continue;
                if(!target.image().memory().isMapped(destination))destination=0;
            }
            if(!destination)continue;
            candidates.push_back(destination);candidateBindings.push_back(&binding);evidences.push_back(std::move(evidence));kinds.push_back(kind);
        }
        if(candidates.empty()){
            std::string reason=annotation.kind=="prototype"?"prototype requires corresponding function entries":annotation.kind=="name"?"function entry has no confirmed pair":annotation.kind=="patch"?"patch has no anchored neighbour with identical original bytes":"annotation is not inside an offset-corresponding matched instruction";
            conflict(annotation,TransferConflictKind::kUnprovenIdentity,reason,std::move(candidates));
            continue;
        }
        if(candidates.size()>1){conflict(annotation,TransferConflictKind::kAmbiguousMapping,"annotation has multiple confirmed candidate mappings",std::move(candidates));continue;}
        const Address destination=candidates.front();
        if(!target.annotation(destination,annotation.kind).empty()){conflict(annotation,TransferConflictKind::kOccupiedTarget,"existing target edit preserved",{destination},destination);continue;}
        row(annotation,candidateBindings.front(),destination,kinds.front(),evidences.front());
    }
    *plan=std::move(prepared);return Status::success();
}
Status applyAnnotationTransfer(const Session& source,Session* target,const TransferPlan& plan,TransferResult* result){
    if(!target||!result)return bad("missing transfer target/result");*result={};result->skipped=plan.skipped.size();
    if(plan.sourceIdentity!=plan.authorization.sourceIdentity||plan.targetIdentity!=plan.authorization.targetIdentity)return bad("transfer plan has no matching manual authorization");
    TransferPlan expected;
    Status status=planAnnotationTransfer(source,*target,plan.authorization,&expected,plan.acceptCandidates);if(!status.ok())return status;
    if(expected.acceptCandidates!=plan.acceptCandidates)return bad("transfer candidate acceptance is not reproducible");
    if(plan.edits.size()>kMaxTransfers)return Status::error(ErrorCode::kTooLarge,"version tracking annotation budget exceeded");
    if(plan.edits.size()!=expected.edits.size())return bad("transfer plan no longer matches the current pair set; re-plan");
    std::set<std::pair<Address,std::string>> scheduled;
    std::map<std::pair<Address,std::string>,const AnnotationTransfer*> authorized;
    for(const auto& edit:expected.edits)authorized[{edit.target,edit.kind}]=&edit;
    for(const auto& edit:plan.edits){
        const auto grant=authorized.find({edit.target,edit.kind});
        if(grant==authorized.end()||grant->second->source!=edit.source||grant->second->value!=edit.value||grant->second->binding!=edit.binding)return bad("transfer edit is outside the manually confirmed instruction mapping");
        if(edit.binding==TransferBinding::kManualCandidate&&!plan.acceptCandidates)return bad("manual candidate row needs an accepted candidate plan");
        if(!transferable(edit.kind)||edit.value.empty()||edit.value.size()>valueLimit(edit.kind)||
            (edit.kind!="type-library"&&(!source.image().memory().isMapped(edit.source)||!target->image().memory().isMapped(edit.target)))||
            source.annotation(edit.source,edit.kind)!=edit.value||!target->annotation(edit.target,edit.kind).empty()||!scheduled.insert({edit.target,edit.kind}).second)return bad("transfer plan became stale/invalid; no target edits changed");
    }
    for(const auto& edit:plan.edits){
        status=target->editAnnotation(edit.target,edit.kind,edit.value);
        if(!status.ok()){
            const size_t completed=result->applied;size_t reverted=0;
            for(size_t i=0;i<completed;++i){const Status rollback=target->undoEdit(false);if(!rollback.ok())break;++reverted;}
            if(reverted==completed){result->applied=0;result->rolledBack=completed!=0;return status;}
            result->applied=completed-reverted;result->rolledBack=false;
            return Status::error(ErrorCode::kInternalError,"version tracking edit failed and rollback failed after "+std::to_string(completed-reverted)+" edits; "+status.message());
        }
        ++result->applied;
    }
    result->receipt.sourceIdentity=plan.sourceIdentity;result->receipt.applied=plan.edits;
    // The receipt pins the post-apply target, so undo can tell a later edit from
    // the revision it is allowed to revert.
    return binaryIdentity(*target,&result->receipt.targetIdentity);
}
Status undoAnnotationTransfer(Session* target,const TransferReceipt& receipt){
    if(!target)return bad("missing undo target");
    if(receipt.applied.empty())return bad("transfer receipt has no applied edits");
    std::string actual;Status status=binaryIdentity(*target,&actual);if(!status.ok())return status;
    if(actual!=receipt.targetIdentity)return bad("target changed since the transfer was applied; undo refused");
    for(const auto& edit:receipt.applied)if(target->annotation(edit.target,edit.kind)!=edit.value)return bad("transferred annotation changed since apply; undo refused");
    size_t undone=0;
    for(size_t i=0;i<receipt.applied.size();++i){
        status=target->undoEdit(false);
        if(!status.ok()){
            size_t redone=0;
            for(size_t n=0;n<undone;++n){if(!target->undoEdit(true).ok())break;++redone;}
            if(redone!=undone)return Status::error(ErrorCode::kInternalError,"version tracking undo failed and redo failed after "+std::to_string(undone-redone)+" reverts; "+status.message());
            return status;
        }
        ++undone;
    }
    for(const auto& edit:receipt.applied)if(!target->annotation(edit.target,edit.kind).empty())return bad("undo did not restore the pre-apply annotation set");
    return Status::success();
}
std::string trackingText(const TrackingState& state){std::ostringstream out;out<<"Manually confirmed one-to-one version matches\nSource: "<<state.sourceIdentity<<"\nTarget: "<<state.targetIdentity<<'\n';for(const auto& pair:state.confirmed)out<<hex(pair.source)<<" -> "<<hex(pair.target)<<" [manual; code/CFG fingerprints pinned]\n";return out.str();}
const char* conflictName(TransferConflictKind reason){
    switch(reason){
        case TransferConflictKind::kOccupiedTarget:return "occupied target";
        case TransferConflictKind::kAmbiguousMapping:return "ambiguous match";
        case TransferConflictKind::kDuplicateDestination:return "duplicate destination";
        case TransferConflictKind::kUnprovenIdentity:return "unproven identity";
    }return "conflict";
}
std::string preview(const std::string& value){std::string text;const size_t limit=std::min<size_t>(value.size(),512);for(size_t n=0;n<limit;++n){const unsigned char c=value[n];if(c=='\n')text+="\\n";else if(c=='\r')text+="\\r";else if(c=='\t')text+="\\t";else if(c=='\\')text+="\\\\";else if(c<32 || c==127)text+='?';else text+=static_cast<char>(c);}if(value.size()>limit)text+=" [truncated preview; "+std::to_string(value.size())+" bytes total]";return text;}
std::string transferPlanText(const TransferPlan& plan){
    std::ostringstream out;
    out<<"Annotation transfer preview: "<<plan.edits.size()<<" applicable; "<<plan.candidates.size()<<" manual candidate; "<<plan.conflicts.size()<<" conflict; "<<plan.skipped.size()<<" skipped; "<<plan.ambiguous.size()<<" ambiguous pair group(s).\n";
    out<<(plan.acceptCandidates?"Manual candidates are accepted and will be applied.\n":"Manual candidates are offered only; names may follow an approximate match, types and patches never do.\n");
    auto body=[&](const AnnotationTransfer& edit,bool applicable){
        out<<hex(edit.source)<<" -> "<<hex(edit.target)<<" "<<edit.kind<<(applicable?" = ":" offered as " )<<preview(edit.value)<<'\n';
        out<<"  identity: "<<(edit.sourceMatch==kNoAddress?std::string("project-level"):hex(edit.sourceMatch)+" -> "+hex(edit.targetMatch))<<" ["<<(edit.binding==TransferBinding::kProvenIdentity?"proven":"manual candidate")<<"] "<<edit.evidence<<'\n';
    };
    for(const auto& edit:plan.edits){body(edit,true);if(out.tellp()>1024*1024){out<<"Additional transfer entries omitted by the 1 MiB report limit.\n";return out.str();}}
    for(const auto& edit:plan.candidates){if(plan.acceptCandidates)continue;body(edit,false);if(out.tellp()>1024*1024){out<<"Additional candidate entries omitted by the 1 MiB report limit.\n";return out.str();}}
    for(const auto& conflict:plan.conflicts){
        out<<"Conflict "<<hex(conflict.source)<<" "<<conflict.kind<<": "<<conflict.reason<<" ["<<conflictName(conflict.reasonKind)<<']';
        if(!conflict.candidates.empty()){out<<" candidates {";for(Address candidate:conflict.candidates)out<<hex(candidate)<<' ';out<<'}';}
        if(!conflict.existing.empty())out<<" existing = "<<preview(conflict.existing);
        if(!conflict.existing.empty()&&!conflict.incoming.empty())out<<" ;";
        if(!conflict.incoming.empty())out<<" incoming = "<<preview(conflict.incoming);
        out<<'\n';
        if(out.tellp()>1024*1024){out<<"Additional conflict entries omitted by the 1 MiB report limit.\n";return out.str();}
    }
    for(const auto& group:plan.ambiguous){out<<"Ambiguous pair group: "<<group.reason<<" source {";for(Address address:group.sources)out<<hex(address)<<' ';out<<"} target {";for(Address address:group.targets)out<<hex(address)<<' ';out<<"} confirm one pair to make its annotations transferable\n";}
    for(const auto& issue:plan.skipped){out<<"Skipped "<<hex(issue.source)<<" "<<issue.kind<<": "<<issue.reason<<'\n';if(out.tellp()>1024*1024){out<<"Additional skipped entries omitted by the 1 MiB report limit.\n";break;}}
    return out.str();
}
std::string transferReceiptText(const TransferReceipt& receipt){
    std::ostringstream out;out<<"Applied annotation transfer: "<<receipt.applied.size()<<" edit(s) against "<<receipt.targetIdentity<<"\n";
    for(const auto& edit:receipt.applied)out<<hex(edit.source)<<" -> "<<hex(edit.target)<<" "<<edit.kind<<" ["<<(edit.binding==TransferBinding::kProvenIdentity?"proven":"manual candidate")<<"]\n";
    return out.str();
}
}  // namespace mint
