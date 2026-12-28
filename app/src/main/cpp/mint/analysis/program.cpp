#include "mint/analysis/program.h"
#include "mint/analysis/invalidation.h"
#include "mint/analysis/user_prototype.h"
#include "mint/base/cancellation.h"
#include "mint/types/signature_library.h"
#include <cctype>
#include <fstream>
#include <unistd.h>
#include <fcntl.h>
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <algorithm>
#include <tuple>
#ifdef MINT_HOST_TEST_PROGRAM_SAVE
#include "program_save_test_hook.h"
#endif

namespace mint {
#ifdef MINT_HOST_TEST_PROGRAM_SAVE
namespace {
thread_local testing::ProgramSaveHooks programSaveHooks;
}
void testing::setProgramSaveHooks(ProgramSaveHooks hooks) { programSaveHooks = hooks; }
#endif

Status Program::open(const std::string& path, const std::string& source, const OpenValidator& validateImage,
                     bool persistUpgrade) {
    State loaded;
    cancellation::checkpoint();
    bool needsWrite = false;
    u8 version = program_format::kCurrent;
    std::ifstream input(path,std::ios::binary);
    if (!input) {
        if (access(path.c_str(),F_OK)==0 || errno != ENOENT) return Status::error(ErrorCode::kIoError,"cannot read project");
    } else {
        input.seekg(0,std::ios::end);
        if (input.tellg()>16*1024*1024) return Status::error(ErrorCode::kTooLarge,"project exceeds 16 MiB");
        input.seekg(0);
        char header[8]; u32 count = 0;
        if (!input.read(header,8)) return Status::error(ErrorCode::kBadFormat,"truncated project header");
        // A newer revision has no forward-compatible marker: reject it and leave
        // the file alone instead of writing an older representation over it.
        u8 newer = 0;
        if (program_format::newer(header, &newer))
            return Status::error(ErrorCode::kBadFormat,
                std::string("project format ") + std::string(header,8) + " is newer than this build (" +
                program_format::revision(program_format::kCurrent)->header + ")");
        const auto* revision = program_format::revision(header);
        if (!revision || !input.read(reinterpret_cast<char*>(&count),4) || count>100000)
            return Status::error(ErrorCode::kBadFormat,"invalid project format");
        version = revision->version;
        needsWrite = version != program_format::kCurrent;
        for (u32 i=0;i<count;++i) {
            cancellation::poll(i);
            Address address; u32 kindSize, valueSize;
            // The per-record bound here is the loosest any supported revision
            // allows; the migration chain enforces the source revision's own
            // bound so a value can never be smuggled in under an older header.
            if (!input.read(reinterpret_cast<char*>(&address),8) || !input.read(reinterpret_cast<char*>(&kindSize),4) || !input.read(reinterpret_cast<char*>(&valueSize),4) || kindSize>program_format::kMaxKind || valueSize>program_format::kMaxValue)
                return Status::error(ErrorCode::kBadFormat,"truncated project record");
            std::string kind(kindSize,'\0'),value(valueSize,'\0');
            if (!input.read(kind.data(),kindSize) || !input.read(value.data(),valueSize)) return Status::error(ErrorCode::kTruncated,"truncated project value");
            if (!loaded.emplace(Key{address,kind},value).second) return Status::error(ErrorCode::kBadFormat,"duplicate project annotation");
        }
        if (input.peek()!=std::char_traits<char>::eof()) return Status::error(ErrorCode::kBadFormat,"trailing project data");
    }
    // One step per revision, terminal grammar check included. A MINTPR01 file
    // walks 01>02>03>04 even where a step changes no byte, so a dropped step
    // moves the reported path instead of passing silently.
    std::string migration;
    auto status = program_format::migrate(&loaded, version, &migration);
    if (!status.ok()) return status;
    if (!source.empty()) {
        const auto [bound, inserted] = loaded.try_emplace({0, "source"}, source);
        if (!inserted && bound->second != source)
            return Status::error(ErrorCode::kBadFormat, "project belongs to a different binary or raw configuration");
        needsWrite |= inserted;
    }
    DataTypeManager types(types_.pointerSize());
    status=validate(loaded,&types); if (!status.ok()) return status;
    if (validateImage) {
        status = validateImage(annotations(loaded), types);
        if (!status.ok()) return status;
    }
    // A validated current Program already bound to this input can be reopened
    // even when storage cannot accommodate an authoritative replacement. A
    // migrated revision is published: the file on disk is what another process
    // reads, so leaving it in an older representation would make the migration
    // depend on a later edit. A decode-only reopen keeps the revision it read.
    cancellation::checkpoint();
    if (needsWrite && persistUpgrade) {
        status = save(path, loaded);
        if (!status.ok()) return status;
    }
    path_ = path; state_ = std::move(loaded); types_=std::move(types); memory_={};undo_.clear(); redo_.clear(); ++revision_; invalidateReferences();
    formatVersion_ = persistUpgrade ? program_format::kCurrent : version;
    migrationPath_ = migration;
    return Status::success();
}
std::string Program::get(Address address, const std::string& kind) const {
    auto it = state_.find({address,kind}); return it == state_.end() ? "" : it->second;
}
std::vector<ProgramAnnotation> Program::annotations() const {
    return annotations(state_);
}
std::vector<ProgramAnnotation> Program::annotations(const State& state) {
    std::vector<ProgramAnnotation> result;
    result.reserve(state.size());
    for (const auto& e : state) {
        cancellation::poll(result.size());
        result.push_back({e.first.first,e.first.second,e.second});
    }
    return result;
}
Status Program::save(const std::string& path, const State& state) {
    if (path.empty()) return Status::error(ErrorCode::kIoError, "open a persistent project first");
    if (state.size()>100000) return Status::error(ErrorCode::kTooLarge,"too many project annotations");
    std::string data("MINTPR04",8);
    auto append = [&](const auto& value) { data.append(reinterpret_cast<const char*>(&value),sizeof(value)); };
    const u32 count = static_cast<u32>(state.size()); append(count);
    for (const auto& e : state) {
        cancellation::tick();
        append(e.first.first); const u32 kindSize=static_cast<u32>(e.first.second.size()),valueSize=static_cast<u32>(e.second.size());
        append(kindSize); append(valueSize); data+=e.first.second; data+=e.second;
        if (data.size()>16*1024*1024) return Status::error(ErrorCode::kTooLarge,"project exceeds 16 MiB");
    }
    // After opening the temporary file, route a stop through normal close
    // and cleanup. A rename that has succeeded must always finish committing.
    cancellation::checkpoint();
    std::string temporary = path+".tmp.XXXXXX";
    const int fd = mkstemp(temporary.data());
    auto ioError = [](const char* stage, int error) {
        return Status::error(ErrorCode::kIoError,
            std::string("project transaction: ") + stage + ": " + std::strerror(error));
    };
    if (fd < 0) return ioError("create temporary file", errno);

    fcntl(fd, F_SETFD, FD_CLOEXEC);
    Status status;
    size_t written = 0;
#ifdef MINT_HOST_TEST_PROGRAM_SAVE
    const auto writeBytes = programSaveHooks.write ? programSaveHooks.write : ::write;
    const auto syncTemporary = programSaveHooks.syncTemporary ? programSaveHooks.syncTemporary : ::fsync;
    const auto publish = programSaveHooks.rename ? programSaveHooks.rename : std::rename;
#else
    const auto writeBytes = ::write;
    const auto syncTemporary = ::fsync;
    const auto publish = std::rename;
#endif
    const auto pending = [&] {
        if (status.ok() && cancellation::Scope::requested())
            status = Status::error(ErrorCode::kCancelled, "project save cancelled");
        return status.ok();
    };
    while (written < data.size() && pending()) {
        const auto n = writeBytes(fd, data.data() + written, std::min<size_t>(65536, data.size() - written));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            status = ioError("write temporary file", n == 0 ? EIO : errno);
            break;
        }
        written += static_cast<size_t>(n);
    }
    if (pending() && syncTemporary(fd) != 0) status = ioError("sync temporary file", errno);
    if (close(fd) != 0 && status.ok()) status = ioError("close temporary file", errno);
#ifdef MINT_HOST_TEST_PROGRAM_SAVE
    if (status.ok() && programSaveHooks.beforeRename) programSaveHooks.beforeRename();
#endif
    if (pending() && publish(temporary.c_str(), path.c_str()) != 0)
        status = ioError("publish project", errno);
    if (!status.ok()) {
        std::remove(temporary.c_str());
        return status;
    }
#ifdef MINT_HOST_TEST_PROGRAM_SAVE
    if (programSaveHooks.afterRename) programSaveHooks.afterRename();
#endif

    // Rename is the commit point. Persist the directory entry when the
    // filesystem allows it. A sync failure after publication cannot roll back
    // the edit, so the live state must still advance to the committed file.
    const auto slash = path.find_last_of('/');
    const auto parent = slash == std::string::npos ? "." : slash == 0 ? "/" : path.substr(0, slash);
    const int directory = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory >= 0) {
        fsync(directory);
        close(directory);
    }
    formatVersion_ = program_format::kCurrent;
    return Status::success();
}
Status Program::edit(Address address, const std::string& kind, const std::string& value) {
    return editMany({{address, kind, value}});
}
Status Program::editMany(const std::vector<Edit>& edits) {
    if (edits.empty()) return Status::error(ErrorCode::kBadFormat, "an edit needs at least one record");
    if (edits.size() > kMaxBatchRecords)
        return Status::error(ErrorCode::kTooLarge,
            "an atomic edit carries at most " + std::to_string(kMaxBatchRecords) + " records");
    State next = state_;
    Change change;
    std::map<Key, size_t> position;
    for (const auto& edit : edits) {
        if (edit.kind == "source") return Status::error(ErrorCode::kBadFormat, "source identity is read-only");
        if (edit.kind != "name" && edit.kind != "comment" && edit.kind != "bookmark" && edit.kind != "data" && edit.kind != "prototype" && edit.kind != "type-library" && edit.kind != "signature-library" && edit.kind != "function" && edit.kind != "patch" && edit.kind != "source" && edit.kind != "locals")
            return Status::error(ErrorCode::kBadFormat, "unknown annotation kind");
        if (edit.value.size() > ((edit.kind == "type-library" || edit.kind == "signature-library" || edit.kind == "locals") ? 1024 * 1024u : 4096u) || edit.value.find('\0') != std::string::npos)
            return Status::error(ErrorCode::kTooLarge, "annotation exceeds its limit (4 KiB; type library 1 MiB) or contains NUL");
        if (edit.kind == "name" && !edit.value.empty()) {
            if (!userIdentifier(edit.value)) return Status::error(ErrorCode::kBadFormat, "name must be a non-keyword C identifier");
            // Checked against the tentative state, so a batch may rename the
            // same symbol away from itself and two records may not collide.
            for (const auto& entry : next)
                if (entry.first.second == "name" && entry.first.first != edit.address && entry.second == edit.value)
                    return Status::error(ErrorCode::kBadFormat, "duplicate user symbol");
        }
        if (edit.kind == "prototype" && !edit.value.empty()) {
            UserPrototype prototype;
            const auto status = parseUserPrototype(edit.value, &prototype);
            if (!status.ok()) return status;
        }
        const Key key{edit.address, edit.kind};
        const auto seen = position.find(key);
        if (seen == position.end()) {
            const auto previous = state_.find(key);
            Record record;
            record.key = key;
            record.hadBefore = previous != state_.end();
            record.before = record.hadBefore ? previous->second : std::string();
            record.after = edit.value;
            record.hasAfter = !edit.value.empty();
            position.emplace(key, change.records.size());
            change.records.push_back(std::move(record));
        } else {
            // A repeated key keeps its first `before` and the last `after`: the
            // step is one state transition, not a sequence of them.
            auto& record = change.records[seen->second];
            record.after = edit.value;
            record.hasAfter = !edit.value.empty();
        }
        if (edit.value.empty()) next.erase(key); else next[key] = edit.value;
    }
    // A record that ends where it started is not a change; dropping it keeps an
    // accepted no-op out of the history instead of leaving a step that replays.
    change.records.erase(std::remove_if(change.records.begin(), change.records.end(),
        [](const Record& record) {
            return record.hadBefore == record.hasAfter && (!record.hadBefore || record.before == record.after);
        }), change.records.end());
    if (next == state_) return Status::success();
    DataTypeManager types(types_.pointerSize()); auto validity=validate(next,&types); if (!validity.ok()) return validity;
    auto status = save(path_, next); if (!status.ok()) return status;
    if (undo_.size() >= kHistoryDepth) undo_.erase(undo_.begin());
    undo_.push_back(std::move(change));
    state_ = std::move(next); types_=std::move(types); redo_.clear(); ++revision_;
    // A step that carries a structural record invalidates the reference index for
    // the same reasons a single such record always has; the declarative table owns
    // that answer. Groups survive only when every invalidating record is a code
    // patch, whose effect is local.
    bool structural = false, patches = true;
    for (const auto& record : undo_.back().records) {
        const auto& kind = record.key.second;
        if (!invalidation::invalidatesReferences(kind)) continue;
        structural = true;
        if (!invalidation::retainsReferenceGroups(kind)) patches = false;
    }
    if (structural) invalidateReferences(patches);
    return Status::success();
}
Status Program::upgrade(const std::vector<Edit>& edits) {
    State next = state_;
    for (const auto& edit : edits) {
        if (edit.value.empty()) next.erase({edit.address, edit.kind});
        else next[{edit.address, edit.kind}] = edit.value;
    }
    if (next == state_) return Status::success();
    DataTypeManager types(types_.pointerSize()); auto validity=validate(next,&types); if (!validity.ok()) return validity;
    state_ = std::move(next); types_=std::move(types); ++revision_;
    return Status::success();
}
Status Program::validate(const State& state, DataTypeManager* types, const DataTypeManager* imported) const {
    *types = imported ? *imported : importedTypes_;
    const auto library=state.find({0,"type-library"});
    if (library!=state.end()) {
        // The user library is applied on top of the imported one, so precedence
        // and its recorded conflicts survive instead of being re-derived by a
        // text merge. If an explicit user override makes an imported layout
        // invalid, keep the user's valid library rather than rejecting their
        // project.
        auto candidate=*types;
        if(candidate.mergeLibrary(library->second).ok())*types=std::move(candidate);
    }
    std::vector<std::string> names;
    for(const auto& e:state) {
        cancellation::tick();
        const auto& kind=e.first.second;
        if(e.second.empty() || e.second.size()>((kind=="type-library" || kind=="signature-library" || kind=="locals")?1024*1024u:4096u))return Status::error(ErrorCode::kBadFormat,"invalid project value length");
        if((kind=="type-library" || kind=="signature-library" || kind=="source") && e.first.first!=0)return Status::error(ErrorCode::kBadFormat,"invalid project-level annotation address");
        if(kind=="signature-library"){SignatureLibrary signatures;const auto status=signatures.deserialize(e.second);if(!status.ok())return status;}
        if(kind=="locals") {
            std::vector<LocalVariableEdit> edits;auto status=parseLocalVariableEdits(e.second,&edits);if(!status.ok())return status;
            for(const auto& edit:edits)if(!edit.type.empty()) {
                DataTypeLayout layout;status=types->resolve(localTypeExpression(edit.type),&layout);if(!status.ok())return status;
                if(!layout.size || layout.size>16 || (layout.kind!=DataTypeKind::kPrimitive && layout.kind!=DataTypeKind::kPointer && layout.kind!=DataTypeKind::kEnum))
                    return Status::error(ErrorCode::kUnsupported,"local types must be scalar/pointer/enum occupying 1..16 bytes");
            }
        }
        if(kind=="function" && e.second!="code")return Status::error(ErrorCode::kBadFormat,"invalid function seed");
        if(kind=="name")names.push_back(e.second);
    }
    std::sort(names.begin(),names.end());if(std::adjacent_find(names.begin(),names.end())!=names.end())return Status::error(ErrorCode::kBadFormat,"duplicate user symbol");
    for (const auto& e:state) if (e.first.second=="data" && e.second!="cstring") {
        cancellation::tick();
        DataTypeLayout layout; auto status=types->resolve(e.second,&layout);
        if (!status.ok()) return status;
        if (!layout.size || layout.size>16*1024*1024) return Status::error(ErrorCode::kTooLarge,"data object must occupy 1..16 MiB");
    }
    return Status::success();
}
Status Program::replay(const Change& change,bool forward) {
    State next=state_;
    // A step is replayed whole: every record lands before the single validation
    // and write, so an interrupted or refused replay can never leave half of a
    // step applied. Undo walks the records backwards, mirroring the order they
    // were applied in.
    for (size_t index = 0; index < change.records.size(); ++index) {
        const auto& record = change.records[forward ? index : change.records.size() - 1 - index];
        const bool present = forward ? record.hasAfter : record.hadBefore;
        if (present) next[record.key] = forward ? record.after : record.before; else next.erase(record.key);
    }
    DataTypeManager types(types_.pointerSize()); auto status=validate(next,&types); if (!status.ok()) return status;
    status=save(path_, next); if (!status.ok()) return status;
    state_=std::move(next); types_=std::move(types); ++revision_;
    bool structural=false,patches=true;
    for (const auto& record : change.records) {
        const auto& kind=record.key.second;
        if (!invalidation::invalidatesReferences(kind)) continue;
        structural=true;
        if (!invalidation::retainsReferenceGroups(kind)) patches=false;
    }
    if (structural) invalidateReferences(patches);
    return Status::success();
}
Status Program::checkpoint(Checkpoint* out) const {
    if (!out) return Status::error(ErrorCode::kInternalError, "null checkpoint output");
    out->state = state_; out->types = types_; out->undo = undo_; out->redo = redo_; out->revision = revision_;
    return Status::success();
}
Status Program::restore(const Checkpoint& checkpoint) {
    DataTypeManager types(types_.pointerSize());
    auto status = validate(checkpoint.state, &types); if (!status.ok()) return status;
    // The overlay is written before it is adopted, exactly like edit(): a failed
    // write leaves the overlay of the failed revision in place rather than
    // pretending the rollback happened.
    status = save(path_, checkpoint.state); if (!status.ok()) return status;
    auto structural = [](const State& state) {
        std::vector<std::tuple<Address, std::string, std::string>> result;
        for (const auto& entry : state)
            if (invalidation::invalidatesReferences(entry.first.second))
                result.push_back({entry.first.first, entry.first.second, entry.second});
        return result;
    };
    const auto current = structural(state_), restored = structural(checkpoint.state);
    // Only a code/data/boundary/type difference makes the reference index
    // unusable; text edits keep it, and patches keep their dependency groups.
    bool onlyPatches = true;
    for (size_t i = 0, j = 0; i < current.size() || j < restored.size();) {
        if (j == restored.size() || (i < current.size() && current[i] < restored[j])) {
            if (!invalidation::retainsReferenceGroups(std::get<1>(current[i]))) onlyPatches = false; ++i;
        } else if (i == current.size() || restored[j] < current[i]) {
            if (!invalidation::retainsReferenceGroups(std::get<1>(restored[j]))) onlyPatches = false; ++j;
        } else { ++i; ++j; }
    }
    state_ = checkpoint.state; types_ = std::move(types);
    undo_ = checkpoint.undo; redo_ = checkpoint.redo; revision_ = checkpoint.revision;
    if (current != restored) invalidateReferences(onlyPatches);
    return Status::success();
}
Status Program::undo() {
    if (undo_.empty()) return Status::error(ErrorCode::kNotFound, "nothing to undo");
    auto status = replay(undo_.back(),false); if (!status.ok()) return status;
    redo_.push_back(std::move(undo_.back())); undo_.pop_back(); return Status::success();
}
Status Program::redo() {
    if (redo_.empty()) return Status::error(ErrorCode::kNotFound, "nothing to redo");
    auto status = replay(redo_.back(),true); if (!status.ok()) return status;
    undo_.push_back(std::move(redo_.back())); redo_.pop_back(); return Status::success();
}
void Program::invalidateReferences(bool retainGroups) {
    references_.clear();incoming_.clear();outgoing_.clear();referencesReady_=false;
    if(!retainGroups)referenceGroups_.clear();
}
void Program::setReferences(std::vector<Reference> references) {
    // Keep the old lookup tables usable until both new directions are complete.
    decltype(incoming_) incoming, outgoing;
    for (size_t i = 0; i < references.size(); ++i) {
        cancellation::poll(i);
        incoming[references[i].to].push_back(i);
        outgoing[references[i].from].push_back(i);
    }
    cancellation::checkpoint();
    references_ = std::move(references);
    incoming_ = std::move(incoming);
    outgoing_ = std::move(outgoing);
    referenceGroups_.clear();
    referencesReady_=true;
}
void Program::setReferenceGroups(std::vector<ReferenceGroup> groups) {
    std::vector<Reference> references;
    size_t count = 0;
    for (const auto& group : groups) count += group.references.size();
    references.reserve(count);
    for (const auto& group : groups) {
        for (const auto& reference : group.references) {
            cancellation::poll(references.size());
            references.push_back(reference);
        }
    }
    size_t comparisons = 0;
    std::sort(references.begin(),references.end(),[&](const auto& a,const auto& b){
        cancellation::poll(comparisons++);
        return std::tie(a.from,a.to,a.kind)<std::tie(b.from,b.to,b.kind);
    });
    references.erase(std::unique(references.begin(),references.end(),[](const auto& a,const auto& b){return a.from==b.from && a.to==b.to && a.kind==b.kind;}),references.end());
    setReferences(std::move(references));referenceGroups_=std::move(groups);
}
std::vector<Program::Reference> Program::referencesAt(Address address) const {
    std::vector<size_t> indices;
    auto collect=[&](const auto& map) {auto it=map.find(address);if(it!=map.end())indices.insert(indices.end(),it->second.begin(),it->second.end());};
    collect(incoming_);collect(outgoing_);std::sort(indices.begin(),indices.end());indices.erase(std::unique(indices.begin(),indices.end()),indices.end());
    std::vector<Reference> result;for(size_t i:indices)result.push_back(references_[i]);return result;
}
Status Program::setImportedTypes(const DataTypeManager& types, bool stale) {
    auto imported = types;
    // Whatever produced these definitions is imported metadata, not a user
    // declaration: label it as a debug fact, with a caveat when the metadata it
    // came from was itself partial.
    imported.restampProvenance(TypeProvenanceRank::kDebugFact);
    if(stale)imported.caveatProvenance(kCaveatStaleImport);
    DataTypeManager candidate(types.pointerSize());auto status=validate(state_,&candidate,&imported);
    if(!status.ok())return status;
    importedTypes_ = std::move(imported);
    types_=std::move(candidate);invalidateReferences();return Status::success();
}
std::vector<LocalVariableEdit> Program::locals(Address functionEntry) const {
    std::vector<LocalVariableEdit> result;parseLocalVariableEdits(get(functionEntry,"locals"),&result);return result;
}
Status Program::editLocal(Address functionEntry,const std::string& identity,const std::string& name,const std::string& type) {
    auto edits=locals(functionEntry);
    auto found=std::find_if(edits.begin(),edits.end(),[&](const auto& edit){return edit.identity==identity;});
    if(name.empty()&&type.empty()) {if(found!=edits.end())edits.erase(found);}
    else if(found==edits.end())edits.push_back({identity,name,type});
    else *found={identity,name,type};
    const auto serialized=serializeLocalVariableEdits(edits);std::vector<LocalVariableEdit> validated;
    auto status=parseLocalVariableEdits(serialized,&validated);if(!status.ok())return status;
    return edit(functionEntry,"locals",serialized);
}
} // namespace mint
