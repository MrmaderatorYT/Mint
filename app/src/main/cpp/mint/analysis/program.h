#pragma once

#include <functional>
#include <map>
#include "mint/db/database.h"
#include "mint/types/data_type_manager.h"
#include "mint/loader/memory_map.h"
#include "mint/analysis/local_variables.h"
#include "mint/analysis/program_format.h"

namespace mint {

// Central user decisions, type library, memory blocks and reference index.
// Durable user state is an overlay over immutable input. Session stores derived
// code/references separately with a source/model/version dependency key. A failed
// user transaction never changes the live model.
class Program {
public:
    // Durable overlay key and state. The migration chain in program_format.h
    // works on the same type, so it is public rather than duplicated.
    using Key = std::pair<Address, std::string>;
    using State = std::map<Key, std::string>;
private:
    // One undo/redo step. A step is a *set* of records so that an edit which
    // only makes sense together keeps one history entry: a prototype and the
    // types it needs, a patch and the function boundary that gives it a body, a
    // boundary and the function it moves. Replaying a step applies every record
    // under one validate+save, so undo can never stop in the middle of one.
    struct Record { Key key; std::string before, after; bool hadBefore = false, hasAfter = false; };
    struct Change { std::vector<Record> records; };
public:
    /// One user-visible edit record; `value` empty erases the annotation.
    struct Edit { Address address = 0; std::string kind, value; };
    /// Undo steps kept per Program. Older steps are dropped off the bottom of
    /// the stack, so the state before them stops being reachable by undo. The
    /// limit is part of the contract and documented in
    /// docs/production/state-transactions.md.
    static constexpr size_t kHistoryDepth = 64;
    /// Most records one atomic edit may carry.
    static constexpr size_t kMaxBatchRecords = 64;
    /// The number of available undo and redo steps, for a caller that wants to
    /// show or disable the action instead of trying it.
    size_t undoDepth() const { return undo_.size(); }
    size_t redoDepth() const { return redo_.size(); }
    explicit Program(u8 pointerSize = 8) : types_(pointerSize), importedTypes_(pointerSize) {}
    // Loader/debug types are reproducible derived evidence. User library entries
    // override them, while unsupported layouts are never manufactured. A stale
    // or partial import keeps its debug label but is caveated.
    Status setImportedTypes(const DataTypeManager& types, bool stale = false);
    using OpenValidator = std::function<Status(const std::vector<ProgramAnnotation>&, const DataTypeManager&)>;
    // The caller can validate the tentative state against its image before a
    // first source binding or format upgrade changes the file.
    //
    // `persistUpgrade=false` decodes an older revision without publishing it.
    // The rollback path uses it: it restores a Program that something else just
    // failed on, so it must not add a second storage requirement (and its own
    // failure mode) to the recovery. The next real open still migrates.
    Status open(const std::string& path, const std::string& source = {},
                const OpenValidator& validateImage = {}, bool persistUpgrade = true);
    Status edit(Address address, const std::string& kind, const std::string& value);
    /// Applies every record as one commit point and one history entry: the whole
    /// set is validated against the resulting overlay, written once and adopted
    /// together. One undo reverses all of it, one redo reapplies all of it, and a
    /// failure anywhere leaves neither a partial state nor a history entry.
    Status editMany(const std::vector<Edit>& edits);
    /// Replaces records that an earlier version of Mint wrote by their present form. The user has
    /// changed nothing, so this is no step of the history and the file stays as it is. The next edit
    /// writes the present form.
    Status upgrade(const std::vector<Edit>& edits);
    Status editLocal(Address functionEntry, const std::string& identity,
                     const std::string& name, const std::string& type);
    // A user edit is only half a transaction. The overlay above is authoritative,
    // but the image, discovered code, references and pseudo-C are derived from
    // it, and they are published by the Session after edit() has already
    // committed. A checkpoint is taken before the commit so that a failed
    // publication can restore the overlay — in memory and on disk — instead of
    // leaving a persisted annotation next to analysis of the previous revision.
    //
    // History belongs to the snapshot: a rolled-back edit must not leave an undo
    // entry for a revision the user never saw, and a rolled-back undo must leave
    // its redo available. Restore() therefore reinstates the stacks verbatim.
    struct Checkpoint {
        State state;
        DataTypeManager types;
        std::vector<Change> undo, redo;
        u64 revision = 0;
        std::vector<ProgramAnnotation> annotations() const { return Program::annotations(state); }
    };
    Status checkpoint(Checkpoint* out) const;
    Status restore(const Checkpoint& checkpoint);
    std::vector<LocalVariableEdit> locals(Address functionEntry) const;
    Status undo();
    Status redo();
    std::string get(Address address, const std::string& kind) const;
    std::vector<ProgramAnnotation> annotations() const;
    const DataTypeManager& types() const { return types_; }
    u64 revision() const { return revision_; }
    const std::string& path() const { return path_; }
    // Format revision the overlay is (or, after a migration was published, now
    // is) stored in, and the revisions walked to get here. Diagnostics and the
    // migration suite assert the walked path, so a dropped step is visible.
    u8 formatVersion() const { return formatVersion_; }
    const std::string& migrationPath() const { return migrationPath_; }
    void bindMemory(const MemoryMap& memory) { memory_ = memory; }
    const MemoryMap& memory() const { return memory_; }
    struct Reference { Address from, to; std::string kind; };
    struct DependencyRange { Address start, end; };
    // One independently recomputable reference result. Dependencies include the
    // instructions and immutable memory consulted while resolving SSA values.
    // kNoAddress owns relocation and explicitly typed-data references.
    struct ReferenceGroup {
        Address owner = kNoAddress;
        std::vector<Reference> references;
        std::vector<DependencyRange> dependencies;
        bool conservative = false;
    };
    void setReferences(std::vector<Reference> references);
    void setReferenceGroups(std::vector<ReferenceGroup> groups);
    const std::vector<ReferenceGroup>& referenceGroups() const { return referenceGroups_; }
    std::vector<Reference> referencesAt(Address address) const;
    void invalidateReferences(bool retainGroups = false);
    bool referencesReady() const { return referencesReady_; }
    const std::vector<Reference>& references() const { return references_; }
private:
    static std::vector<ProgramAnnotation> annotations(const State& state);
    Status save(const std::string& path, const State& state);
    Status validate(const State& state, DataTypeManager* types, const DataTypeManager* imported = nullptr) const;
    Status replay(const Change& change, bool forward);
    std::string path_;
    State state_;
    u8 formatVersion_ = program_format::kCurrent;
    std::string migrationPath_;
    std::vector<Change> undo_, redo_;
    DataTypeManager types_;
    DataTypeManager importedTypes_;
    MemoryMap memory_;
    u64 revision_ = 0;
    std::vector<Reference> references_;
    std::vector<ReferenceGroup> referenceGroups_;
    std::map<Address, std::vector<size_t>> incoming_, outgoing_;
    bool referencesReady_ = false;
};
} // namespace mint
