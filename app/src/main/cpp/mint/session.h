#pragma once

#include <algorithm>
#include <array>
#include <map>
#include <memory>
#include <atomic>
#include <functional>
#include <string>
#include <vector>
#include <unordered_map>

#include "mint/analysis/call_signatures.h"
#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/stack_balance.h"
#include "mint/analysis/invalidation.h"
#include "mint/analysis/render_cache.h"
#include "mint/analysis/program.h"
#include "mint/base/cancellation.h"
#include "mint/base/mapped_file.h"
#include "mint/base/status.h"
#include "mint/disasm/disassembler.h"
#include "mint/decompile/decompiler.h"
#include "mint/decompile/tail_call.h"
#include "mint/ir/lifter.h"
#include "mint/loader/elf_image.h"
#include "mint/loader/dex_code.h"
#include "mint/loader/dex_image.h"
#include "mint/loader/zip_reader.h"
#include "mint/detectors/detector.h"
#include "mint/debug/source_navigation.h"
#include "mint/debug/dwarf_reader.h"
#include "mint/debug/debugger.h"
#include "mint/version/version_tracking.h"
#include "mint/analysis/interprocedural_prototypes.h"
#include "mint/types/signature_library.h"
#include "mint/plugin/plugin_runtime.h"

namespace mint {

/// One open binary and everything the analysis derived from it.
///
/// The Java side holds only an opaque handle to this. Nothing above the JNI layer
/// owns analysis state, which keeps ownership unambiguous: the session outlives
/// individual UI screens, and closing it is the single point where all of the
/// memory — including the file mapping — goes away.
class Session {
public:
    /// Closes the plugin crash record bound to this Session's Project.
    ~Session();
    enum class InputKind { kElf, kDex, kApk };
    // Keep these values aligned with MintSession.AnalysisPhase across JNI.
    enum class AnalysisPhase { kIdle, kRestoringCache, kDiscovering, kFinalizing, kSavingCache, kReady };

    Status openPath(const std::string& path, const cancellation::Probe& stop = {});
    Status openFd(int fd, const cancellation::Probe& stop = {});
    Status openRawPath(const std::string& path, Arch arch, Address base, Address entry, ByteOrder order = ByteOrder::kLittle, const cancellation::Probe& stop = {});
    Status openMachOPath(const std::string& path,Arch architecture, const cancellation::Probe& stop = {});

    /// Runs loading and code discovery. Separate from open() because it is the
    /// expensive part and the UI wants to show file metadata first.
    Status analyze(const cancellation::Probe& stop = {});

    bool analyzed() const { return analyzed_; }
    int progress() const {
        const int value = progress_.load(std::memory_order_relaxed);
        // Discovery may finish before detectors, cache publication and events.
        return analysisPhase() == AnalysisPhase::kReady ? value : std::min(value, 99);
    }
    AnalysisPhase analysisPhase() const { return analysisPhase_.load(std::memory_order_relaxed); }
    InputKind kind() const { return kind_; }
    bool isDexLike() const { return kind_ != InputKind::kElf; }

    /// Stable synthetic address space for Dalvik methods. It keeps the existing
    /// JNI arrays useful without pretending a DEX has ELF virtual addresses.
    static Address dexMethodAddress(u32 index) { return dexCodeAddress(index, 0); }
    static u32 dexMethodIndex(Address address) {
        return address >= 0xd0000000ull
                   ? static_cast<u32>((address - 0xd0000000ull) / 0x00100000ull)
                   : kNoBlock;
    }

    const ElfImage& image() const { return image_; }
    /// The mode used by the assembler, including per-function ARM/Thumb overrides.
    Arch architectureAt(Address address) const;
    const CodeAnalyzer& analyzer() const { return analyzer_; }
    const MappedFile& file() const { return file_; }
    const DexImage& dex() const { return dex_; }
    Status attachProject(const std::string& path, const cancellation::Probe& stop = {});
    const Program& program() const { return program_; }
    Status reanalyze();
    /// Manual refresh of the same workspace. Keep the ready revision on stop
    /// or failure. Imports and model replacements use reanalyze() instead.
    Status reanalyzeCurrent(const cancellation::Probe& stop = {});
    /// Throw the derived cache away and keep everything authoritative. The
    /// overlay, its revision and the current analysis stay as they are; only the
    /// rebuildable snapshot file goes, so the next analysis is a full one by
    /// construction. `ENOENT` is not a failure: the post-condition is "no cache
    /// file is left", which also holds when there never was one.
    Status discardDerivedCache();
    /// On the session's serial worker only. Retain all user state and the disk snapshot.
    void trimDerivedMemory();
    /// Last discovery update and cache diagnostics, also shown in the analysis log.
    std::string analysisStatusText() const;
    Status defineType(const std::string& declaration);
    /// A type read from the running target at `runtimeAddress`, recorded as a
    /// runtime observation: sampled, not proven. It ranks below analysis evidence
    /// and above a heuristic, and the fact names the target generation and
    /// address it was seen at. Persisted as an ordinary type-library edit, so it
    /// travels through undo/redo, reopen and export like any other fact.
    Status observeType(Address runtimeAddress, const std::string& declaration,
                       u8 confidence = 0);
    Status importLibrary(const std::string& text,bool signatures);
    std::string signatureLibraryText() const {return program_.get(0,"signature-library");}
    Status eraseType(const std::string& name);
    std::string typesText() const { return program_.types().renderDefinitions(); }
    std::string typesCHeaderText() const {std::string text;const auto status=program_.types().cHeader(&text);return status.ok()?text:status.toString();}
    std::string interproceduralText();
    /// Evidence behind the last interproceduralText(); empty before it ran.
    const InterproceduralPrototypeReport& prototypeEvidence() const { return prototypeEvidence_; }
    std::string abiText(Address function) const;
    std::string localVariablesText(Address function);
    /// Layouts seen through pointers of the function. They are hypotheses until one is accepted.
    std::vector<LayoutSuggestion> layoutSuggestions(Address address);
    /// One line per suggestion: identity, pointer, type name, declaration or "withheld", notes.
    std::string layoutSuggestionsText(Address address);
    /// Adds the type as analysis evidence and types the pointer with it, as one edit.
    Status acceptLayout(Address address,const std::string& identity,const std::string& name);
    Status editLocalVariable(Address function,const std::string& identity,const std::string& name,const std::string& type);
    std::string memoryBlocksText() const;
    std::string provenanceText(Address address) const;
    Status exportPatchedCopy(const std::string& path) const;
    /// Commits one user annotation and republishes everything derived from it.
    ///
    /// Transaction boundary: the overlay write is the commit point. The new
    /// annotation, its validated patch image, the rediscovery it forces and the
    /// derived cache are published as one revision, or none of them is. If any
    /// stage after the write fails — a refreshed image that no longer validates,
    /// a failed incremental or full analysis, or an injected/late cancellation —
    /// the overlay and the project file are restored to the previous revision,
    /// the previous image and analysis are rebuilt, and the caller gets an error
    /// with the cause. Undo/redo history is restored with it, so a rolled-back
    /// edit never leaves a history entry for a revision the user never saw.
    ///
    /// What cannot be rolled back is the file itself once rename succeeded: the
    /// project file is published atomically, so a crash after the rename leaves
    /// the complete new revision, never a mixture. Cache publication is
    /// optional and separate: a failed or interrupted cache write is a miss on
    /// the next open, never authoritative state.
    Status editAnnotation(Address address, const std::string& kind, const std::string& value);
    /// One user-visible edit that may consist of several related records.
    struct EditRequest { Address address = 0; std::string kind, value; };
    /// Commits related records as **one** undo step and one commit point: a
    /// prototype together with the types it needs, a patch together with the
    /// function boundary that gives it a body, a boundary together with the
    /// function it moves. Each record is validated against the tentative overlay
    /// in turn, so a failure on the second record leaves nothing committed and no
    /// history entry. One undo restores the whole previous state, one redo
    /// reapplies all of it.
    Status editAnnotations(const std::vector<EditRequest>& edits);
    /// The same batch from text, for the headless and JNI callers that cannot
    /// pass a vector: records separated by `;` or a newline, each
    /// `<address> <kind> [value]`, `#` starts a comment line.
    Status editBatchText(const std::string& spec);
    /// Undo/redo steps available in this session. History is session-only, so a
    /// reopened Program reports zero even when it has a long edit history.
    size_t undoDepth() const { return program_.undoDepth(); }
    size_t redoDepth() const { return program_.redoDepth(); }
    /// Same transaction boundary for history navigation: the replay is committed
    /// first and rolled back the same way when the derived publication fails.
    Status undoEdit(bool redo);
    /// One analysis option, as the `derived-invalidation` table classifies it.
    ///
    /// Options are session state, not overlay state: they are not persisted and a
    /// reopen starts from the defaults. Changing one invalidates the whole
    /// program through the `option-change` row and republishes the analysis, so an
    /// option never describes one revision while the artifacts describe another.
    Status setAnalysisOption(const std::string& name, bool enabled);
    bool analysisOption(const std::string& name) const;
    /// Freshness of one derived artifact for the current revision. `current`
    /// false means the value still in memory was built before the last edit;
    /// `cause` names the edit class, `staleRevision` the revision it was built
    /// at. A lazily rendered artifact is rebuilt on its next read and is current
    /// again from then on, which is why this surface is the thing to read *before*
    /// reading the artifact.
    struct ArtifactState {
        bool current = true;
        u64 builtRevision = 0;
        u64 staleRevision = 0;
        std::string cause;
    };
    ArtifactState artifactState(invalidation::Artifact artifact) const;
    /// How often a rendering was actually rebuilt rather than served from the
    /// per-artifact cache. A stale entry that was served leaves this unchanged;
    /// a test uses it to tell a hit from a rebuild.
    u64 artifactBuilds(invalidation::Artifact artifact) const {
        return artifactBuilds_[static_cast<size_t>(artifact)];
    }

    /// The whole table and the per-artifact freshness, for `derived-status`.
    std::string derivedStatusText() const;
    /// Files a dead process left next to the bound Project.
    ///
    /// A save or a cache publication writes a `<project>.tmp.XXXXXX` /
    /// `<project>.analysis.tmp.XXXXXX` sibling and renames it. Process death
    /// before the rename leaves that sibling behind. It is never read, so the
    /// committed project file stays the only authoritative revision; this scan
    /// exists to make the recovery explicit instead of silent. Only the bound
    /// Project's own two patterns count, the list is sorted and capped, and an
    /// unreadable directory is an empty list rather than an open failure.
    std::vector<std::string> interruptedTransactions() const { return interrupted_; }
    /// The recovery policy as one line for the analysis log and
    /// `mint_headless recovery`: what is kept, what was dropped, and that
    /// history does not survive a process.
    std::string recoveryText() const;
    std::string annotation(Address address, const std::string& kind) const { return program_.get(address, kind); }
    std::string nameAt(Address address) const;
    /// The name of a call target in pseudo-C, where the address of a slot stands for its import.
    std::string calleeNameAt(Address address) const;
    std::string displayNameAt(Address address) const;
    /// `named` tells whether the declaration itself names its calling convention.
    UserPrototype prototypeAt(Address address, bool* named = nullptr) const;
    UserPrototype effectivePrototype(UserPrototype prototype) const;
    struct ListingRow { Address address = 0; u32 size = 1; FlowKind flow = FlowKind::kNormal; Address target = kNoAddress; std::string text, comment; };
    /// Up to 4096 rows from `start` on. A row of a DEX method is one instruction, and the rows end with the method.
    std::vector<ListingRow> programListing(Address start, size_t limit);
    /// Where a listing has to start to show up to `rows` rows before the one at `address`.
    Address listingStartBefore(Address address, size_t rows) const;
    /// Sections, imports, exports, labels, user names, bookmarks and types: one tab-separated row each,
    /// with the kind of the row in the first field. `piece` rows have the entry of a function whose code does
    /// not run on from there, with the start and the end of each part. `omitted` rows count what did not fit.
    std::string outlineText() const;
    /// For each function entry that something refers to: the entry, the number of references and the
    /// first of them as `from kind [caller]`, where the kind is c, j or * for a pointer in the data.
    std::string entryReferencesText() const;
    std::string searchText(const std::string& query, size_t limit = 500, const cancellation::Probe& stop = {});
    std::string referencesText(Address address);
    std::string debugInfoText() const { return dwarfReportText(debugInfo_); }
    Status importExternalDebug(const std::string& path, bool allowUnverified = false);
    const std::string& externalDebugDigest() const { return externalDebugDigest_; }

    /// A path that debug/source metadata *offers*, but that no open ever follows.
    ///
    /// The name is untrusted text from inside the file. `resolved` is a lexical
    /// normalisation, never a lookup: it is a candidate that may be anchored to
    /// the chosen input's directory only while `absolute` and `escaped` are both
    /// false, and `exists` is a plain `stat` on the normalised text either way.
    /// Building a suggestion opens nothing and parses nothing, so a suggestion can
    /// appear without its content ever being touched.
    struct PathSuggestion {
        enum class Kind { kDebuglink, kBuildId, kPdb, kNeeded, kCompDir };
        Kind kind = Kind::kDebuglink;
        std::string name;      // verbatim, bounded, exactly as stored in the input
        std::string resolved;  // lexically normalised candidate; anchored only when neither flag is set
        std::string reason;    // why the candidate is not anchored, for the diagnostics log
        bool absolute = false;
        bool escaped = false;  // `..` climbed out of the input directory
        bool exists = false;   // stat only, evaluated after resolution
    };
    /// Debug/source path suggestions for the open input, deduplicated and capped.
    /// The order is stable: debuglink, build-ID, PDB, `DT_NEEDED`, compile directory.
    std::vector<PathSuggestion> debugPathSuggestions() const;
    /// Every source place that the debug data gives, joined with " or " when it disagrees.
    std::string sourceLocationText(Address address) const;
    /// Folders the user chose for recorded source paths. They stay on this device, next to
    /// the project, and are not part of a project archive. An empty `to` removes a rule.
    const std::vector<SourceRoot>& sourceRoots() const { return sourceRoots_; }
    Status setSourceRoot(const std::string& from, const std::string& to);
    /// One line per place: line, column, recorded file, chosen folder and path in it.
    std::string sourceNavigationText(Address address) const;
    std::string sourceLinesText(const std::string& file, u32 line) const;
    /// The line and its surroundings from the mapped file, or why there is no text.
    std::string sourceExcerpt(Address address, u32 context) const;
    Status runScript(const std::string& source,bool allowEdits,std::string* output);
    Status assembleAt(Address address,const std::string& source,bool apply,std::string* bytes);
    Status loadPlugin(const std::string& path,bool trustNativeCode) {auto status=plugins_.load(path,trustNativeCode);if(status.ok())plugins_.bindProject(program_.path());return status;}
    Status loadPluginDescriptor(int fd,bool trustNativeCode) { if(fd<0)return Status::error(ErrorCode::kBadFormat,"invalid plugin descriptor");auto status=plugins_.load("/proc/self/fd/"+std::to_string(fd),trustNativeCode,fd);if(status.ok())plugins_.bindProject(program_.path());return status; }
    std::string pluginCommandsText() const { return plugins_.commandsText(); }
    /// Revokes one loaded plugin (command/pass/observer) or forgets one preview.
    Status unloadPlugin(const std::string& id) {auto status=plugins_.unload(id);if(status.ok())plugins_.bindProject(program_.path());return status;}
    /// Plugins the killed process had loaded and this one did not reload.
    std::string pluginRecoveryText() const { return plugins_.recoveryText(); }
    /// Why plugin-produced decodes, IR, types and edits were refused.
    std::string pluginDiagnosticsText() const { return plugins_.diagnosticsText(); }
    Status runPlugin(const std::string& command,const std::string& arguments,bool allowEdits,std::string* output) {
        auto status = plugins_.run(*this, command, arguments, allowEdits, output);
        if (status.code() == ErrorCode::kCancelled) clearCancel();
        return status;
    }
    Status connectDebugger(const std::string& host,u32 port,bool dap,bool allowPlaintextRemote);
    Status debuggerCommand(const std::string& operation,Address address,u64 value,std::string* output);
    /// The transport state, so a caller can assert that opening a file never
    /// connected a socket.
    const DebuggerSnapshot& debuggerSnapshot() const { return debugger_.snapshot(); }
    // The second Program stays independent; only explicitly confirmed pairs may
    // transfer annotations, and only after a separate preview/apply action.
    // Preview-named manual candidates become applicable only when the caller
    // accepts them, which is what `--accept-candidates` does.
    Status openComparison(const std::string& path,const std::string& projectPath,
                          Arch rawArch=Arch::kUnknown,Address base=0,Address entry=0,bool machOSlice=false);
    Status comparisonCommand(const std::string& operation,Address source,Address target,
                             const std::string& path,std::string* output,bool acceptCandidates=false);

    /// Renders one instruction's text. Uses a session-owned disassembler so the
    /// listing does not pay for opening a Capstone handle per screenful.
    bool renderInstruction(Address addr, DecodedInsn* out);

    /// A comment for the listing's right-hand column: the resolved name of a
    /// branch or call target, when there is one.
    std::string commentFor(const InsnRecord& record) const;

    /// All warnings from every stage, for the analysis log the user can read.
    std::vector<std::string> allWarnings() const;

    /// Lift or decompile a function on demand. Only its rendered output is
    /// admitted to the navigation cache, with a separate budget for each pane.
    std::string irTextFor(Address address, RenderUse use = RenderUse::kNavigation);
    std::string decompiledCFor(Address address, RenderUse use = RenderUse::kNavigation);
    DecompileReport decompileReportFor(Address address, RenderUse use = RenderUse::kNavigation);

    /// The support-matrix cell this image maps to, for one analysis.
    ///
    /// Completeness is per analysis and per contract, never a verdict on the
    /// file: the same input can be complete for listing and partial for
    /// decompilation. Unlisted inputs resolve to the explicit "unlisted" cell
    /// rather than borrowing a neighbour's.
    CompletenessScope completenessScope(const std::string& analysis) const;

    /// The mirrored profile table as text: `format arch order profile contract
    /// decompileCell listingCell`, one row per line. Exists so a test can catch
    /// drift between the mirror and docs/production/support-matrix.json.
    static std::string contractProfilesText();

    /// The decompilation completeness of `address` as JSON for automation:
    /// state, analysis, profile, cell, contract and reason, one object per
    /// (analysis, cell) pair. A consumer never has to parse the prose header.
    std::string completenessJsonText(Address address);

    /// The JSON export's own verdict, which is a discovery verdict: the export
    /// lists what discovery found and never claims the decompiler finished.
    Completeness exportCompleteness() const;
    /// A compact, line-oriented CFG representation consumed by the Android
    /// graph view. One line is `id start end successor...`.
    std::string cfgTextFor(Address address, RenderUse use = RenderUse::kNavigation);

    /// Lifter coverage across the program: how much of it became real IR rather
    /// than intrinsics, and which opcodes account for the rest.
    ///
    /// This is the IR pane's whole-program view. It exists because "how far can I
    /// trust the output" is the first question about a decompiler, and the answer is
    /// a property of the program, not of one function.
    std::string programCoverageText();

    /// Which functions write the most, program-wide — the Writes pane's
    /// whole-program view.
    std::string programWriteSummaryText();

    /// The program as a C header: one prototype per function.
    ///
    /// This is the pseudo-C pane's whole-program view, and it is the only one that
    /// is actually C. Signatures come from the emitter rather than being rebuilt
    /// here, so a prototype says exactly what the decompiled body would say.
    ///
    /// Its own pass, not the one behind coverage and writes: this needs full
    /// decompilation per function, and folding that in would make the two cheap
    /// reports wait for it.
    std::string programPrototypesText();

    /// Where the function containing `address` writes, as a text map.
    ///
    /// Every store is decomposed into a base and a byte offset, grouped by base and
    /// rendered with a density bar per slot. What this answers is "what does this
    /// function actually modify" — the question that separates a pure helper from
    /// something with side effects, and that tells you which struct fields an
    /// initialiser fills in.
    ///
    /// Counts are static: how many store instructions target a slot, not how many
    /// times one executes. A store inside a loop counts once.
    std::string writeMapText(Address address);

    /// Who calls the function containing `address`, and who it calls.
    ///
    /// Callers come with the address of the call itself, not just the calling
    /// function's name: "reached from somewhere in sub_1234" is a much weaker answer
    /// than an address you can jump to. Direct calls only, so an indirect caller is
    /// absent rather than guessed — and the count of indirect calls in the program is
    /// reported so the absence is visible.
    std::string xrefsText(Address address);

    /// The analysis as JSON: functions, call edges and recovered types.
    ///
    /// Versioned on purpose. This is the format another tool reads, so its shape is a
    /// promise: `schema` is bumped whenever a field changes meaning, and a consumer
    /// that checks it can refuse a file it does not understand instead of
    /// misreading one. Addresses are decimal numbers rather than hex strings —
    /// every JSON parser agrees on numbers, none agree on how to unquote "0x1a".
    static constexpr int kJsonSchema = 1;
    std::string exportJsonText();

    /// Every printable string in the image, with its address and the segment it
    /// lives in — .rodata, mostly.
    ///
    /// Making strings resolvable inside pseudo-C is not the same as making them
    /// browsable, and reading the strings is the first thing anyone does to an
    /// unfamiliar binary. Pass a function's address to list only the strings that
    /// function refers to, or 0 for the whole image.
    std::string stringsText(Address functionAddress);

    /// Resolves a table of 32-bit self-relative offsets at `base` into the strings
    /// it points at, one "index -> literal" line each, or empty when `base` holds no
    /// such table. Stops at the first entry that is not a string, so the table's own
    /// contents decide its length.
    std::string offsetTableText(Address base) const;

    /// The text at `address` as a C literal, or empty when the address does not hold one: bytes, or 16-bit characters as
    /// u"...". See ImageText for what counts as a text.
    std::string stringAt(Address address) const;

    /// False for code and for the tables of the file, which hold no text.
    bool canHoldText(Address address) const;

    /// The whole program's call graph, in the same line-oriented shape:
    /// `index entry callee...`, where `index` and each `callee` are positions in
    /// the function list the caller already holds.
    ///
    /// Indices rather than names or addresses because the UI has paged the function
    /// table across already; sending names again would put a megabyte of duplicated
    /// strings through JNI to say something the caller can look up locally.
    ///
    /// Built from `Function::callees`, so it covers direct calls only. An indirect
    /// call is absent from the graph rather than guessed at.
    std::string callGraphText() const;

    /// Requests cooperative cancellation. The mapped file and native object
    /// remain alive until the worker has returned, so cancellation cannot race
    /// a JNI call with Session destruction.
    void requestCancel() { cancel_.store(true, std::memory_order_relaxed); }
    /// Worker only, after detaching the edit's Stop action. A request may have
    /// arrived after the last checkpoint or while the edit was being rejected.
    void finishEditCancellation() { clearCancel(); }
    bool cancellationRequested() const { return cancel_.load(std::memory_order_relaxed); }

private:
    MemoryFunctionResolver decompilerMemoryFunctions();
    /// The body of a callee or caller as the memory model reads it. It follows from the bytes
    /// and the analysis alone, so every edit of them and every analysis drops the kept ones.
    std::shared_ptr<const SsaFunction> memoryBody(Address target, Lifter* lifter);
    std::shared_ptr<const SsaFunction> buildMemoryBody(Address target, Lifter* lifter);
    /// Another function as the decompiler sees it: the same control flow, normalized and not simplified.
    bool liftBody(const Function& function, Lifter* lifter, IrFunction* output) const;
    /// The same, or null. One text asks for the registers, the signature and the memory of a callee.
    std::shared_ptr<const IrFunction> liftedBody(const Function& function, Lifter* lifter);
    struct LiftedBodies {
        struct Body { std::shared_ptr<const IrFunction> code; u64 used = 0; };
        std::map<Address, Body> functions;
        size_t instructions = 0;
        u64 clock = 0;
    };
    LiftedBodies liftedBodies_;
    /// How the arguments of undeclared callees are found. What a function reads follows from the
    /// code and the declarations, so it is dropped together with the memory bodies.
    bool unnamedOnStack() const;
    std::string formatText(Address address) const;
    CallSignatureOptions callSignatures();
    SignatureFacts signatureFacts(Address target, Lifter* lifter);
    std::map<Address, SignatureFacts> signatureFacts_;
    /// What came out for a callee when its own callees were followed, and all functions it rests on. They
    /// count against the bound of a text as if it had asked for them itself.
    struct CalleeAnswers {
        template <typename Answer> struct Kept { Answer answer{}; std::vector<Address> asked; };
        std::map<Address, Kept<CalleeSignature>> signatures;
        std::map<Address, Kept<ResultKind>> results;
        size_t asked = 0;  // In all of them.
    };
    CalleeAnswers calleeAnswers_;
    /// prototypeAt() for the texts of an analyzed program, which ask for the same functions again and again.
    const UserPrototype& declarationAt(Address address) const;
    mutable std::map<Address, UserPrototype> declarations_;
    CallEffect callEffect(Address target, u64 always, u64 ifCheck, Lifter* lifter);
    std::map<Address, RegisterEffects> registerEffects_;
    struct MemoryBodies {
        struct Body {
            std::shared_ptr<const SsaFunction> function;  // Null for a function that is refused.
            u64 used = 0;                                 // The last decompilation that asked.
        };
        std::map<Address, Body> functions;
        size_t instructions = 0;
        u64 run = 0;
        std::shared_ptr<CalleeCache> known;           // What was found out about them.
        void clear() { functions.clear(); instructions = 0; known.reset(); }
    };
    MemoryBodies memoryBodies_;
    /// Forgets what was derived from other functions: invalidation::Artifact::kCalleeFacts. Every analysis does, too.
    void dropDerivedBodies() {
        memoryBodies_.clear(); liftedBodies_ = {}; signatureFacts_.clear(); calleeAnswers_ = {}; declarations_.clear(); registerEffects_.clear();
        importRemovals_.reset(); contracts_ = {};
    }
    /// What was found out after somebody asked to stop can lack something.
    void clearCancel() { if (cancel_.exchange(false)) dropDerivedBodies(); }
    /// The declared types in C. Every text starts with them, and they rarely change.
    struct TypeHeader {
        std::shared_ptr<const void> types;
        std::string text;
        bool valid = false;
    };
    TypeHeader typeHeader_;
    /// The calling convention model with the contracts of this image's imports.
    MemoryAnalysisOptions decompilerMemoryModel(const MemoryFunctionResolver& functions);
    void notifyPluginEvent(u32 kind,Address address,const std::string& detail);
    /// Per-record validation of one edit against a tentative overlay and type
    /// model. Stateless rules live here so a batch validates every record before
    /// anything is committed; the caller owns the overlay it is handed.
    Status validateAnnotation(const EditRequest& edit, std::vector<ProgramAnnotation>& overlay,
                              const DataTypeManager& types);
    std::vector<std::string> pluginEventWarnings_;
    /// Gives transfers that leave the body their meaning once every function is known:
    /// calls that do not return end their block, proved tail branches call and return.
    void lowerExits(IrFunction* ir) const;
    /// addCalleeCleanup() with everything that the program says about the callees.
    void cleanUpBehindCalls(IrFunction* ir) const;
    /// The bytes that a callee takes off the stack of 32-bit x86, or -1 when nothing in the program says it.
    i64 removedArguments(Address target) const;
    CalleeStack calleeStackAt(Address target) const;
    CalleeStack knownCalleeStack(Address target) const;
    /// What the code around the calls of an import shows. `further` rounds use what that says about other imports.
    StackRemoval importRemoval(Address slot, unsigned further) const;
    std::shared_ptr<const StackBalance> callerBalance(const Function& caller) const;
    /// Follows from the code and the declarations, and is dropped with the memory bodies.
    struct ImportRemovals {
        std::map<Address, CalleeStack> known;
        bool indexed = false;
        std::map<Address, std::vector<const Function*>> callers;  // By slot. The shortest ones first.
        std::map<Address, std::shared_ptr<const StackBalance>> balances;
        std::map<std::pair<Address, unsigned>, StackRemoval> removals;
        Lifter lifter;
    };
    mutable std::unique_ptr<ImportRemovals> importRemovals_;
    /// The slot through which the call or jump at `site` reaches an import, or kNoAddress.
    Address importSlotAt(Address function, Address site) const;
    /// See Function::leavesFor(). The jump of a stub leaves for the function of this file behind it.
    Address leavesFor(Address function, Address site) const;
    /// True when nothing comes back from the transfer at `site` of `function` to a function or import.
    bool neverReturns(Address function, Address site, Address target) const;
    /// The library contracts of this image for calls lowered by lowerExits(): the address of a slot
    /// is a call target there.
    MemoryContractResolver importContracts() const;
    mutable MemoryContractResolver contracts_;  // Dropped with the memory bodies.
    Status prepareLocalSsa(Address function,SsaFunction* output);
    /// Calls `visit` with the SSA form in which Mint 0.9 numbered the variables of the function at
    /// `entry`, once for each shape that function can have had, until it returns true.
    void release09Ssa(const Function& function,Address entry,const std::function<bool(const SsaFunction&)>& visit);
    /// The present identities of the variables that 0.9 named in `edits` for its function at `at`.
    /// `function` holds this address now, and `present` is its form.
    std::map<std::string,std::string> release09Names(const Function& function,Address at,const std::vector<LocalVariableEdit>& edits,
                                                     const SsaFunction& present);
    /// Brings what the user named in 0.9 to where it is now, in memory. A variable name that finds no
    /// variable stays in the project as it is, and recoveryText() tells about it.
    void carryOverNames();
    /// Moves the name, the prototype and the comment of a function that 0.9 began too late to its start.
    size_t carryOverFunctions();
    std::string namesNote_;
    std::vector<DebugLocal> debugLocals(Address function) const;
    Program program_;
    PluginManager plugins_;
    DebuggerClient debugger_;
    std::unique_ptr<Session> comparison_;
    TrackingState tracking_;
    InterproceduralPrototypeReport prototypeEvidence_;
    bool prototypeEvidenceBuilt_ = false;
    size_t prototypeEvidenceExcluded_ = 0;
    SignatureLibrary signatures_;
    DwarfReport debugInfo_;
    std::string externalDebugDigest_;
    std::vector<SourceRoot> sourceRoots_;
    Status restoreSourceRoots(const std::string& projectPath);
    Status restoreExternalDebug(const std::string& projectPath);
    void loadDebugInfo();
    void readOwnDebugInfo();  ///< What the file itself has, instead of an external debug file.
    DataTypeManager importedDebugTypes() const;
    void buildReferences();
    Program::ReferenceGroup functionReferences(const Function& function);
    Program::ReferenceGroup globalReferences() const;
    void refreshReferences(const std::vector<CodeAnalyzer::AddressRange>& dirty);
    size_t referenceGroupsUpdated_ = 0;
    Status applyUserModel();
    CodeAnalyzer::Options analysisOptions();
    std::string analysisDependencyKey() const;
    bool restoreAnalysisCache(const CodeAnalyzer::Options& options);
    void saveAnalysisCache();
    Status updateAfterEdit(const std::vector<ProgramAnnotation>& before, ElfImage* prepared = nullptr);
    // Derived-artifact freshness. The epoch is the identity a cached rendering is
    // keyed to; invalidation bumps it, a rebuild stores it. Disabling the table
    // leaves the epoch alone, which is what makes a stale rendering observable.
    std::array<u64, invalidation::kArtifactCount> artifactEpoch_{};
    std::array<std::string, invalidation::kArtifactCount> artifactCause_;
    std::array<u64, invalidation::kArtifactCount> artifactStaleAt_{};
    std::array<u64, invalidation::kArtifactCount> artifactBuiltAt_{};
    std::array<bool, invalidation::kArtifactCount> artifactStale_{};
    std::array<u64, invalidation::kArtifactCount> artifactBuilds_{};
    // Function-scoped rows name the affected functions instead of the whole
    // artifact, so the rendering of an untouched function stays a cache hit.
    std::array<std::vector<Address>, invalidation::kArtifactCount> artifactStaleFunctions_;
    void invalidateArtifacts(const std::string& kind, Address address = kNoAddress, size_t patchLength = 0);
    void invalidateAllArtifacts(const std::string& cause);
    /// Discovery, references, summaries, bindings and case tables are produced by
    /// the analysis itself, so a completed run makes them current. IR, SSA, CFG and
    /// pseudo-C are rendered lazily and stay stale until they are read.
    void markAnalysisArtifactsCurrent();
    void markArtifactCurrent(invalidation::Artifact artifact, Address function = kNoAddress);
    bool artifactStale(invalidation::Artifact artifact) const {
        return artifactStale_[static_cast<size_t>(artifact)];
    }
    bool artifactStaleFor(invalidation::Artifact artifact, Address function) const {
        return artifactStale(artifact) && artifactStaleAt(artifact, function);
    }
    bool artifactStaleAt(invalidation::Artifact artifact, Address function) const {
        const auto& stale = artifactStaleFunctions_[static_cast<size_t>(artifact)];
        return stale.empty() || std::find(stale.begin(), stale.end(), function) != stale.end();
    }
    u64 artifactEpoch(invalidation::Artifact artifact) const {
        return artifactEpoch_[static_cast<size_t>(artifact)];
    }
    /// Rendered artifacts are rebuilt on demand and only their rendering is kept;
    /// the analysis they came from is never cached here.
    RenderCache<std::string> renderedIr_;
    RenderCache<std::string> renderedCfg_;
    RenderCache<DecompileReport> renderedReports_;
    std::map<std::string, bool> analysisOverrides_;
    std::vector<ListingRow> dexListing(Address start, size_t limit) const;
    std::string nameOfDexMethod(Address address) const;
    std::string renderIr(Address address);
    std::string renderCfg(Address address);
    DecompileReport renderReport(Address address);
    /// updateAfterEdit plus the host-test injection point that can refuse the
    /// derived publication of an already committed revision.
    Status refreshAfterCommit(const std::string& stage, const std::vector<ProgramAnnotation>& before,
                              ElfImage* prepared);
    /// Restores the previous revision after a failed derived publication and
    /// returns the original cause with a note. See editAnnotation.
    Status rollbackEdit(const Program::Checkpoint& checkpoint, Status cause);
    /// Restores the previously bound Program after a failed import (attachProject)
    /// and returns the original cause with a note.
    Status rollbackImport(const std::string& previousPath, Status cause);
    Status prepareUserImage(const std::vector<ProgramAnnotation>& annotations, const DataTypeManager& types,
                            ElfImage* result, SignatureLibrary* signatures = nullptr) const;
    u64 dataSize(Address address, const std::string& type, const DataTypeManager& types) const;
    Status finishOpen();
    Status analyzeImpl(const cancellation::Probe& stop, bool refreshCurrent);
    void beginOpen();

    MappedFile file_;
    ElfImage image_;
    CodeAnalyzer analyzer_;
    Disassembler renderer_;
    Lifter lifter_;
    DexImage dex_;
    ZipReader zip_;
    /// Both whole-program reports come from one pass over every function, because
    /// lifting the program is the expensive part and doing it twice to answer two
    /// questions about the same pass would be waste the user waits through.
    struct ProgramReport {
        bool built = false;
        std::string coverage;
        std::string writes;
        bool prototypesBuilt = false;
        std::string prototypes;
    };
    ProgramReport programReport_;
    void buildProgramReport();
    void buildPrototypes();

    std::vector<u8> dexStorage_;
    std::vector<DetectorFinding> detectorFindings_;
    InputKind kind_ = InputKind::kElf;
    std::atomic_bool cancel_{false};
    std::atomic_int progress_{0};
    std::atomic<AnalysisPhase> analysisPhase_{AnalysisPhase::kIdle};
    bool loaded_ = false;
    bool analyzed_ = false;
    std::string analysisCachePath_;
    bool allowCacheRestore_ = true;
    std::string analysisMode_ = "none", analysisReason_, analysisCacheDiagnostic_;
    /// Leftovers of unpublished saves/cache writes, noted when a Project is
    /// bound. Session-only: a rescan replaces it, nothing is ever deleted.
    std::vector<std::string> interrupted_;
    size_t analysisFunctionsUpdated_ = 0;
};

}  // namespace mint
