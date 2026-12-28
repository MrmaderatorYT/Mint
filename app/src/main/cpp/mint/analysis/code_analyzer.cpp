#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/address_entries.h"
#include "mint/analysis/callee_cleanup.h"
#include "mint/analysis/no_return.h"
#include "mint/analysis/guarded_switch.h"
#include "mint/analysis/label_tables.h"
#include "mint/base/analysis_budget.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <set>
#include <utility>

#include "mint/base/cancellation.h"
#include "mint/base/log.h"
#include "mint/analysis/unwind_roots.h"
#include "mint/ir/lifter.h"
#include "mint/ir/normalize.h"
#include "mint/ir/tail_call_analysis.h"
#include "mint/ir/tail_exits.h"
#include "mint/ssa/ssa_builder.h"

namespace mint {
namespace {

const std::vector<Address> kNoCallers;

/// A JNI entry point is reachable only from the Java side, so nothing in the
/// native image calls it and descent would never find it. For an APK these are
/// often the only interesting roots, so they are recognised by name.
bool isJniExport(const std::string& name) {
    if (name == "JNI_OnLoad" || name == "JNI_OnUnload") return true;
    return name.compare(0, 5, "Java_") == 0;
}

/// The pointer that an x86 instruction takes its target from, when it holds the address.
bool x86PointerSlot(const ElfImage& image, const InsnRecord& record, Address* found) {
    if ((image.arch() != Arch::kX86_64 && image.arch() != Arch::kX86_32) ||
        (record.flow != FlowKind::kIndirectCall && record.flow != FlowKind::kIndirectJump)) return false;
    const ByteView bytes = image.memory().viewAt(record.address, record.size);
    u8 opcode = 0, modrm = 0;
    size_t prefix = 0;
    if (record.size == 7) {
        u8 rex = 0;
        if (!bytes.byteAt(0, &rex) || rex != 0x48) return false;
        prefix = 1;
    } else if (record.size != 6) return false;
    if (!bytes.byteAt(prefix, &opcode) || opcode != 0xff ||
        !bytes.byteAt(prefix + 1, &modrm) ||
        modrm != (record.flow == FlowKind::kIndirectJump ? 0x25 : 0x15)) return false;
    i32 displacement = 0;
    if (!bytes.read(prefix + 2, &displacement)) return false;
    Address slot = image.arch() == Arch::kX86_32 ? static_cast<u32>(displacement) : record.next();
    if (image.arch() == Arch::kX86_32) {
        // IA-32 mod=00,r/m=101 is an absolute disp32 slot, not RIP-relative.
    } else if (displacement >= 0) {
        if (slot > std::numeric_limits<Address>::max() - static_cast<u32>(displacement)) return false;
        slot += static_cast<u32>(displacement);
    } else {
        const u64 magnitude = static_cast<u64>(-static_cast<i64>(displacement));
        if (slot < magnitude) return false;
        slot -= magnitude;
    }
    *found = slot;
    return true;
}

/// A RIP-relative branch through an immutable pointer slot is independent of
/// register state and predecessor paths. Mutable GOT/function-pointer slots
/// cannot prove a target because runtime writes may replace their value.
bool recoverImmutableX86Pointer(const ElfImage& image, const InsnRecord& record,
                                Address* target) {
    Address slot = kNoAddress;
    if (!x86PointerSlot(image, record, &slot) || slot == image.memory().guardDispatchSlot()) return false;
    const MemorySegment* segment = image.memory().segmentAt(slot);
    if (segment == nullptr || segment->writable() ||
        image.memory().viewAt(slot, image.pointerSize()).size() != image.pointerSize() ||
        !image.resolvePointer(slot, target)) return false;
    return image.memory().isExecutable(*target);
}

}  // namespace

Address Function::leavesFor(Address branch) const {
    const auto jump = std::find_if(resolvedIndirectJumps.begin(), resolvedIndirectJumps.end(), [&](const auto& item) { return item.branch == branch; });
    if (jump == resolvedIndirectJumps.end() || !jump->targetsProven || jump->targets.size() != 1 ||
        std::binary_search(instructions.begin(), instructions.end(), jump->targets[0])) return kNoAddress;
    return jump->targets[0];
}

const char* functionOriginName(FunctionOrigin origin) {
    switch (origin) {
        case FunctionOrigin::kEntryPoint: return "entry-point";
        case FunctionOrigin::kSymbol: return "symbol";
        case FunctionOrigin::kInitializer: return "initializer";
        case FunctionOrigin::kCallTarget: return "call-target";
        case FunctionOrigin::kPltStub: return "plt-stub";
        case FunctionOrigin::kJniExport: return "jni-export";
        case FunctionOrigin::kUser: return "user";
        case FunctionOrigin::kUnwind: return "unwind";
        case FunctionOrigin::kRelocation: return "relocation";
        case FunctionOrigin::kLinearSweep: return "linear-sweep";
        case FunctionOrigin::kDwarf: return "dwarf";
        case FunctionOrigin::kAddress: return "address";
    }
    return "?";
}

const char* entryEvidenceName(EntryEvidence evidence) {
    switch (evidence) {
        case EntryEvidence::kProven: return "proven";
        case EntryEvidence::kCandidate: return "candidate";
        case EntryEvidence::kShared: return "shared";
        case EntryEvidence::kTailExit: return "tail-exit";
        case EntryEvidence::kLooksLikeData: return "data?";
    }
    return "?";
}

void CodeAnalyzer::addWarning(std::string message) {
    if (warnings_.size() < 256) warnings_.push_back(std::move(message));
}

void CodeAnalyzer::publishWarnings() {
    std::sort(warnings_.begin(), warnings_.end());
    if (warnings_.size() > 256) warnings_.resize(256);
}

void CodeAnalyzer::seedRoot(Address addr, FunctionOrigin origin, std::string name,
                            std::vector<Root>* roots, Arch mode) {
    if (addr == kNoAddress) return;
    if (imageArch_ == Arch::kArm32 || imageArch_ == Arch::kThumb) {
        if (addr & 1) mode = Arch::kThumb;
        addr &= ~Address{1};
        if (mode == Arch::kUnknown) {
            const auto hint = branchModeHints_.find(addr);
            if (hint != branchModeHints_.end()) mode = hint->second;
        }
    }
    if (!knownEntries_.insert(addr).second) return;
    roots->push_back(Root{addr, origin, std::move(name), mode});
}

void CodeAnalyzer::collectRoots(const ElfImage& image, const Options& options,
                               std::vector<Root>* roots) {
    for (Address address : debugFunctionEntries_) {
        functionBoundaries_.insert(address);
        seedRoot(address, FunctionOrigin::kDwarf, image.describeAddress(address), roots);
    }
    // Order matters only for naming: whichever origin claims an address first
    // keeps it, so the more informative origins go first.
    if (image.entryPoint() != 0 || image.format() == ImageFormat::kRaw) {
        functionBoundaries_.insert(image.entryPoint());
        std::string name="_start";
        for(const auto& symbol:image.symbols())if(symbol.isFunction() && !symbol.undefined && image.canonicalAddress(symbol.value)==image.entryPoint()){name=symbol.name;break;}
        seedRoot(image.entryPoint(), FunctionOrigin::kEntryPoint, std::move(name), roots);
    }

    // Initialisers before everything else. These run before any Java code touches
    // the library, which is why packers and anti-debug checks live here, and they
    // are the roots a user most wants to see first.
    for (Address pointer : image.initializers()) {
        const Address addr = image.canonicalAddress(pointer);
        functionBoundaries_.insert(addr);
        std::string name = image.describeAddress(addr);
        seedRoot(pointer, FunctionOrigin::kInitializer, std::move(name), roots, image.calledArchitecture(pointer));
    }
    for (Address pointer : image.finalizers()) {
        const Address addr = image.canonicalAddress(pointer);
        functionBoundaries_.insert(addr);
        std::string name = image.describeAddress(addr);
        seedRoot(pointer, FunctionOrigin::kInitializer, std::move(name), roots, image.calledArchitecture(pointer));
    }

    std::map<Address, Address> symbolEnds;
    for (const ElfSymbol& symbol : image.symbols()) {
        cancellation::checkpoint();
        if (!symbol.isFunction() || symbol.undefined) continue;
        if (symbol.value == 0 && !image.memory().isExecutable(0)) continue;
        if (!image.memory().isExecutable(symbol.value)) continue;
        if (labels_.count(symbol.value) != 0) continue;

        functionBoundaries_.insert(symbol.value);
        if (symbol.size != 0 && symbol.size <= std::numeric_limits<Address>::max() - symbol.value) {
            Address& end = symbolEnds[image.canonicalAddress(symbol.value)];
            end = std::max(end, image.canonicalAddress(symbol.value) + symbol.size);
        }

        const FunctionOrigin origin = isJniExport(symbol.name)
                                          ? FunctionOrigin::kJniExport
                                          : FunctionOrigin::kSymbol;
        seedRoot(symbol.value, origin, symbol.name, roots);
    }
    symbolExtents_.clear();
    for (const auto& [start, end] : symbolEnds) symbolExtents_.push_back({start, end});

    // PLT stubs are real code and the listing should name them, but they are a
    // handful of instructions of linker glue, so they are seeded last and never
    // treated as interesting.
    //
    // They must be boundaries. A tail call to an imported function compiles to a
    // plain branch into a PLT stub, and without a boundary here the descent walks
    // into the stub and appends its instructions to the caller — which is exactly
    // the systematic overrun the symbol-extent check caught.
    for (const auto& stub : image.pltStubs()) {
        functionBoundaries_.insert(stub.first);
        seedRoot(stub.first, FunctionOrigin::kPltStub, stub.second + "@plt", roots);
    }

    std::vector<std::string> unwindWarnings;
    // Frames are parsed once here and reused for roots and LSDA evidence: the
    // exception path must not re-walk .eh_frame on every feature that needs it.
    const auto unwindFrames = collectUnwindFrames(image, options.maxFunctions, &unwindWarnings);
    exceptionEvidence_ = inspectExceptionEvidence(image, unwindFrames, options.maxFunctions,
                                                  &unwindWarnings);
    for (const UnwindFrame& frame : unwindFrames) {
        if (frame.lsda == 0) continue; // Only LSDA-bearing frames bound a pad walk.
        exceptionFrames_.emplace(image.canonicalAddress(frame.entry), frame);
    }
    for (const UnwindFunctionRoot& unwind :
         collectUnwindRoots(image, options.maxFunctions, &unwindWarnings)) {
        cancellation::checkpoint();
        const Address address = image.canonicalAddress(unwind.entry);
        ArchitectureDescription description;
        if (excluded(address) || !architectureDescription(image.architectureAt(unwind.entry), &description) ||
            address % description.instructionAlignment != 0) continue;
        functionBoundaries_.insert(address);
        seedRoot(unwind.entry, FunctionOrigin::kUnwind,
                 image.describeAddress(unwind.entry), roots);
    }
    // An ARM program has another table. findCode() takes these functions after all others, whose modes tell theirs.
    std::unordered_map<Address, bool> listed;  // Whether the entry unwinds.
    for (const ArmUnwindEntry& entry : collectArmUnwindEntries(image, options.maxFunctions, &unwindWarnings)) {
        listed.emplace(image.canonicalAddress(entry.start), entry.unwinds);
        if (!entry.unwinds) { unwindMarks_.push_back(entry); continue; }
        functionBoundaries_.insert(image.canonicalAddress(entry.start));
        unwindStarts_.push_back(entry.start);
    }
    for (std::string& warning : unwindWarnings) addWarning(std::move(warning));
    size_t runtimeRoots=0;
    for(const auto& runtime:image.runtimeFunctions()) {
        cancellation::checkpoint();
        if(runtimeRoots>=options.maxFunctions){budget::note(warnings_, "runtime roots " + std::to_string(options.maxFunctions));break;}
        const auto address=image.canonicalAddress(runtime.start);ArchitectureDescription description;
        if(runtime.end<=runtime.start || excluded(address) || !image.memory().isExecutable(address) ||
           !architectureDescription(image.architectureAt(runtime.start),&description) || address%description.instructionAlignment)continue;
        functionBoundaries_.insert(address);
        if(image.memory().isExecutable(runtime.end-1))functionBoundaries_.insert(runtime.end);
        seedRoot(runtime.start,FunctionOrigin::kUnwind,image.describeAddress(runtime.start),roots);++runtimeRoots;
    }

    // Only pointer-valued relocations are roots. Reading an arbitrary PC32
    // instruction operand as a 64-bit pointer can invent plausible addresses.
    // Defined function symbols referenced by any relocation are safe seeds too.
    // A pointer strictly inside one function's unwind range or symbol is a label
    // of that function (a computed goto table), not an entry: seeding it would cut
    // the body apart at every case. A direct call or a symbol still makes it one.
    unwindExtents_.clear();
    for (const UnwindFrame& frame : unwindFrames)
        if (frame.end > frame.entry) unwindExtents_.push_back({image.canonicalAddress(frame.entry), frame.end});
    // Compact unwind information of Mach-O joins neighbours that unwind alike, so its ranges say nothing here.
    if (image.format() == ImageFormat::kPe64)
        for (const RuntimeFunction& runtime : image.runtimeFunctions())
            if (runtime.end > runtime.start) unwindExtents_.push_back({runtime.start, runtime.end});
    std::sort(unwindExtents_.begin(), unwindExtents_.end(),
              [](const AddressRange& a, const AddressRange& b) { return a.start < b.start; });
    size_t relocationRoots = 0;
    for (const ElfRelocation& relocation : image.relocations()) {
        cancellation::checkpoint();
        if (relocationRoots >= options.maxFunctions) {
            budget::note(warnings_, "relocation roots " + std::to_string(options.maxFunctions));
            break;
        }
        const ElfSymbol* symbol = relocation.symbolName.empty()
            ? nullptr : image.findSymbol(relocation.symbolName);
        Address target = 0;
        const bool definedFunction = symbol != nullptr && !symbol->undefined &&
                                     symbol->isFunction() && relocation.addend == 0;
        const bool pointerRelocation = (image.format() == ImageFormat::kElf64 || image.format() == ImageFormat::kElf32) && holdsPointer(image, relocation);
        if (definedFunction) target = symbol->value;
        else if (!pointerRelocation || !image.resolvePointer(relocation.offset, &target)) continue;
        const Address canonical = image.canonicalAddress(target);
        ArchitectureDescription description;
        if (!(definedFunction ? image.memory().isExecutable(canonical) : image.holdsCode(canonical)) || excluded(canonical) ||
            !architectureDescription(image.architectureAt(target), &description) || canonical % description.instructionAlignment != 0) continue;
        if (!definedFunction && functionBoundaries_.count(canonical) == 0 && (insideExtent(canonical) || labels_.count(canonical) != 0)) continue;
        functionBoundaries_.insert(canonical);
        if (knownEntries_.count(canonical) == 0) {
            const auto entry = listed.find(canonical);
            const bool unwinds = entry != listed.end() && entry->second;
            seedRoot(target, unwinds ? FunctionOrigin::kUnwind : FunctionOrigin::kRelocation, image.describeAddress(target), roots,
                     unwinds ? image.calledArchitecture(target) : wordArchitecture(image, target));
            ++relocationRoots;
        }
    }

    sortedFunctionBoundaries_.assign(functionBoundaries_.begin(), functionBoundaries_.end());
    std::sort(sortedFunctionBoundaries_.begin(), sortedFunctionBoundaries_.end());

    MINT_LOGI("seeded %zu analysis roots, %zu function boundaries", roots->size(),
              functionBoundaries_.size());
}

const CodeAnalyzer::AddressRange* CodeAnalyzer::dataAround(Address address) const {
    const auto next = std::upper_bound(excludedRanges_.begin(), excludedRanges_.end(), address,
        [](Address value, const AddressRange& range) { return value < range.start; });
    return next != excludedRanges_.begin() && address < (next - 1)->end ? &*(next - 1) : nullptr;
}

const CodeAnalyzer::AddressRange* CodeAnalyzer::extentAround(Address address) const {
    for (const std::vector<AddressRange>* extents : {&unwindExtents_, &symbolExtents_}) {
        const auto next = std::upper_bound(extents->begin(), extents->end(), address,
            [](Address value, const AddressRange& extent) { return value < extent.start; });
        if (next != extents->begin() && address < std::prev(next)->end) return &*std::prev(next);
    }
    return nullptr;
}

bool CodeAnalyzer::insideExtent(Address address) const {
    const AddressRange* extent = extentAround(address);
    return extent != nullptr && extent->start != address;
}

Arch CodeAnalyzer::wordArchitecture(const ElfImage& image, Address pointer) const {
    // Without the Thumb bit, which seedRoot() knows, a word names ARM code or a label in Thumb code. The unwind table has no
    // labels, and the bytes tell the others apart.
    const Address entry = image.canonicalAddress(pointer);
    const auto mark = std::lower_bound(unwindMarks_.begin(), unwindMarks_.end(), entry,
        [&](const ArmUnwindEntry& item, Address address) { return image.canonicalAddress(item.start) < address; });
    const bool listed = mark != unwindMarks_.end() && image.canonicalAddress(mark->start) == entry;
    return image.calledArchitecture(!listed && image.architectureAt(pointer) == Arch::kThumb ? ArmModes{}.pointerTo(image, entry) : pointer);
}

size_t CodeAnalyzer::decodeLimit(Address address, size_t requested) const {
    if (excluded(address)) return 0;
    const auto nextData = std::upper_bound(excludedRanges_.begin(), excludedRanges_.end(), address,
        [](Address value, const AddressRange& range) { return value < range.start; });
    if (nextData != excludedRanges_.end()) {
        requested = static_cast<size_t>(std::min<u64>(requested, nextData->start - address));
    }
    const auto nextFunction = std::upper_bound(sortedFunctionBoundaries_.begin(),
                                              sortedFunctionBoundaries_.end(), address);
    if (nextFunction != sortedFunctionBoundaries_.end()) {
        requested = static_cast<size_t>(std::min<u64>(requested, *nextFunction - address));
    }
    return requested;
}

bool CodeAnalyzer::decodeRecord(const ElfImage& image, Address address, InsnRecord* record, Arch functionArch) {
    Arch desired = functionArch;
    if (desired == Arch::kUnknown) {
        const auto saved = instructionArchitectures_.find(address);
        desired = saved != instructionArchitectures_.end() ? saved->second : image.architectureAt(address);
    }
    if (disassembler_.arch() != desired && !disassembler_.open(desired).ok()) return false;
    const ByteView bytes = image.memory().viewAt(
        address, decodeLimit(address, disassembler_.maxInstructionSize()));
    if (bytes.empty()) return false;
    const bool decoded = rounds_ != nullptr ? rounds_->decoded.decode(&disassembler_, address, bytes, record) : disassembler_.decode(address, bytes, record);
    instructionArchitectures_[address] = desired;
    if (!decoded) {
        record->flow = FlowKind::kInvalid;
        record->size = static_cast<u8>(std::min<size_t>(record->size, bytes.size()));
    } else {
        if (record->flow == FlowKind::kTrap && hasBreakpointContinuation(image, desired, *record))
            record->flow = FlowKind::kBreakpoint;
        if (record->hasKnownTarget() && (image.arch() == Arch::kArm32 || image.arch() == Arch::kThumb)) {
            branchModeHints_[image.canonicalAddress(record->target)] = (record->target & 1) ? Arch::kThumb : Arch::kArm32;
            record->target = image.canonicalAddress(record->target);
        }
        Address target = kNoAddress;
        if (recoverImmutableX86Pointer(image, *record, &target) && !excluded(target)) {
            record->target = target;
        }
    }
    return decoded;
}

bool CodeAnalyzer::recoverBranchTargets(const ElfImage& image, Address functionEntry,
                                        const InsnRecord& record, std::vector<Address>* targets) {
    targets->clear();
    if (!isIndirectJump(record.flow)) return false;
    if (record.hasKnownTarget()) targets->push_back(record.target);
    else if (const auto* proven = provenIndirectSite(functionEntry, record.address, false)) {
        for (const auto& target : proven->targets) targets->push_back(target.address);
    }
    // Dropping an excluded target would present a partial edge set as resolved.
    if (targets->empty() || std::any_of(targets->begin(), targets->end(),
                                        [this](Address target) { return excluded(target); })) {
        targets->clear();
        return false;
    }
    return true;
}

void CodeAnalyzer::descend(const ElfImage& image, const Options& options,
                           const Root& root, std::vector<Root>* pending) {
    const MemoryMap& memory = image.memory();
    if (!memory.isExecutable(root.address) || excluded(root.address)) return;

    Function function;
    function.entry = root.address;
    function.name = root.name;
    function.origin = root.origin;
    function.decodeArch = root.decodeArch == Arch::kUnknown ? image.architectureAt(root.address) : root.decodeArch;
    function.lowAddress = root.address;
    function.highAddress = root.address;

    // Visited is per function, while the code map is global. An address decoded
    // by an earlier function is not re-decoded, but it is still walked here so
    // that shared code appears in both functions' bodies — which is the correct
    // answer for hand-written assembly and for obfuscators that deliberately
    // overlap function bodies.
    std::unordered_set<Address> visited;
    std::vector<Address> worklist;
    worklist.push_back(root.address);
    BranchWalk walk(branchJudge(), memory, function.decodeArch, root.address, openBranches_);

    std::unordered_set<Address> callees;

    // A symbol saying "a function starts here" also says the previous function
    // ended. Without this, a `bl` whose target happens to be the very next
    // address — which is how a call to a noreturn handler placed immediately
    // after the caller compiles — makes the fall-through walk straight into the
    // callee, and the two functions merge into one.
    auto crossesIntoAnotherFunction = [&](Address addr) {
        return addr != function.entry && functionBoundaries_.count(addr) != 0;
    };

    const auto leaving = leavingJumps_.find(function.entry);

    // Follows an address unless doing so would leave this function.
    auto follow = [&](Address addr) {
        if (excluded(addr)) return;
        const auto mode = branchModeHints_.find(addr);
        const bool interworking = (function.decodeArch == Arch::kArm32 || function.decodeArch == Arch::kThumb) &&
            mode != branchModeHints_.end() && mode->second != function.decodeArch;
        if (crossesIntoAnotherFunction(addr) || interworking) {
            callees.insert(addr);
            if (options.followCalls) {
                const auto hint = branchModeHints_.find(addr);
                pending->push_back(Root{addr, FunctionOrigin::kCallTarget, {}, hint == branchModeHints_.end() ? Arch::kUnknown : hint->second});
            }
            return;
        }
        worklist.push_back(addr);
    };
    const auto jumpTo = [&](Address target) {
        for (const DecidedBranch& both : walk.enter(target)) follow(both.otherWay());
        follow(target);
    };
    const auto callThroughPointer = [&](Address site) {
        const auto* proven = provenIndirectSite(function.entry, site, true);
        if (proven != nullptr) for (const auto& target : proven->targets) {
            if (excluded(target.address)) continue;
            callees.insert(target.address);
            branchModeHints_[target.address] = target.decodeArch;
            if (options.followCalls) pending->push_back(Root{target.address, FunctionOrigin::kCallTarget, {}, target.decodeArch});
        }
    };
    const auto jumpFrom = [&](const InsnRecord& record) {
        if (leaving == leavingJumps_.end()) return jumpTo(record.target);
        const auto jump = leaving->second.find(record.address);
        if (jump == leaving->second.end()) return jumpTo(record.target);
        if (excluded(record.target)) return;
        callees.insert(record.target);
        if (jump->second && options.followCalls) {
            const auto hint = branchModeHints_.find(record.target);
            pending->push_back(Root{record.target, FunctionOrigin::kCallTarget, {}, hint == branchModeHints_.end() ? function.decodeArch : hint->second});
        }
    };

    while (!worklist.empty()) {
        cancellation::tick();
        if (options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed)) {
            function.incomplete = true;
            break;
        }
        const Address addr = worklist.back();
        worklist.pop_back();

        if (!visited.insert(addr).second) continue;

        if (code_.size() >= options.maxInstructions) {
            stats_.reachedInstructionLimit = 1;
            function.incomplete = true;
            break;
        }
        if (excluded(addr)) continue;
        if (!memory.isExecutable(addr)) {
            // A branch out of executable memory is not something to follow, and
            // it is a strong signal on its own.
            function.incomplete = true;
            continue;
        }

        // The code map is not finalised during discovery, so it can only answer
        // membership, not hand back a record. Re-decoding an address a second
        // function also reaches is cheaper than carrying a discovery-time record
        // index for the sake of the rare shared-code case.
        if (memory.viewAt(addr, decodeLimit(addr, disassembler_.maxInstructionSize())).empty()) {
            function.incomplete = true;
            continue;
        }

        InsnRecord record;
        bool decoded = decodeRecord(image, addr, &record, function.decodeArch);

        const Address staticIndirectTarget = decoded &&
            (record.flow == FlowKind::kIndirectCall || record.flow == FlowKind::kIndirectJump)
            ? record.target : kNoAddress;

        if (!decoded) {
            record.address = addr;
            record.flow = FlowKind::kInvalid;
            ++function.undecodableSites;
            ++stats_.undecodableSites;
            function.incomplete = true;
        }

        code_.insert(record);
        if (record.flow == FlowKind::kCondJump && record.hasKnownTarget()) noteImportThunk(image, record.target);
        walk.add(&record);
        if (options.progress != nullptr && options.progressTotalBytes != 0) {
            const size_t covered = std::min(options.progressTotalBytes, code_.size());
            const int value = 10 + static_cast<int>(covered * 75 / options.progressTotalBytes);
            options.progress->store(std::min(85, value), std::memory_order_relaxed);
        }
        function.instructions.push_back(addr);
        function.lowAddress = std::min(function.lowAddress, record.address);
        function.highAddress = std::max(function.highAddress, record.next());

        if (!decoded) continue;

        switch (record.flow) {
            case FlowKind::kBreakpoint:
            case FlowKind::kNormal:
            case FlowKind::kCondReturn:
                follow(record.next());
                break;

            case FlowKind::kCondJump:
                follow(record.next());
                if (record.hasKnownTarget()) jumpFrom(record);
                else function.incomplete = true;
                break;

            case FlowKind::kJump:
                if (record.hasKnownTarget()) noteImportThunk(image, record.target);
                // An unconditional branch out of this function is a tail call, and
                // follow() already treats a branch to another function's entry that
                // way. A chain of tail-calling functions would otherwise collapse
                // into one enormous body whose decompilation is unreadable.
                if (record.hasKnownTarget()) {
                    const auto proof=indirectFlowReports_.find(function.entry);
                    if(proof!=indirectFlowReports_.end())for(const auto& tail:proof->second.tailCalls)
                        if(tail.branch==record.address&&tail.target==record.target)function.tailCalls.push_back(tail);
                    jumpFrom(record);
                }
                else function.incomplete = true;
                break;

            case FlowKind::kCall:
                if (record.hasKnownTarget()) {
                    if (!excluded(record.target)) callees.insert(record.target);
                    if (options.followCalls && !excluded(record.target)) {
                        const auto hint = branchModeHints_.find(record.target);
                        pending->push_back(Root{record.target, FunctionOrigin::kCallTarget, {},
                            hint == branchModeHints_.end() ? Arch::kUnknown : hint->second});
                    }
                }
                // The return lands on the following instruction — unless that
                // address is another function's entry, in which case the callee
                // never returns and this function is over. An import with that
                // contract ends the path too: what follows may be padding or a PLT.
                if (!callEndsPath(image, function.entry, record)) follow(record.next());
                break;

            case FlowKind::kIndirectCall:
                // The callee is unknown but control returns, so the function body
                // continues. Not a completeness problem.
                if (staticIndirectTarget != kNoAddress) {
                    callees.insert(staticIndirectTarget);
                    if (options.followCalls) {
                        pending->push_back(Root{staticIndirectTarget, FunctionOrigin::kCallTarget, {}, image.architectureAt(staticIndirectTarget)});
                    }
                }
                answerFromRun(image, function, walk.run());
                callThroughPointer(record.address);
                if (!callEndsPath(image, function.entry, record)) follow(record.next());
                break;

            case FlowKind::kCondIndirectJump:
                follow(record.next());
                [[fallthrough]];
            case FlowKind::kIndirectJump:
                // The one that actually costs us coverage: no target, and control
                // does not come back. This is the shape of both a switch jump table
                // and an OLLVM dispatcher, and resolving it is what the emulator
                // and jump-table recovery are for.
                for (Address target : leaveIndirectly(image, &function, walk.run())) jumpTo(target);
                callThroughPointer(record.address);
                break;

            case FlowKind::kReturn:
            case FlowKind::kTrap:
            case FlowKind::kInvalid:
                break;
        }
    }

    decidedBranches_.insert(walk.decided().begin(), walk.decided().end());
    if (function.instructions.empty()) return;

    std::sort(function.instructions.begin(), function.instructions.end());
    std::sort(function.tailCalls.begin(),function.tailCalls.end(),[](const auto& a,const auto& b){return a.branch<b.branch;});
    function.callees.assign(callees.begin(), callees.end());
    std::sort(function.callees.begin(), function.callees.end());

    functions_.push_back(std::move(function));
}

void CodeAnalyzer::noteImportThunk(const ElfImage& image, Address target) {
    ImportBinding import;
    if (image.format() == ImageFormat::kPe64 && image.importedCallee(target, &import)) functionBoundaries_.insert(image.canonicalAddress(target));
}

std::string CodeAnalyzer::generatedName(const ElfImage& image, Address entry) {
    // PE thunks have no names of their own.
    const std::string import = image.format() == ImageFormat::kPe64 ? image.importName(entry) : std::string{};
    if (!import.empty()) return import;
    // What the linker moved is a function of its own only when it is called.
    const ElfSymbol* symbol = image.symbolAt(entry);
    if (symbol != nullptr && symbol->moved) return symbol->name;
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "sub_%llx", static_cast<unsigned long long>(entry));
    return buffer;
}

void CodeAnalyzer::describeJump(const IndirectFlowSite& site, ResolvedIndirectJump* jump) {
    if (!site.switchTable.switchCases.empty()) {
        std::vector<Address> targets = std::move(jump->targets);
        *jump = site.switchTable;
        jump->targets = std::move(targets);
    }
    jump->openEnded = site.candidate;
    jump->targetsProven = site.complete && !site.candidate;
}

std::vector<Address> CodeAnalyzer::leaveIndirectly(const ElfImage& image, Function* function, const std::vector<InsnRecord>& run) {
    const InsnRecord& record = run.back();
    answerFromRun(image, *function, run);
    ++function->indirectJumps;
    ++stats_.indirectJumps;
    ResolvedIndirectJump jump;
    std::vector<Address> targets;
    if (!recoverBranchTargets(image, function->entry, record, &targets)) {
        // A jump through the slot of an import leaves for it, as every PLT stub does.
        if (importSlot(image, function->entry, record) == kNoAddress && !leavesThroughPointer(function->entry, record.address)) function->incomplete = true;
        return {};
    }
    jump.branch = record.address;
    jump.targets = targets;
    if (const auto* proven = provenIndirectSite(function->entry, record.address, false)) {
        for (const auto& target : proven->targets) branchModeHints_[target.address] = target.decodeArch;
        // Candidate edges bring case bodies in; they never close the CFG.
        if (proven->candidate) function->incomplete = true;
        describeJump(*proven, &jump);
    }
    function->resolvedIndirectJumps.push_back(std::move(jump));
    return targets;
}

void CodeAnalyzer::decodeExceptionHandlers(const ElfImage& image, const Options& options) {
    if (exceptionEvidence_.empty()) return;
    constexpr size_t kMaxPadsPerFunction = 4096, kMaxPadInstructions = 256;
    constexpr Address kMaxPadDistance = 0x10000;
    size_t unreadable = 0, undecodedPads = 0;
    for (Function& function : functions_) {
        cancellation::checkpoint();
        const auto evidence = exceptionEvidence_.find(function.entry);
        if (evidence == exceptionEvidence_.end()) continue;
        function.exceptionSupport = evidence->second.support;
        function.exceptionDiagnostic = evidence->second.diagnostic;
        if (evidence->second.support == ExceptionSupport::kUnreadable) {
            if (unreadable++ < 32)
                addWarning("exception edge kept without decoded actions for " +
                           function.name + ": " + function.exceptionDiagnostic);
            continue;
        }
        if (evidence->second.support != ExceptionSupport::kDecoded) continue;
        const auto frame = exceptionFrames_.find(function.entry);
        if (frame == exceptionFrames_.end()) continue;

        std::unordered_set<Address> pads;
        std::unordered_set<Address> callees;
        std::vector<ExceptionRegion> kept;
        for (const ExceptionRegion& region : evidence->second.regions) {
            // A region whose pad lies outside the proven extent keeps no edge; the
            // report of that stays on the function via the unresolved counter.
            if (region.landingPad != kNoAddress && !pads.insert(region.landingPad).second) {
                kept.push_back(region);
                continue;
            }
            // A pad is usually after the protected range but not necessarily
            // inside the FDE extent, which some compilers keep to the code that
            // needs unwinding. The extent bounds the walk below; here only
            // executability and a sane distance decide whether it can be decoded.
            const Address distance = region.landingPad >= function.entry
                ? region.landingPad - function.entry : function.entry - region.landingPad;
            if (region.landingPad == kNoAddress || pads.size() > kMaxPadsPerFunction ||
                distance > kMaxPadDistance || !image.memory().isExecutable(region.landingPad) ||
                image.memory().viewAt(region.landingPad, 1).empty()) {
                if (region.landingPad != kNoAddress) ++undecodedPads;
                kept.push_back(region);
                continue;
            }

            // Walk the pad body. The FDE extent bounds it, but a pad body that
            // falls off the end of its own extent still has a real successor, so
            // the walk continues to the first instruction that belongs to another
            // function. Already-decoded addresses stay in the body but are not
            // re-walked: whoever decoded them owns their successors.
            std::unordered_set<Address> visited;
            const std::unordered_set<Address> before(function.instructions.begin(),
                                                     function.instructions.end());
            std::vector<Address> work{region.landingPad};
            BranchWalk walk(branchJudge(), image.memory(), function.decodeArch, region.landingPad, openBranches_);
            const auto jumpTo = [&](Address target) {
                for (const DecidedBranch& both : walk.enter(target)) work.push_back(both.otherWay());
                work.push_back(target);
            };
            size_t budget = kMaxPadInstructions;
            cancellation::checkpoint();
            while (!work.empty()) {
                const Address addr = work.back();
                work.pop_back();
                if (addr < region.landingPad) continue;
                if (addr >= frame->second.end && functionBoundaries_.count(addr) != 0) {
                    // Leaving into a neighbour entry is a callee for cross-reference
                    // purposes, exactly like a branch into a boundary is.
                    callees.insert(addr);
                    continue;
                }
                if (budget-- == 0) {
                    function.incomplete = true;
                    break;
                }
                if (!visited.insert(addr).second) continue;
                if (excluded(addr)) continue;
                if (code_.size() >= options.maxInstructions) {
                    stats_.reachedInstructionLimit = 1;
                    function.incomplete = true;
                    break;
                }
                if (image.memory()
                        .viewAt(addr, decodeLimit(addr, disassembler_.maxInstructionSize()))
                        .empty()) {
                    function.incomplete = true;
                    continue;
                }
                function.lowAddress = std::min(function.lowAddress, addr);
                if (code_.contains(addr)) {
                    // Already decoded. If this body did not own it the walk ends
                    // here like at a boundary, so the cached callee set and the
                    // restore walk agree: an LSDA range may leave the body.
                    if (before.count(addr) == 0) {
                        callees.insert(addr);
                        continue;
                    }
                    function.highAddress = std::max(function.highAddress, addr + 1);
                    continue;
                }
                InsnRecord record;
                if (!decodeRecord(image, addr, &record, function.decodeArch)) {
                    record.address = addr;
                    record.flow = FlowKind::kInvalid;
                    ++function.undecodableSites;
                    ++stats_.undecodableSites;
                    function.incomplete = true;
                }
                code_.insert(record);
                walk.add(&record);
                function.instructions.push_back(addr);
                function.lowAddress = std::min(function.lowAddress, record.address);
                function.highAddress = std::max(function.highAddress, record.next());
                switch (record.flow) {
                    case FlowKind::kBreakpoint:
                    case FlowKind::kNormal:
                    case FlowKind::kCondReturn:
                    case FlowKind::kCall:
                    case FlowKind::kIndirectCall:
                        if (!callEndsPath(image, function.entry, record)) work.push_back(record.next());
                        break;
                    case FlowKind::kCondJump:
                        work.push_back(record.next());
                        if (record.hasKnownTarget()) jumpTo(record.target);
                        break;
                    case FlowKind::kJump:
                        if (record.hasKnownTarget()) jumpTo(record.target);
                        break;
                    case FlowKind::kCondIndirectJump:
                        work.push_back(record.next());
                        [[fallthrough]];
                    case FlowKind::kIndirectJump:
                        for (Address target : leaveIndirectly(image, &function, walk.run())) jumpTo(target);
                        break;
                    case FlowKind::kReturn:
                    case FlowKind::kTrap:
                    case FlowKind::kInvalid:
                        break;
                }
                if ((record.flow == FlowKind::kCall || record.flow == FlowKind::kIndirectCall) && record.hasKnownTarget() &&
                    !excluded(record.target)) {
                    callees.insert(record.target);
                }
                if (record.flow == FlowKind::kIndirectCall) answerFromRun(image, function, walk.run());
                if (const auto* proven = provenIndirectSite(function.entry, record.address, true))
                    for (const auto& target : proven->targets) if (!excluded(target.address)) callees.insert(target.address);
            }
            decidedBranches_.insert(walk.decided().begin(), walk.decided().end());
            kept.push_back(region);
        }
        if (!kept.empty()) std::sort(kept.begin(), kept.end(),
            [](const ExceptionRegion& a, const ExceptionRegion& b) { return a.start < b.start; });
        function.exceptionRegions = std::move(kept);
        for (Address callee : callees) {
            if (!std::binary_search(function.callees.begin(), function.callees.end(), callee)) {
                function.callees.insert(
                    std::lower_bound(function.callees.begin(), function.callees.end(), callee),
                    callee);
            }
        }
        std::sort(function.instructions.begin(), function.instructions.end());
        function.instructions.erase(std::unique(function.instructions.begin(),
                                                function.instructions.end()),
                                    function.instructions.end());
    }
    if (undecodedPads) addWarning(std::to_string(undecodedPads) +
        " landing pad(s) lie outside the validated frame extent; the exception edge stays unresolved");
}

void CodeAnalyzer::linearSweep(const ElfImage& image, const Options& options,
                               std::vector<Root>* pending) {
    // Descent only reaches what something branches to. In a stripped library with
    // few exports that can leave most of .text untouched, so any executable
    // stretch that descent never covered is swept for plausible function starts.
    //
    // Restricted to AArch64. Fixed-width instructions make a sweep well-aligned
    // and its results trustworthy; on x86-64 a sweep that begins mid-instruction
    // yields convincing nonsense, and inventing false functions is worse than
    // reporting a gap.
    if (image.arch() != Arch::kAArch64) {
        addWarning(
            "linear-sweep fallback is AArch64-only; unreached code in this " + std::string(archName(image.arch())) +
            " image was left undecoded rather than guessed at");
        return;
    }

    const size_t before = pending->size();

    // The few bytes that a computed or decided jump skips are not another function, whatever they look like.
    // Obfuscated code likes to have a prologue there.
    constexpr Address kLongestSkip = 64;
    std::unordered_set<Address> skipped;
    const auto skip = [&](Address jump, Address target) {
        if (target > jump && target - jump <= kLongestSkip)
            for (Address at = jump + 4; at < target; at += 4) skipped.insert(at);
    };
    for (const Function& function : functions_)
        for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps)
            for (const Address target : jump.targets) skip(jump.branch, target);
    for (const auto& [address, branch] : decidedBranches_) if (branch.taken) skip(address, branch.jump.target);

    for (const ElfSection& section : image.sections()) {
        if (!section.executable() || section.size == 0) continue;

        if (section.addr > std::numeric_limits<Address>::max() - section.size) continue;
        const Address sectionEnd = section.addr + section.size;
        for (Address addr = section.addr; addr <= sectionEnd && sectionEnd - addr >= 4;
             addr += 4) {
            cancellation::poll(addr - section.addr);
            if (options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed)) return;
            if (decodeLimit(addr, 4) < 4) continue;
            if (code_.contains(addr)) continue;
            if (knownEntries_.count(addr) != 0) continue;

            ByteView bytes = image.memory().viewAt(addr, 4);
            if (bytes.size() < 4) continue;

            // Only treat a gap as a function start if it looks like one. A
            // prologue that saves the frame pointer and link register is the
            // overwhelmingly common opening on AArch64; anything else is more
            // likely the middle of a function whose entry we already missed, and
            // seeding it would produce a bogus function. Behind one of them the
            // next is the rest of the same prologue, such as `sub sp; stp`.
            if (!plausiblePrologue(image, addr) || (addr != section.addr && plausiblePrologue(image, addr - 4))) continue;
            if (skipped.count(addr) != 0) continue;

            InsnRecord record;
            if (!disassembler_.decode(addr, bytes, &record)) continue;

            if (pending->size() - before >= options.maxFunctions) {
                budget::note(warnings_, "sweep roots " + std::to_string(options.maxFunctions));
                break;
            }
            pending->push_back(Root{addr, FunctionOrigin::kLinearSweep, {}});
            knownEntries_.insert(addr);
        }
    }

    stats_.functionsFromSweep = pending->size() - before;
    if (stats_.functionsFromSweep > 0) {
        MINT_LOGI("linear sweep found %zu additional function candidates",
                  stats_.functionsFromSweep);
    }
}

bool CodeAnalyzer::plausiblePrologue(const ElfImage& image, Address address) const {
    ByteView bytes = image.memory().viewAt(address, 4);
    u32 word = 0;
    if (bytes.size() < 4 || !bytes.read<u32>(0, &word)) return false;

    // stp x29, x30, [sp, #imm]  /  stp x29, x30, [sp, #-imm]!
    const bool framePush = (word & 0xffc07fffu) == 0xa9807bfdu ||
                           (word & 0xffc07fffu) == 0xa9007bfdu;
    // sub sp, sp, #imm — a leaf function with locals and no frame record.
    const bool stackAlloc = (word & 0xffc003ffu) == 0xd10003ffu;
    // paciasp — the first instruction of any function built with pointer
    // authentication, which is the default in current NDKs.
    const bool pacPrologue = word == 0xd503233fu;
    return framePush || stackAlloc || pacPrologue;
}

void CodeAnalyzer::seedInteriorEntries(const ElfImage& image, const Options& options,
                                       std::vector<Root>* pending) {
    // The prologue vocabulary is fixed-width AArch64, so the x86-64 argument that
    // keeps the sweep out applies here too.
    if (image.arch() != Arch::kAArch64 || functions_.empty() || !options.linearSweepFallback) return;

    std::unordered_set<Address> entries;
    entries.reserve(functions_.size() * 2);
    for (const Function& function : functions_) entries.insert(function.entry);

    // A symbol that already claims the extent settles the question: splitting
    // inside it would contradict the declared range, so an interior prologue
    // there is a basic block of the same function, not a neighbour.
    std::vector<AddressRange> claimed;
    for (const ElfSymbol& symbol : image.symbols()) {
        if (symbol.undefined || !symbol.isFunction() || symbol.size == 0) continue;
        if (symbol.value > std::numeric_limits<Address>::max() - symbol.size) continue;
        claimed.push_back({symbol.value, symbol.value + symbol.size});
    }
    std::sort(claimed.begin(), claimed.end(),
              [](const AddressRange& a, const AddressRange& b) { return a.start < b.start; });
    const auto claimedBySymbol = [&claimed](Address address) {
        const auto next = std::upper_bound(
            claimed.begin(), claimed.end(), address,
            [](Address value, const AddressRange& range) { return value < range.start; });
        // The candidate is inside a claim when the nearest range starting at or
        // before it also ends after it.
        if (next == claimed.begin()) return false;
        return address < std::prev(next)->end;
    };

    std::vector<Root> seeds;
    size_t scanned = 0;
    for (const Function& function : functions_) {
        for (Address address : function.instructions) {
            cancellation::poll(scanned++);
            if (address == function.entry || entries.count(address) != 0) continue;
            if (excluded(address) || !plausiblePrologue(image, address)) continue;
            if (claimedBySymbol(address)) continue;
            // A body ends in front of its neighbour after a call that does not return,
            // or after padding. Behind any other instruction this is the rest of a
            // longer prologue, such as `paciasp; sub sp; stp`.
            InsnRecord previous;
            u32 word = 0;
            if (address >= 4 && code_.contains(address - 4) && decodeRecord(image, address - 4, &previous) &&
                fallsThrough(previous.flow) && previous.flow != FlowKind::kCall && previous.flow != FlowKind::kIndirectCall &&
                image.memory().viewAt(address - 4, 4).read<u32>(0, &word) && word != 0xd503201fu) continue;  // not a nop
            // A prologue an instruction here jumps to is also seeded: the jump
            // makes the body deliberately reachable, so it stays inside this body
            // as shared code instead of being cut out.
            seeds.push_back(Root{address, FunctionOrigin::kLinearSweep, {},
                                 function.decodeArch});
        }
    }
    if (seeds.empty()) return;

    std::sort(seeds.begin(), seeds.end(),
              [](const Root& a, const Root& b) { return a.address < b.address; });
    const size_t base = pending->size();
    for (const Root& seed : seeds) {
        if (options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed)) return;
        if (knownEntries_.count(seed.address) != 0) continue;
        if (functions_.size() >= options.maxFunctions) {
            budget::note(warnings_, "functions " + std::to_string(options.maxFunctions));
            return;
        }
        if (!analyzed_.insert(seed.address).second) continue;
        knownEntries_.insert(seed.address);
        // Descend from the seed only. The containing body still owns the bytes
        // until detachAbsorbedEntries cuts them, so this cannot lose code.
        descend(image, options, seed, pending);
    }
    // Calls inside a freshly seeded body are only known now, and the caller's own
    // worklist walk is already past its cursor.
    for (size_t index = base; index < pending->size(); ++index) {
        if (options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed)) return;
        const Root root = (*pending)[index];
        if (root.address == kNoAddress || knownEntries_.count(root.address) != 0) continue;
        if (functions_.size() >= options.maxFunctions) {
            budget::note(warnings_, "functions " + std::to_string(options.maxFunctions));
            break;
        }
        if (!analyzed_.insert(root.address).second) continue;
        knownEntries_.insert(root.address);
        descend(image, options, root, pending);
    }
    if (!seeds.empty()) {
        addWarning(std::to_string(seeds.size()) +
                   " entry(s) inside a decoded body were only reached by fall-through "
                   "and were seeded as unproven roots");
    }
}

bool CodeAnalyzer::settleBranches() {
    if (decidedBranches_.empty()) return true;
    const size_t before = openBranches_.size();
    for (const auto& [address, branch] : decidedBranches_) {
        // Another function can have decoded the place in the other mode of an ARM processor.
        const InsnRecord* known = code_.find(address);
        if (known != nullptr && known->id == branch.jump.id && known->size == branch.jump.size) code_.decide(address, branch.taken);
        else openBranches_.insert(address);
    }
    const auto enter = [&](Address target) {
        const std::vector<Address> both = restingOn(decidedBranches_, target);
        openBranches_.insert(both.begin(), both.end());
    };
    for (const Address entry : functionBoundaries_) enter(entry);
    for (const Address label : labels_) enter(label);
    for (const Function& function : functions_) {
        enter(function.entry);
        for (const ExceptionRegion& region : function.exceptionRegions) enter(region.landingPad);
        for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps)
            for (const Address target : jump.targets) enter(target);
    }
    for (const InsnRecord& record : code_.instructions()) {
        cancellation::checkpoint();
        if (record.hasKnownTarget() && !record.neverTaken()) enter(record.target);
        if (!fallsThrough(record.flow)) continue;
        // Another decoding of the same bytes can run into them too.
        for (const Address jump : restingOn(decidedBranches_, record.next())) {
            bool own = false;
            code_.follow(decidedBranches_.at(jump).first, code_.size(), [&](const InsnRecord& at) {
                own = own || at.address == record.address;
                return at.next() < record.next();
            });
            if (!own) openBranches_.insert(jump);
        }
    }
    return openBranches_.size() == before;
}

void CodeAnalyzer::detachAbsorbedEntries(const ElfImage& image, const std::vector<Function>& known) {
    // Nothing can be absorbed until there is more than one entry, and the cut needs
    // a queryable code map.
    if (known.size() < 2 || !code_.finalized()) return;

    std::unordered_set<Address> entries;
    entries.reserve(known.size() * 2);
    for (const Function& function : known) entries.insert(function.entry);

    for (Function& function : functions_) {
        cancellation::checkpoint();
        const auto owned = [&function](Address address) {
            return std::binary_search(function.instructions.begin(),
                                      function.instructions.end(), address);
        };
        // Descent appends a callee for a fall-through into a proven boundary. The
        // cuts below need the same. Function::exitedTo is derived later, from the
        // finished bodies.
        std::vector<Address> exits;
        if (function.instructions.size() < 2) continue;

        // An entry that some instruction here jumps to is shared code: the jump
        // proves the body deliberately reaches it, so it keeps owning the bytes.
        // One that leaves the function shows nothing like that.
        std::unordered_set<Address> targets;
        const auto leaving = leavingJumps_.find(function.entry);
        for (Address address : function.instructions) {
            const InsnRecord* record = code_.find(address);
            if (record == nullptr) continue;
            if ((record->flow == FlowKind::kJump || record->flow == FlowKind::kCondJump) &&
                record->hasKnownTarget() && (leaving == leavingJumps_.end() || leaving->second.count(address) == 0)) {
                targets.insert(record->target);
            }
        }
        for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps) {
            for (Address target : jump.targets) targets.insert(target);
        }

        std::vector<Address> cuts;
        // Landing pads are reachable without a branch, so they are preserved in
        // the body precisely like a branch target; otherwise the exception edge
        // would lose its target block.
        std::unordered_set<Address> pads;
        for (const ExceptionRegion& region : function.exceptionRegions)
            if (region.landingPad != kNoAddress) pads.insert(region.landingPad);
        for (Address address : function.instructions) {
            if (address == function.entry || targets.count(address) != 0) continue;
            if (pads.count(address) != 0) continue;
            if (entries.count(address) != 0) cuts.push_back(address);
        }
        if (cuts.empty()) continue;

        std::vector<Address> padRoots;
        for (Address address : function.instructions)
            if (pads.count(address) != 0) padRoots.push_back(address);
        std::vector<Address> cutExits;
        std::vector<Address> kept = detachEntryCuts(code_, function.instructions, function.entry,
                                                    cuts, function.resolvedIndirectJumps, &cutExits,
                                                    padRoots);
        if (kept.empty()) continue;
        exits.insert(exits.end(), cutExits.begin(), cutExits.end());

        function.instructions = std::move(kept);
        // Now that membership is final, a boundary fall-through into bytes the body
        // no longer owns is a real exit; a shared entry it still owns is not.
        for (Address address : function.instructions) {
            const InsnRecord* record = code_.find(address);
            if (record == nullptr || !fallsThrough(record->flow) || callEndsPath(image, function.entry, *record)) continue;
            const Address next = record->next();
            if (next != function.entry && functionBoundaries_.count(next) != 0 &&
                !owned(next)) {
                exits.push_back(next);
            }
        }
        Address low = function.entry, high = function.entry;
        u32 indirect = 0, undecodable = 0;
        for (Address address : function.instructions) {
            const InsnRecord* record = code_.find(address);
            if (record == nullptr) continue;
            low = std::min(low, address);
            high = std::max(high, record->next());
            indirect += isIndirectJump(record->flow);
            undecodable += record->flow == FlowKind::kInvalid;
        }
        function.lowAddress = low;
        function.highAddress = high;
        function.indirectJumps = indirect;
        function.undecodableSites = undecodable;

        // A resolved branch or tail exit whose own instruction left the body would
        // otherwise point outside it and be rejected by the snapshot validator.
        function.resolvedIndirectJumps.erase(
            std::remove_if(function.resolvedIndirectJumps.begin(),
                           function.resolvedIndirectJumps.end(),
                           [&](const ResolvedIndirectJump& jump) {
                               return !std::binary_search(function.instructions.begin(),
                                                          function.instructions.end(), jump.branch);
                           }),
            function.resolvedIndirectJumps.end());
        function.tailCalls.erase(
            std::remove_if(function.tailCalls.begin(), function.tailCalls.end(),
                           [&](const ResolvedTailCall& tail) {
                               return !std::binary_search(function.instructions.begin(),
                                                          function.instructions.end(), tail.branch);
                           }),
            function.tailCalls.end());

        // Leaving to another entry is a callee for cross-reference purposes, the
        // same way a branch into a boundary already was, but it is not a call.
        for (Address exit : exits) {
            if (!std::binary_search(function.callees.begin(), function.callees.end(), exit)) {
                function.callees.insert(
                    std::lower_bound(function.callees.begin(), function.callees.end(), exit),
                    exit);
            }
        }
    }
}

void CodeAnalyzer::deriveEnds(const ElfImage& image) {
    deriveNoReturn(code_, &functions_, [&](const Function& function, const InsnRecord& insn) {
        const Address slot = importSlot(image, function.entry, insn);
        return slot != kNoAddress && (importNeverReturns(image, slot) || endsProcess(function.entry, insn.address));
    }, [&](const Function& function, const InsnRecord& insn) { return resumesAfterBreakpoint(image, function.decodeArch, insn.address); },
        definitionsBehindStubs(image));
}

bool CodeAnalyzer::bodyKeeps(const Function& function, const std::unordered_set<Address>& ends) const {
    cancellation::checkpoint();
    const auto owned = [&](Address address) { return std::binary_search(function.instructions.begin(), function.instructions.end(), address); };
    const auto stopsAt = [&](const InsnRecord& record, const std::unordered_set<Address>& set) {
        return record.flow == FlowKind::kCall && !record.conditional && record.hasKnownTarget() && record.target != record.address &&
            set.count(record.target) != 0;
    };
    bool shorter = false;
    for (Address address : function.instructions) {
        const InsnRecord* record = code_.find(address);
        if (record == nullptr || stopsAt(*record, ends) == stopsAt(*record, noReturn_)) continue;
        if (!owned(record->next())) return false;
        shorter = shorter || stopsAt(*record, ends);
    }
    if (!shorter) return true;
    // The code behind such a call can have another way in.
    std::unordered_map<Address, const ResolvedIndirectJump*> jumps;
    for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps) jumps.emplace(jump.branch, &jump);
    std::unordered_set<Address> reached;
    std::vector<Address> pending{function.entry};
    for (const ExceptionRegion& region : function.exceptionRegions) pending.push_back(region.landingPad);
    while (!pending.empty()) {
        const Address address = pending.back();
        pending.pop_back();
        const InsnRecord* record = owned(address) ? code_.find(address) : nullptr;
        if (record == nullptr || !reached.insert(address).second) continue;
        if (fallsThrough(record->flow) && !stopsAt(*record, ends)) pending.push_back(record->next());
        if ((record->flow == FlowKind::kJump || record->flow == FlowKind::kCondJump) && record->hasKnownTarget()) pending.push_back(record->target);
        if (const auto jump = jumps.find(address); jump != jumps.end())
            pending.insert(pending.end(), jump->second->targets.begin(), jump->second->targets.end());
    }
    return reached.size() == function.instructions.size();
}

CodeAnalyzer::LeavingJumps CodeAnalyzer::findLeavingJumps(const ElfImage& image) const {
    const auto at = [&](Address entry) -> const Function* {
        const auto found = std::lower_bound(functions_.begin(), functions_.end(), entry, [](const Function& function, Address address) { return function.entry < address; });
        return found == functions_.end() || found->entry != entry ? nullptr : &*found;
    };
    std::unordered_set<Address> called;
    for (const InsnRecord& record : code_.instructions()) if (record.flow == FlowKind::kCall && record.hasKnownTarget()) called.insert(record.target);
    for (const auto& [entry, report] : indirectFlowReports_)
        for (const IndirectFlowSite& site : report.sites)
            if (site.complete && site.calls()) for (const auto& target : site.targets) called.insert(target.address);
    std::map<Address, bool> jumps;
    for (const InsnRecord& record : code_.instructions()) {
        if ((record.flow != FlowKind::kJump && record.flow != FlowKind::kCondJump) || !record.hasKnownTarget() ||
            functionBoundaries_.count(record.target) != 0) continue;
        const Function* target = at(record.target);
        if (target == nullptr) continue;
        const bool calls = called.count(record.target) != 0;
        if (calls || knownByAddressOnly(*target)) jumps.emplace(record.address, calls);
    }
    LeavingJumps result;
    if (jumps.empty()) return result;
    Lifter lifter;
    IrFunction ir;
    for (const Function& function : functions_) {
        cancellation::checkpoint();
        std::vector<Address> sites;
        for (auto jump = jumps.lower_bound(function.lowAddress); jump != jumps.end() && jump->first < function.highAddress; ++jump)
            if (std::binary_search(function.instructions.begin(), function.instructions.end(), jump->first) &&
                code_.find(jump->first)->target != function.entry) sites.push_back(jump->first);
        if (sites.empty() || ((lifter.arch() != function.decodeArch || !lifter.ready()) && !lifter.open(function.decodeArch).ok()) ||
            !lifter.liftFunction(function, image.memory(), &ir).ok()) continue;
        addCalleeCleanup(&ir, [&](Address target) { return calleeStack(image, target, at); }, image.format() == ImageFormat::kPe64);
        for (const Address site : mint::leavingJumps(ir, sites)) result[function.entry].emplace(site, jumps.at(site));
    }
    return result;
}

bool CodeAnalyzer::settleEnds(const ElfImage& image) {
    deriveEnds(image);
    if (!followsEnds_) return true;
    std::unordered_set<Address> ends;
    for (const Function& function : functions_) if (function.noReturn) ends.insert(function.entry);
    bool same = std::all_of(functions_.begin(), functions_.end(), [&](const Function& function) { return bodyKeeps(function, ends); });
    noReturn_ = std::move(ends);
    deriveRemovedArguments(code_, image.memory(), &functions_);
    LeavingJumps leaving = findLeavingJumps(image);
    // A jump that is in no body any more does not matter.
    for (const Function& function : functions_) {
        const auto before = leavingJumps_.find(function.entry), now = leaving.find(function.entry);
        if (now != leaving.end()) for (const auto& jump : now->second)
            same = same && before != leavingJumps_.end() && before->second.count(jump.first) != 0 && before->second.at(jump.first) == jump.second;
        if (before != leavingJumps_.end()) for (const auto& jump : before->second)
            same = same && ((now != leaving.end() && now->second.count(jump.first) != 0) ||
                            !std::binary_search(function.instructions.begin(), function.instructions.end(), jump.first));
    }
    leavingJumps_ = std::move(leaving);
    return same;
}

void CodeAnalyzer::classifyEntries(const ElfImage& image) {
    deriveRemovedArguments(code_, image.memory(), &functions_);
    // Real call edges only: callees also carries fall-off exits, which are weaker
    // evidence and must not be reported as calls.
    std::unordered_set<Address> called, entries, inside;  // `inside` are the entries in the body of another function.
    for (const Function& function : functions_) entries.insert(function.entry);
    size_t classified = 0;
    for (const Function& function : functions_) {
        for (Address address : function.instructions) {
            cancellation::poll(classified++);
            if (address != function.entry && entries.count(address) != 0) inside.insert(address);
            const InsnRecord* record = code_.find(address);
            if (record == nullptr) continue;
            if (record->flow != FlowKind::kCall && record->flow != FlowKind::kIndirectCall) continue;
            if (record->hasKnownTarget() && !excluded(record->target)) called.insert(record->target);
        }
    }
    for (const auto& entry : indirectFlowReports_) {
        for (const auto& site : entry.second.sites) {
            if (!site.complete || !site.calls()) continue;
            for (const auto& target : site.targets) called.insert(target.address);
        }
    }

    const auto authoritative = [](FunctionOrigin origin) {
        switch (origin) {
            case FunctionOrigin::kEntryPoint:
            case FunctionOrigin::kSymbol:
            case FunctionOrigin::kInitializer:
            case FunctionOrigin::kPltStub:
            case FunctionOrigin::kJniExport:
            case FunctionOrigin::kUser:
            case FunctionOrigin::kUnwind:
            case FunctionOrigin::kDwarf:
                return true;
            case FunctionOrigin::kCallTarget:
            case FunctionOrigin::kRelocation:
            case FunctionOrigin::kLinearSweep:
            case FunctionOrigin::kAddress:
                return false;
        }
        return false;
    };

    stats_.provenEntries = stats_.candidateEntries = 0;
    stats_.sharedEntries = stats_.tailExitEntries = stats_.dataEntries = 0;

    // A tail exit characterises the entry fallen *into*, not the body that exits,
    // so invert the relation before grading entries.
    std::unordered_set<Address> fallenInto;
    for (const Function& function : functions_) {
        for (Address exit : function.exitedTo) fallenInto.insert(exit);
    }

    for (Function& function : functions_) {
        EntryEvidence evidence;
        if (inside.count(function.entry) != 0) {
            // Shared outranks everything: it changes navigation, and the body is
            // genuinely reachable from two entries.
            evidence = EntryEvidence::kShared;
        } else if (fallenInto.count(function.entry) != 0 && called.count(function.entry) == 0) {
            // Reached only by falling off a neighbour's end. Proven or not, this is
            // not a call and must not be shown as one.
            evidence = EntryEvidence::kTailExit;
        } else if (authoritative(function.origin) ||
                   (function.origin == FunctionOrigin::kCallTarget &&
                    called.count(function.entry) != 0)) {
            evidence = EntryEvidence::kProven;
        } else {
            // Nothing proved this entry and nothing calls it. A body with no
            // control transfer at all is a linear run that reads like data far
            // more than a function. A call that does not return ends a function, too.
            bool controlTransfer = function.noReturn;
            for (const BasicBlock& block : function.cfg.blocks()) {
                if (block.terminator != FlowKind::kNormal &&
                    block.terminator != FlowKind::kCall &&
                    block.terminator != FlowKind::kIndirectCall) {
                    controlTransfer = true;
                    break;
                }
            }
            evidence = controlTransfer ? EntryEvidence::kCandidate
                                       : EntryEvidence::kLooksLikeData;
        }
        function.entryEvidence = evidence;
        switch (evidence) {
            case EntryEvidence::kProven: ++stats_.provenEntries; break;
            case EntryEvidence::kCandidate: ++stats_.candidateEntries; break;
            case EntryEvidence::kShared: ++stats_.sharedEntries; break;
            case EntryEvidence::kTailExit: ++stats_.tailExitEntries; break;
            case EntryEvidence::kLooksLikeData: ++stats_.dataEntries; break;
        }
    }
}

void CodeAnalyzer::buildIndexes() {
    functionByEntry_.reserve(functions_.size());
    for (size_t i = 0; i < functions_.size(); ++i) {
        functionByEntry_.emplace(functions_[i].entry, i);
    }

    // An instruction that starts a function belongs to it. For the others that several functions share
    // the lowest entry wins, which makes the mapping stable regardless of discovery order.
    for (size_t i = 0; i < functions_.size(); ++i)
        if (!functions_[i].instructions.empty()) functionByInstruction_.emplace(functions_[i].entry, i);
    std::vector<size_t> order(functions_.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        return functions_[a].entry < functions_[b].entry;
    });

    size_t indexed = 0;
    for (size_t index : order) {
        for (Address addr : functions_[index].instructions) {
            cancellation::poll(indexed++);
            functionByInstruction_.emplace(addr, index);
        }
    }

    for (const Function& function : functions_) {
        for (Address callee : function.callees) {
            callers_[callee].push_back(function.entry);
        }
    }
    for (auto& entry : callers_) {
        std::sort(entry.second.begin(), entry.second.end());
        entry.second.erase(std::unique(entry.second.begin(), entry.second.end()),
                           entry.second.end());
    }
}

Status CodeAnalyzer::analyze(const ElfImage& image) { return analyze(image, Options()); }

Status CodeAnalyzer::findCode(const ElfImage& image, const Options& options,
                              const std::map<Address, IndirectFlowReport>& proven,
                              const std::map<Address, AddressEvidence>& named) {
    std::vector<Root> pending;
    const Status status = prepareState(image, options, &pending);
    if (!status.ok()) return status;
    indirectFlowReports_ = proven;

    // One pass over the worklist, then the sweep, then whatever the sweep added.
    // Descent may append to `pending` while it runs, which is why this is an
    // index walk and not a range-for.
    //
    // Entries that only an address speaks for come after everything the first walk
    // finds, one at a time, so that a call or a boundary always names a function first.
    size_t cursor = 0;
    ArmModes modes;
    std::unordered_set<Address> unwound;
    for (Address pointer : unwindStarts_) unwound.insert(image.canonicalAddress(pointer));
    auto start = unwindStarts_.begin();
    auto address = named.begin();
    while (cursor < pending.size() || start != unwindStarts_.end() || address != named.end()) {
        const bool byPlace = cursor == pending.size();
        if (byPlace && start != unwindStarts_.end()) {
            const Address pointer = modes.pointerTo(image, *start++);
            pending.push_back(Root{image.canonicalAddress(pointer), FunctionOrigin::kUnwind, {}, image.calledArchitecture(pointer)});
        } else if (byPlace) {
            pending.push_back(Root{address->first, address->second.origin, {}, image.calledArchitecture(address->second.pointer)});
            ++address;
        }
        if (options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed)) {
            return Status::error(ErrorCode::kCancelled, "analysis cancelled");
        }
        Root root = pending[cursor++];
        if (root.address == kNoAddress) continue;
        // Roots appended by descent never went through seedRoot, so dedupe here.
        // A set, not a scan over functions_: a large library discovers tens of
        // thousands of call targets and a linear check would make this quadratic.
        if (!analyzed_.insert(root.address).second) continue;
        if (functions_.size() >= options.maxFunctions) {
            budget::note(warnings_, "functions " + std::to_string(options.maxFunctions));
            break;
        }
        knownEntries_.insert(root.address);
        if (root.origin == FunctionOrigin::kCallTarget && unwound.count(root.address) != 0) root.origin = FunctionOrigin::kUnwind;
        descend(image, options, root, &pending);
        if (!byPlace && !unwound.empty() && root.origin != FunctionOrigin::kPltStub && !functions_.empty() && functions_.back().entry == root.address)
            modes.add(root.address, functions_.back().decodeArch);
    }

    if (options.linearSweepFallback && functions_.size() < options.maxFunctions) {
        const size_t sweepStart = pending.size();
        linearSweep(image, options, &pending);
        for (size_t i = sweepStart; i < pending.size(); ++i) {
            if (options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed)) {
                return Status::error(ErrorCode::kCancelled, "analysis cancelled");
            }
            const Root root = pending[i];
            if (!analyzed_.insert(root.address).second) continue;
            if (functions_.size() >= options.maxFunctions) {
                budget::note(warnings_, "functions " + std::to_string(options.maxFunctions));
                break;
            }
            descend(image, options, root, &pending);
        }
    }

    // Interior prologues have to become roots before the map closes: an absorbed
    // neighbour is already decoded, so the sweep skipped it and nothing would cut.
    seedInteriorEntries(image, options, &pending);
    cancellation::checkpoint();

    // Discovery order is an artefact of the worklist. Two functions sharing a
    // landing pad would otherwise take their decode mode from whichever was
    // visited first, and every per-function warning below would be emitted in
    // that order. Canonicalising the list here — after the bodies are complete,
    // before anything reads it for output — makes both independent of traversal.
    std::sort(functions_.begin(), functions_.end(),
              [](const Function& a, const Function& b) { return a.entry < b.entry; });
    rememberEntries(functions_);

    // Landing pads are only reachable through an unwinder, so descent leaves them
    // undecoded. They are decoded here, before the map closes, and their regions
    // become exception edges below.
    decodeExceptionHandlers(image, options);

    code_.finalize();
    return Status::success();
}

void CodeAnalyzer::buildBodies(const ElfImage& image, const std::map<Address, AddressEvidence>& named) {
    budget::GraphScope edges;
    // Bodies are cut at neighbours they only walk into before any CFG exists, so
    // a single coalesced block cannot hide the fusion.
    detachAbsorbedEntries(image, functions_);

    // An entry that another function calls does not depend on its address any more.
    if (!named.empty()) {
        std::unordered_set<Address> called;
        for (const Function& function : functions_)
            for (Address at : function.instructions)
                if (const InsnRecord* record = code_.find(at); record != nullptr && record->flow == FlowKind::kCall && record->target != function.entry)
                    called.insert(record->target);
        for (Function& function : functions_)
            if (knownByAddressOnly(function) && called.count(function.entry) != 0) function.origin = FunctionOrigin::kCallTarget;
    }

    // CFGs are built after the code map is finalised, because building one needs
    // random access to instructions by address.
    // Count materialized sweep functions, not candidates left on the worklist
    // when a resource limit stops analysis. This is reproducible from a snapshot.
    stats_.functionsFromSweep = 0;
    for (Function& function : functions_) {
        cancellation::checkpoint();
        function.cfg =
            ControlFlowGraph::build(code_, function.instructions, function.entry,
                                    function.resolvedIndirectJumps, function.exceptionRegions);
        stats_.blocks += function.cfg.size();
        stats_.edges += function.cfg.edgeCount();
        if (function.cfg.unresolvedExceptionEdges())
            addWarning(function.name + ": " + std::to_string(function.cfg.unresolvedExceptionEdges()) +
                       " validated exception edge(s) have no decoded landing-pad block");
        if (function.incomplete) ++stats_.incompleteFunctions;
        if (function.origin == FunctionOrigin::kLinearSweep) ++stats_.functionsFromSweep;

        if (function.name.empty()) function.name = generatedName(image, function.entry);
    }
}

Status CodeAnalyzer::analyzeDiscovery(const ElfImage& image, const Options& options,
                                     const std::map<Address, IndirectFlowReport>& proven,
                                     const std::map<Address, AddressEvidence>& named) {
    Options effective = options;
    for (const MemorySegment& segment : image.memory().segments()) {
        if ((segment.flags & kMemExec) != 0) effective.progressTotalBytes += segment.data.size();
    }
    if (effective.progress != nullptr) effective.progress->store(10, std::memory_order_relaxed);

    // Only all of the code shows whether a decided jump has another way into what decides it, and which
    // functions never return. When that is not what the walks have gone by, the code is found again.
    constexpr unsigned kMostTries = 8;
    for (unsigned decided = 1, ended = 1;;) {
        const Status status = findCode(image, effective, proven, named);
        if (!status.ok()) return status;
        if (!settleBranches()) {
            decidesBranches_ = decided++ < kMostTries;
            continue;
        }
        buildBodies(image, named);
        if (settleEnds(image)) break;
        openBranches_.clear();
        if (ended++ < kMostTries) continue;
        followsEnds_ = false;
        noReturn_.clear();
        leavingJumps_.clear();
    }
    if (!decidesBranches_) budget::note(warnings_, "branch convergence after 8 rounds, both paths retained");
    if (!followsEnds_) budget::note(warnings_, "function ends after 8 rounds, conservative successors retained");

    buildIndexes();
    classifyEntries(image);
    if (stats_.candidateEntries != 0 || stats_.dataEntries != 0) {
        addWarning(std::to_string(stats_.candidateEntries) +
                   " function root(s) are unproven candidates and " +
                   std::to_string(stats_.dataEntries) +
                   " decoded run(s) have no control transfer and read like data; "
                   "their entries are not proved function starts");
    }

    // The warning list leaves this function in canonical order, which also makes
    // the capped set deterministic: addWarning() drops everything past 256 as it
    // is emitted, so a sorted, truncated list is the only way the surviving
    // entries do not depend on which pass happened to emit first. analyze() sorts
    // again at its own publication point because it appends two more warnings.
    publishWarnings();

    stats_.instructions = code_.size();
    stats_.functions = functions_.size();
    hasState_ = true;
    if (effective.progress != nullptr) effective.progress->store(100, std::memory_order_relaxed);

    MINT_LOGI("analysis: %zu functions, %zu instructions, %zu blocks, %zu edges, "
              "%zu incomplete",
              stats_.functions, stats_.instructions, stats_.blocks, stats_.edges,
              stats_.incompleteFunctions);
    return Status::success();
}

const IndirectFlowSite* CodeAnalyzer::provenIndirectSite(Address entry, Address address, bool calls) const {
    const auto report = indirectFlowReports_.find(entry);
    if (report == indirectFlowReports_.end()) return nullptr;
    for (const auto& site : report->second.sites)
        if (site.address == address && site.calls() == calls && (site.complete || site.candidate) && !site.targets.empty()) return &site;
    return nullptr;
}

Address CodeAnalyzer::importSlot(const ElfImage& image, Address entry, const InsnRecord& record) const {
    if (record.flow != FlowKind::kIndirectCall && !isIndirectJump(record.flow)) return kNoAddress;
    ImportBinding import;
    Address slot = kNoAddress;
    if (x86PointerSlot(image, record, &slot)) return image.importBehind(slot, &import) ? slot : kNoAddress;
    const auto report = indirectFlowReports_.find(entry);
    if (report != indirectFlowReports_.end())
        for (const auto& site : report->second.sites) if (site.address == record.address) return site.importSlot;
    return kNoAddress;
}

bool CodeAnalyzer::endsProcess(Address entry, Address site) const {
    const auto report = indirectFlowReports_.find(entry);
    return report != indirectFlowReports_.end() && std::any_of(report->second.sites.begin(), report->second.sites.end(),
                                                               [&](const auto& item) { return item.address == site && item.endsProcess; });
}

bool CodeAnalyzer::leavesThroughPointer(Address entry, Address site) const {
    const auto report = indirectFlowReports_.find(entry);
    return report != indirectFlowReports_.end() && std::any_of(report->second.sites.begin(), report->second.sites.end(),
                                                               [&](const auto& item) { return item.address == site && item.pointerExit; });
}

bool CodeAnalyzer::callEndsPath(const ElfImage& image, Address entry, const InsnRecord& record) const {
    if (record.conditional) return false;
    // A linker writes a call of the instruction itself for a symbol that nobody defines.
    if (record.flow == FlowKind::kCall)
        return record.hasKnownTarget() && ((noReturn_.count(record.target) != 0 && record.target != record.address) || importNeverReturns(image, record.target));
    if (record.flow != FlowKind::kIndirectCall) return false;
    const Address slot = importSlot(image, entry, record);
    return slot != kNoAddress && importNeverReturns(image, slot);
}

std::vector<CodeAnalyzer::ProvenFlow> CodeAnalyzer::provenFlow(const ElfImage& image, const IndirectFlowReport& report) const {
    std::vector<ProvenFlow> result;
    const auto add = [&](Address at, unsigned kind, u64 a, u64 b) { result.push_back({at, kind, a, b}); };
    for (const IndirectFlowSite& site : report.sites) {
        // Discovery ends a path at a call that never returns. Where the instruction names the slot, it did so without a proof.
        if (site.importSlot != kNoAddress && (!site.call || importNeverReturns(image, site.importSlot))) {
            Address slot = kNoAddress;
            const InsnRecord* record = code_.find(site.address);
            if (record == nullptr || !x86PointerSlot(image, *record, &slot)) add(site.address, 0, site.importSlot, 0);
        }
        if (site.pointerExit) add(site.address, 9, 0, 0);
        if (!site.complete && !site.candidate) continue;
        for (const auto& target : site.targets)
            add(site.address, 1 + (site.calls() ? 1 : 0) + (site.candidate ? 2 : 0), target.address, static_cast<u64>(target.decodeArch));
        const ResolvedIndirectJump& table = site.switchTable;
        if (table.switchCases.empty()) continue;
        add(site.address, 5, table.selectorAddress, table.selectorRegister);
        add(site.address, 6, table.table, table.selectorWidth);
        for (const auto& item : table.switchCases) add(site.address, 7, item.value, item.target);
    }
    for (const auto& tail : report.tailCalls) add(tail.branch, 8, tail.target, 0);
    std::sort(result.begin(), result.end());
    return result;
}

bool CodeAnalyzer::sameProvenFlow(const ElfImage& image, const IndirectFlowReport& a, const IndirectFlowReport& b) const {
    return provenFlow(image, a) == provenFlow(image, b);
}

const char* CodeAnalyzer::proveOverPaths(const ElfImage& image, const Function& function, IndirectFlowReport* report, bool* weakened) const {
    // One function cannot monopolize a mobile analysis. Unsupported plugin
    // lifters and mixed-mode bodies remain unresolved rather than guessed.
    if (function.instructions.size() > 65536) return "the function is longer than a proof over all its paths may be";
    for (Address address : function.instructions) {
        const auto mode = instructionArchitectures_.find(address);
        if (mode != instructionArchitectures_.end() && mode->second != function.decodeArch) return "the function mixes two instruction sets";
    }
    // The rounds of an analysis find most functions as they were in the one before.
    std::vector<u64> inputs;
    const bool remembers = rounds_ != nullptr && function.indirectJumps == 0 && function.resolvedIndirectJumps.empty();
    if (remembers) {
        inputs = proofInputs(image, function);
        if (const auto proof = rounds_->proofs.find(function.entry); proof != rounds_->proofs.end() && proof->second.inputs == inputs) {
            *report = proof->second.report;
            return nullptr;
        }
    }
    IrFunction ir; SsaFunction ssa;
    // Old tail annotations are never inputs to their own native-state proof.
    Function checked=function;checked.tailCalls.clear();
    // Not every function is known yet, so only its own code tells what a callee does with the stack.
    const auto lift = [&](const Function& body, IrFunction* output) {
        if (!lifter_.liftFunction(body, image.memory(), output).ok()) return false;
        addCalleeCleanup(output, [&](Address target) { return calleeStack(image, target, [](Address) { return nullptr; }); }, image.format() == ImageFormat::kPe64);
        return output->verify().empty();
    };
    if (!openLifter(function.decodeArch) || !lift(checked, &ir)) return "the function has no valid IR";
    normalizeRegisterAccesses(&ir);
    std::vector<SsaRegisterRead> registers;
    if (!buildSsa(ir, &ssa, nullptr, &registers).ok() || !ssa.verify().empty()) return "the function has no valid SSA form";
    IndirectFlowOptions limits;
    limits.leaves = [&](Address jump, const IndirectFlowSources& from) { return isPointerExit(image, function, ir, ssa, jump, from); };
    if (!recoverIndirectFlow(image, ssa, report, limits).ok()) return "the function has too many values or computed transfers for a proof over all its paths";
    proveFromRuns(image, function, report);
    if(image.format()==ImageFormat::kElf64 && function.decodeArch==Arch::kX86_64 &&
        image.memory().byteOrder()==ByteOrder::kLittle && !image.memory().hasOverlaps()) {
        std::vector<u32> candidates;
        for(u32 i=0;i<ssa.insns.size();++i) {
            const auto& insn=ssa.insns[i];const auto* native=code_.find(insn.address);
            if(insn.op!=MintOp::kBranch || insn.use[0]>=ssa.values.size() || !native || native->flow!=FlowKind::kJump)continue;
            const auto& value=ssa.values[insn.use[0]];
            if(!value.storage.isConstant() || value.storage.size!=8 || value.storage.offset!=native->target ||
                native->target==function.entry || !functionBoundaries_.count(native->target) || excluded(native->target) ||
                std::binary_search(function.instructions.begin(),function.instructions.end(),native->target))continue;
            candidates.push_back(i);
        }
        // Share a per-function proof budget rather than giving each exit an
        // independent maximum. No partial proof of a site is ever published.
        if(!candidates.empty() && candidates.size()<=64) {
            MemoryAnalysis memory;
            if(analyzeMemory(ssa,&memory).ok() && (disassembler_.arch()==Arch::kX86_64 || disassembler_.open(Arch::kX86_64).ok()))for(auto index:candidates) {
                const auto& insn=ssa.insns[index];const auto target=ssa.values[insn.use[0]].storage.offset;
                const auto mode=instructionArchitectures_.find(target);
                if(!image.memory().isExecutable(target) || (mode!=instructionArchitectures_.end()&&mode->second!=Arch::kX86_64))continue;
                InsnRecord decoded;const auto bytes=image.memory().viewAt(target,15);
                if(!disassembler_.decode(target,bytes,&decoded) || decoded.flow==FlowKind::kInvalid || !decoded.size ||
                    decoded.next()<target || bytes.size()<decoded.size)continue;
                const auto* known=code_.find(target);
                if(known && (known->id!=decoded.id || known->size!=decoded.size || known->flow!=decoded.flow ||
                    ((decoded.flow!=FlowKind::kIndirectJump&&decoded.flow!=FlowKind::kIndirectCall)&&known->target!=decoded.target)))continue;
                bool overlap=false;
                for(size_t n=code_.lowerBound(target>14?target-14:0);n<code_.size()&&code_.instructions()[n].address<decoded.next();++n) {
                    const auto& other=code_.instructions()[n];
                    if(other.address!=target&&other.next()>target){overlap=true;break;}
                }
                if(overlap)continue;
                TailCallStateProof proof;TailCallAnalysisOptions limits;
                limits.maxWork=2000000/candidates.size();
                if(!proveX86SysvTailState(ssa,index,&memory,&proof,limits).ok() || !proof.complete)continue;
                report->tailCalls.push_back({insn.address,target});
                report->tailDependencies.push_back({target,decoded.next()});
            }
        }
    }
    std::sort(report->tailCalls.begin(),report->tailCalls.end(),[](const auto& a,const auto& b){return a.branch<b.branch;});
    checked.tailCalls=report->tailCalls;
    const Labels labels = labelsOf(function);
    if (function.indirectJumps != 0) {
        const auto publish = [&](GuardedSwitch table, const char* reason) {
            IndirectFlowSite site;
            site.address = table.jump.branch;
            site.candidate = true;
            site.confidence = IndirectFlowConfidence::kPartial;
            site.dependencies = std::move(table.dependencies);
            for (Address target : table.jump.targets) site.targets.push_back({target, target, function.decodeArch});
            site.switchTable = std::move(table.jump);
            site.provenance = {"guarded switch table"};
            site.reason = reason;
            const auto old = std::find_if(report->sites.begin(), report->sites.end(),
                [&](const auto& other) { return !other.call && other.address == site.address; });
            if (old == report->sites.end()) report->sites.push_back(std::move(site)); else *old = std::move(site);
        };
        std::vector<GuardedSwitch> guarded;
        const bool searched = recoverGuardedSwitches(image, ssa, registers, &guarded).ok();
        // The jump through a table of functions is a call.
        const auto leaves = [&](const ResolvedIndirectJump& jump) {
            const auto site = std::find_if(report->sites.begin(), report->sites.end(), [&](const auto& item) { return !item.call && item.address == jump.branch; });
            if (site == report->sites.end() || !std::all_of(jump.targets.begin(), jump.targets.end(), [&](Address target) { return isStart(labels, target); })) return false;
            if (!site->complete && !site->pointerExit) site->pointerExit = isPointerExit(image, function, ir, ssa, jump.branch, {{jump.targets.begin(), jump.targets.end()}, {}, {}});
            return site->pointerExit;
        };
        if (searched) for (auto& table : guarded) {
            if (leaves(table.jump)) continue;
            if (table.byteIndex && ((!labels.certain && leavesFrame(ir, table.jump.branch)) ||
                !std::all_of(table.jump.targets.begin(), table.jump.targets.end(), [&](Address target) { return isLabel(labels, target); }))) continue;
            publish(std::move(table), "guarded immutable table; the function around it is not closed");
        }
        const std::map<Address, bool> labelled = nameLabels(image, labels, ir, ssa, registers, report);
        *weakened |= !labelled.empty();
        // Case bodies can defeat a proof that held before they were known, for
        // example through an instruction with unmodelled register effects. The
        // table is then still worth following, but it can no longer be complete.
        // Labels that give the same targets need no guard, but it says how long a table of distances is.
        constexpr unsigned kMaxReducedGraphs = 8;
        unsigned reduced = 0;
        if (searched) for (const auto& jump : function.resolvedIndirectJumps) {
            const auto* record = code_.find(jump.branch);
            const auto open = labelled.find(jump.branch);
            if (!record || record->hasKnownTarget() ||
                std::any_of(report->sites.begin(), report->sites.end(), [&](const auto& site) {
                    return !site.call && site.address == jump.branch && (site.complete || site.candidate || site.pointerExit) &&
                        (open == labelled.end() ||
                         (!open->second && std::equal(site.targets.begin(), site.targets.end(), jump.targets.begin(), jump.targets.end(),
                                                      [](const auto& target, Address address) { return target.address == address; })));
                })) continue;
            *weakened = true;
            if (++reduced > kMaxReducedGraphs) break;
            Function without = withoutIndirectEdges(checked, jump.branch);
            IrFunction reducedIr;
            SsaFunction reducedSsa;
            std::vector<SsaRegisterRead> reducedRegisters;
            if (!lift(without, &reducedIr)) continue;
            normalizeRegisterAccesses(&reducedIr);
            if (!buildSsa(reducedIr, &reducedSsa, nullptr, &reducedRegisters).ok() || !reducedSsa.verify().empty() ||
                !recoverGuardedSwitches(image, reducedSsa, reducedRegisters, &guarded).ok()) continue;
            for (auto& table : guarded) if (table.jump.branch == jump.branch)
                publish(std::move(table), "guarded immutable table; its case bodies defeat the dominance or value proof");
        }
    }
    // The code behind a jump can come back to it with a value that nobody knows. The targets that led
    // there are still right, so they stay in the graph, and the function stays open.
    for (auto& site : report->sites) {
        if (site.call || site.complete || site.candidate || site.pointerExit || site.targets.empty() || site.importSlot != kNoAddress ||
            std::none_of(function.resolvedIndirectJumps.begin(), function.resolvedIndirectJumps.end(),
                         [&](const auto& jump) { return jump.branch == site.address; })) continue;
        site.candidate = *weakened = true;
    }
    if (remembers) rounds_->proofs[function.entry] = {std::move(inputs), *report};
    return nullptr;
}

std::vector<u64> CodeAnalyzer::proofInputs(const ElfImage& image, const Function& function) const {
    const ControlFlowGraph& graph = function.cfg;
    std::vector<u64> inputs;
    const auto add = [&](std::initializer_list<u64> values) { inputs.insert(inputs.end(), values); };
    add({static_cast<u64>(function.decodeArch), static_cast<u64>(function.exceptionSupport), function.instructions.size(), graph.blocks().size(), graph.decidedJumps().size()});
    inputs.insert(inputs.end(), function.instructions.begin(), function.instructions.end());
    for (const BasicBlock& block : graph.blocks()) {
        add({block.start, block.end, static_cast<u64>(block.terminator), block.successors.size(), block.exceptionSuccessors.size()});
        for (const CfgEdge& edge : block.successors) add({edge.target, static_cast<u64>(edge.kind)});
        for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) {
            const ExceptionActions& to = edge.actions;
            add({edge.target, u64{to.cleanup} | u64{to.catchType} << 1 | u64{to.catchAll} << 2 | u64{to.exceptionSpecification} << 3, edge.calls.size()});
            for (const auto& call : edge.calls) add({call.address, call.pushed});
        }
    }
    for (const DecidedJump& jump : graph.decidedJumps()) add({jump.address, u64{jump.taken}});
    // The proof of a tail call also looks at the instructions around its target.
    if (image.format() == ImageFormat::kElf64 && function.decodeArch == Arch::kX86_64) for (Address address : function.instructions) {
        const InsnRecord* jump = code_.find(address);
        if (jump == nullptr || jump->flow != FlowKind::kJump || functionBoundaries_.count(jump->target) == 0) continue;
        const Address target = jump->target;
        add({target});
        for (size_t n = code_.lowerBound(target - std::min<Address>(target, 14)); n < code_.size(); ++n) {
            const InsnRecord& near = code_.instructions()[n];
            if (near.address > target && near.address - target > 14) break;
            add({near.address, near.target, u64{near.id} | u64{near.size} << 16 | static_cast<u64>(near.flow) << 24});
        }
        add({kNoAddress});
    }
    return inputs;
}

void CodeAnalyzer::rememberEntries(const std::vector<Function>& functions) {
    foundedEntries_.clear();
    everyEntry_.clear();
    for (const Function& function : functions) {
        everyEntry_.push_back(function.entry);
        if (!knownByAddressOnly(function) && function.origin != FunctionOrigin::kLinearSweep) foundedEntries_.push_back(function.entry);
    }
    std::sort(foundedEntries_.begin(), foundedEntries_.end());
    std::sort(everyEntry_.begin(), everyEntry_.end());
}

bool CodeAnalyzer::isPointerExit(const ElfImage& image, const Function& function, const IrFunction& ir, const SsaFunction& ssa, Address jump,
                                 const IndirectFlowSources& from) const {
    constexpr unsigned kMostWords = 256;
    if (!leavesFrame(ir, jump)) return false;
    const Labels labels = labelsOf(function);
    const auto starts = [&](Address address) { return isStart(labels, address); };
    const auto elsewhere = [&](const ElfRelocation* relocation) {
        const ElfSymbol* symbol = relocation == nullptr || relocation->symbolName.empty() ? nullptr : image.findSymbol(relocation->symbolName);
        return symbol != nullptr && symbol->undefined;
    };
    const auto codeAt = [&](Address word, Address* target) {
        Address pointer = 0;
        if (elsewhere(image.relocationAt(word)) || !image.resolvePointer(word, &pointer)) return false;
        *target = image.canonicalAddress(pointer);
        return image.holdsCode(*target);
    };
    Address target = 0;
    for (const u64 number : from.code) if (number != 0 && !starts(image.canonicalAddress(number))) return false;
    for (const Address word : from.words) if (codeAt(word, &target) && !starts(target)) return false;
    for (const Address table : from.tables) {
        bool functions = false;
        for (unsigned n = 0; n < kMostWords; ++n) {
            const Address word = table + n * image.pointerSize();
            const ElfRelocation* relocation = image.relocationAt(word);
            u64 raw = 0;
            if (relocation == nullptr && image.memory().readUnsigned(word, image.pointerSize(), &raw) && raw == 0) continue;
            if (!elsewhere(relocation)) {
                if ((relocation == nullptr && image.isPositionIndependent()) || !codeAt(word, &target)) break;
                if (!starts(target)) return false;
            }
            functions = true;
        }
        if (!functions) return false;
    }
    const auto known = [&](Address address) {
        return std::any_of(function.resolvedIndirectJumps.begin(), function.resolvedIndirectJumps.end(), [&](const ResolvedIndirectJump& item) {
            return item.table == address || std::find(item.targets.begin(), item.targets.end(), address) != item.targets.end(); });
    };
    for (auto label = labels_.upper_bound(labels.code.start); label != labels_.end() && *label < labels.code.end; ++label)
        if (isLabel(labels, *label) && !known(*label)) return false;
    const std::vector<HandedOnAddress> named = handedOnAddresses(image, code_, ir, ssa);
    return std::all_of(named.begin(), named.end(), [&](const HandedOnAddress& item) {
        const Address address = image.canonicalAddress(item.pointer);
        return !image.holdsCode(address) || starts(address) || known(address);
    });
}

CodeAnalyzer::Labels CodeAnalyzer::labelsOf(const Function& function) const {
    Labels labels{{function.entry, kNoAddress}, true, function.decodeArch, 1};
    ArchitectureDescription mode;
    if (architectureDescription(function.decodeArch, &mode)) labels.alignment = std::max(1u, unsigned(mode.instructionAlignment));
    if (const AddressRange* extent = extentAround(function.entry)) {
        labels.code.end = extent->end;
    } else {
        labels.certain = false;
        for (const std::vector<Address>* entries : {&sortedFunctionBoundaries_, &foundedEntries_}) {
            const auto next = std::upper_bound(entries->begin(), entries->end(), function.entry);
            if (next != entries->end()) labels.code.end = std::min(labels.code.end, *next);
        }
    }
    return labels;
}

bool CodeAnalyzer::isStart(const Labels& labels, Address address) const {
    return functionBoundaries_.count(address) != 0 || (std::binary_search(everyEntry_.begin(), everyEntry_.end(), address) && !isLabel(labels, address));
}

bool CodeAnalyzer::isLabel(const Labels& labels, Address address) const {
    if (address <= labels.code.start || address >= labels.code.end || address % labels.alignment != 0 || excluded(address) ||
        functionBoundaries_.count(address) != 0 || std::binary_search(foundedEntries_.begin(), foundedEntries_.end(), address)) return false;
    const auto known = instructionArchitectures_.find(address);
    // Code of variable length has addresses inside instructions that something else reaches.
    return (code_.find(address) != nullptr || code_.covering(address) == nullptr) &&
        (known == instructionArchitectures_.end() || known->second == labels.arch);
}

bool CodeAnalyzer::runsOut(const ElfImage& image, const Labels& labels, Address address, const std::vector<AddressRange>& constants) const {
    constexpr unsigned kMostSteps = 4096;
    Disassembler decoder;
    if (!decoder.open(labels.arch).ok()) return false;
    for (unsigned step = 0; step < kMostSteps; ++step) {
        InsnRecord record;
        if (address >= labels.code.end || std::any_of(constants.begin(), constants.end(), [&](const AddressRange& item) { return address >= item.start && address < item.end; }) ||
            !decoder.decode(address, image.memory().viewAt(address, decodeLimit(address, decoder.maxInstructionSize())), &record)) return true;
        if (!fallsThrough(record.flow) || (record.flow == FlowKind::kCall && callEndsPath(image, labels.code.start, record))) return false;
        address = record.next();
    }
    return false;
}

const std::vector<Address>& CodeAnalyzer::writtenBy(const ElfImage& image) const {
    if (whole_ != nullptr) return whole_->writtenBy(image);
    if (written_ == nullptr) written_ = std::make_shared<const std::vector<Address>>(writtenAddresses(image, code_));
    return *written_;
}

bool CodeAnalyzer::readDistances(const ElfImage& image, const Labels& labels, const SsaFunction& ssa, const std::vector<SsaRegisterRead>& registers,
                                 const SsaInsn& jump, TargetTables* tables, const std::vector<Address>& named, bool inData, GuardedSwitch* output) const {
    const InsnRecord* record = code_.find(jump.address);
    if (record == nullptr || isTableWord(ssa, jump.use[0], image.pointerSize())) return false;
    const Address behind = record->next(), aligned = (behind + 3) & ~Address{3};
    OpenDistances table;
    table.branch = jump.address;
    table.start = behind;
    table.inData = inData;
    table.endOf = [&](Address start) {
        const auto next = [](const std::vector<Address>& from, Address address) {
            const auto found = std::upper_bound(from.begin(), from.end(), address);
            return found == from.end() ? kNoAddress : *found;
        };
        if (!inData) return next(named, aligned);
        const std::vector<Address>& written = writtenBy(image);
        const auto has = [&](const std::vector<Address>& from) { return std::binary_search(from.begin(), from.end(), start); };
        return has(named) || has(written) ? std::min(next(named, start), next(written, start)) : start;
    };
    std::vector<AddressRange> constants;  // What the function reads at addresses that it names.
    const auto readConstants = [&] {
        SsaConstants resolver(ssa, image);
        SsaConstants::Values values;
        for (const SsaInsn& insn : ssa.insns)
            if (!insn.dead && insn.op == MintOp::kLoad && resolver.resolve(insn.use[0], &values))
                for (const u64 address : values) constants.push_back({address, address + ssa.values[insn.dest].storage.size});
    };
    std::unordered_map<Address, OpenDistances::Place> places;
    table.placeAt = [&](Address address) {
        const auto [place, added] = places.emplace(address, OpenDistances::Place::kElsewhere);
        if (!added) return place->second;
        if (places.size() == 1) readConstants();
        const AddressRange* data = address > labels.code.start && address < labels.code.end ? dataAround(address) : nullptr;
        if (address == labels.code.end || (data != nullptr && data != dataAround(behind) && data != dataAround(aligned))) place->second = OpenDistances::Place::kNothing;
        else if (isLabel(labels, address)) place->second = runsOut(image, labels, address, constants) ? OpenDistances::Place::kNothing : OpenDistances::Place::kLabel;
        return place->second;
    };
    table.isCode = [&](Address address) { return code_.find(address) != nullptr; };
    table.assume = [&](SsaId id, u64* number) { return tables->assume(id, number); };
    return readOpenDistances(image, ssa, registers, table, output);
}

std::map<Address, bool> CodeAnalyzer::nameLabels(const ElfImage& image, const Labels& labels, const IrFunction& ir, const SsaFunction& ssa,
                                                 const std::vector<SsaRegisterRead>& registers, IndirectFlowReport* report) const {
    const auto siteAt = [&](Address address) {
        return std::find_if(report->sites.begin(), report->sites.end(),
                            [&](const IndirectFlowSite& site) { return !site.call && site.address == address; });
    };
    std::vector<Address> named;
    std::vector<ResolvedIndirectJump> found;
    TargetTables tables(image, ssa);
    std::map<Address, bool> answered;
    const auto answer = [&](IndirectFlowSite* site, bool distances, std::vector<IndirectFlowTarget> targets, std::vector<IndirectFlowDependency> words) {
        site->candidate = true;
        answered.emplace(site->address, distances);
        site->confidence = IndirectFlowConfidence::kPartial;
        site->reason = "nothing limits the index of the table; its " + std::to_string(targets.size()) +
            " labels in this function are possible targets, not a proven list";
        site->provenance = {distances ? "table of distances" : "table of labels"};
        site->targets = std::move(targets);
        site->dependencies = std::move(words);
    };
    for (const SsaInsn& insn : ssa.insns) {
        if (insn.dead || insn.op != MintOp::kBranchInd) continue;
        const auto site = siteAt(insn.address);
        if (site == report->sites.end() || site->complete || site->candidate || site->pointerExit || site->importSlot != kNoAddress) continue;
        if (named.empty()) named = namedAddresses(image, code_, ir, ssa);
        if (GuardedSwitch table; readDistances(image, labels, ssa, registers, insn, &tables, named, false, &table) ||
                                 readDistances(image, labels, ssa, registers, insn, &tables, named, true, &table)) {
            std::vector<IndirectFlowTarget> targets;
            for (Address target : table.jump.targets) targets.push_back({target, target, labels.arch});
            answer(&*site, true, std::move(targets), std::move(table.dependencies));
            if (table.jump.selectorAddress != kNoAddress) site->switchTable = std::move(table.jump);
            continue;
        }
        // Without a frame the jump can be a call through a table of functions, and those can be anywhere.
        if (!labels.certain && leavesFrame(ir, insn.address)) continue;
        LabelTable table = readLabelTable(image, ssa, insn, &tables, named, [&](Address address) { return isLabel(labels, address); });
        if (table.targets.size() < 2) continue;
        answer(&*site, false, std::move(table.targets), std::move(table.dependencies));
        if (table.cases.empty()) continue;
        ResolvedIndirectJump jump;
        jump.branch = insn.address;
        for (const IndirectFlowTarget& target : site->targets) jump.targets.push_back(target.address);
        jump.switchCases = std::move(table.cases);
        jump.table = table.start;
        found.push_back(std::move(jump));
    }
    std::vector<ResolvedIndirectJump> indexed;
    if (!found.empty()) indexed = indexOpenTables(image, ssa, registers, found, [&](SsaId id, u64* number) { return tables.assume(id, number); });
    // The jumps of one table are written as one choice, by the index or by the address.
    for (ResolvedIndirectJump& jump : indexed) {
        const auto shares = [&](const ResolvedIndirectJump& other) { return other.table == jump.table; };
        if (std::count_if(found.begin(), found.end(), shares) == std::count_if(indexed.begin(), indexed.end(), shares))
            siteAt(jump.branch)->switchTable = jump;
    }
    return answered;
}

Status CodeAnalyzer::proveIndirectFlow(const ElfImage& image, const Function& function, IndirectFlowReport* report, bool overPaths) const {
    *report = {}; report->functionEntry = function.entry;
    if (!hasComputedFlow(image, function)) { report->converged = true; return Status::success(); }
    bool weakened = false;
    if (const char* obstacle = overPaths ? proveOverPaths(image, function, report, &weakened)
                                         : "the program has more code with computed transfers than one pass proves over all paths") {
        *report = {}; report->functionEntry = function.entry;
        for (Address address : function.instructions) {
            const auto* record = code_.find(address);
            if (!record || (record->flow != FlowKind::kIndirectCall && !isIndirectJump(record->flow))) continue;
            IndirectFlowSite site;
            site.address = address;
            site.call = record->flow == FlowKind::kIndirectCall;
            site.reason = obstacle;
            report->sites.push_back(std::move(site));
        }
        proveFromRuns(image, function, report);
    }
    for (auto& site : report->sites) {
        const auto* record = code_.find(site.address);
        const bool followed = site.complete || site.candidate;
        if (!record || (site.call ? record->flow != FlowKind::kIndirectCall : !isIndirectJump(record->flow))) site.complete = site.candidate = false;
        for (const auto& target : site.targets) {
            const auto mode = instructionArchitectures_.find(target.address);
            // Code of variable length has addresses inside instructions that something else reaches.
            const size_t next = code_.lowerBound(target.address);
            const bool inside = !site.switchTable.switchCases.empty() && !site.switchTable.openEnded && next > 0 &&
                code_.instructions()[next - 1].next() > target.address;
            if (inside || excluded(target.address) || (mode != instructionArchitectures_.end() && mode->second != target.decodeArch) ||
                (!site.switchTable.switchCases.empty()&&target.address!=function.entry&&functionBoundaries_.count(target.address))) site.complete = site.candidate = false;
        }
        if (followed && !site.complete && !site.candidate) {
            site.confidence = IndirectFlowConfidence::kPartial;
            site.reason = "target conflicts with authoritative data, instruction ownership or decode mode";
        }
    }
    // A guard dominates its dispatcher only on a graph with no missing edge, so
    // all candidates of a function are accepted together or not at all.
    if (!weakened && std::any_of(report->sites.begin(), report->sites.end(), [](const auto& site) { return site.candidate; }) &&
        closedOverIndirectJumps(function, *report)) {
        for (auto& site : report->sites) if (site.candidate) {
            site.candidate = false;
            site.complete = true;
            site.confidence = IndirectFlowConfidence::kProven;
            site.reason = site.switchTable.switchCases.empty() ? "all paths have bounded proven executable targets"
                : "dominating guard, immutable table and every case decoded in a closed CFG";
        }
    }
    return Status::success();
}

Function CodeAnalyzer::withoutIndirectEdges(const Function& function, Address branch) const {
    Function result = function;
    result.resolvedIndirectJumps.erase(
        std::remove_if(result.resolvedIndirectJumps.begin(), result.resolvedIndirectJumps.end(),
                       [&](const auto& jump) { return jump.branch == branch; }),
        result.resolvedIndirectJumps.end());
    const auto& blocks = function.cfg.blocks();
    std::vector<u8> seen(blocks.size(), 0);
    std::vector<u32> pending;
    const auto visit = [&](u32 id) {
        if (id < seen.size() && !seen[id]) { seen[id] = 1; pending.push_back(id); }
    };
    for (const auto& block : blocks) if (block.contains(function.entry)) visit(block.id);
    while (!pending.empty()) {
        const auto& block = blocks[pending.back()];
        pending.pop_back();
        for (const auto& edge : block.exceptionSuccessors) visit(edge.target);
        const bool cut = isIndirectJump(block.terminator) && block.contains(branch);
        for (const auto& edge : block.successors)
            if (!cut || (block.terminator == FlowKind::kCondIndirectJump && blocks[edge.target].start == block.end)) visit(edge.target);
    }
    const auto reached = [&](Address address) {
        return std::any_of(blocks.begin(), blocks.end(),
                           [&](const auto& block) { return seen[block.id] && block.contains(address); });
    };
    result.instructions.clear();
    for (const auto& block : blocks) {
        if (!seen[block.id]) continue;
        const auto first = std::lower_bound(function.instructions.begin(), function.instructions.end(), block.start);
        const auto last = std::lower_bound(first, function.instructions.end(), block.end);
        result.instructions.insert(result.instructions.end(), first, last);
    }
    std::sort(result.instructions.begin(), result.instructions.end());
    result.exceptionRegions.erase(
        std::remove_if(result.exceptionRegions.begin(), result.exceptionRegions.end(),
                       [&](const auto& region) { return !reached(region.landingPad); }),
        result.exceptionRegions.end());
    result.cfg = ControlFlowGraph::build(code_, result.instructions, result.entry,
                                         result.resolvedIndirectJumps, result.exceptionRegions);
    return result;
}

bool CodeAnalyzer::closedOverIndirectJumps(const Function& function, const IndirectFlowReport& report) const {
    if (stats_.reachedInstructionLimit || function.undecodableSites ||
        (function.exceptionSupport != ExceptionSupport::kAbsent &&
         function.exceptionSupport != ExceptionSupport::kDecoded)) return false;
    for (Address address : function.instructions) {
        const auto* record = code_.find(address);
        if (!record) return false;
        if (record->flow == FlowKind::kJump || record->flow == FlowKind::kCondJump) {
            // A direct branch must lead to decoded code or to another function.
            if (!record->hasKnownTarget() ||
                (!code_.find(record->target) && !functionBoundaries_.count(record->target) && !excluded(record->target))) return false;
        }
        if (!isIndirectJump(record->flow)) continue;
        std::vector<Address> targets;
        if (record->hasKnownTarget()) targets.push_back(record->target);
        else {
            const auto site = std::find_if(report.sites.begin(), report.sites.end(),
                [&](const auto& item) { return !item.call && item.address == address; });
            if (site != report.sites.end() && site->pointerExit) continue;
            if (site == report.sites.end() || (!site->complete && !site->candidate)) return false;
            // Without a table the targets rest on what every register holds.
            if (report.opaque && site->candidate && site->switchTable.switchCases.empty()) return false;
            for (const auto& target : site->targets) {
                if (site->candidate && !std::binary_search(function.instructions.begin(),
                                                           function.instructions.end(), target.address)) return false;
                targets.push_back(target.address);
            }
        }
        // The proof ran on this graph, so its edges must already be in it.
        const auto edges = std::find_if(function.resolvedIndirectJumps.begin(), function.resolvedIndirectJumps.end(),
            [&](const auto& jump) { return jump.branch == address; });
        if (edges == function.resolvedIndirectJumps.end() || edges->targets != targets) return false;
    }
    return true;
}

Status CodeAnalyzer::analyze(const ElfImage& image, const Options& options) try {
    struct Remembering {
        explicit Remembering(CodeAnalyzer* analyzer) : analyzer_(analyzer) { forget(); analyzer_->rounds_ = std::make_shared<Rounds>(); }
        ~Remembering() { forget(); }
        void forget() const { analyzer_->rounds_.reset(); analyzer_->branchJudge_.forget(); }
        CodeAnalyzer* analyzer_;
    } const remembering(this);
    ComputedFlow flow;
    answersFromRuns_ = decidesBranches_ = true;
    openBranches_.clear();
    noReturn_.clear();
    leavingJumps_.clear();
    followsEnds_ = true;
    Options effective = options;
    // Discovery can repeat when proven SSA edges expose previously unseen
    // blocks. Expose phase progress instead of prematurely reporting 100%.
    effective.progress = nullptr;
    if (options.progress) options.progress->store(10, std::memory_order_relaxed);

    // A function that is known by its address can name others, and it can show that an earlier
    // one was a label. Both change what is found, so the search ends when every entry taken
    // for its address still has that evidence and no other address has it.
    const auto kMaxSteps = budget::limits().discoveryIterations;
    constexpr unsigned kMaxGrowingSteps = 16;
    std::map<Address, AddressEvidence> named;
    std::map<Address, unsigned> dropped, droppedLabels;
    labels_.clear();
    bool settled = false, complete = false;
    for (unsigned step = 0; step < kMaxSteps; ++step) {
        Status status = settleIndirectFlow(image, effective, named, &flow, &settled);
        if (!status.ok()) return status;
        if (!settled) break;
        std::map<Address, AddressEvidence> evidence;
        std::set<Address> labels;
        status = collectAddressEvidence(image, effective, &evidence, &labels);
        if (!status.ok()) return status;
        bool changed = false;
        for (auto label = labels_.begin(); label != labels_.end();) {
            if (labels.count(*label) != 0) { ++label; continue; }
            ++droppedLabels[*label];
            label = labels_.erase(label);
            changed = true;
        }
        for (auto item = named.begin(); item != named.end();) {
            const Function* function = functionAt(item->first);
            if (evidence.count(item->first) != 0 ||
                (item->second.origin != FunctionOrigin::kCallTarget && function != nullptr && !knownByAddressOnly(*function))) { ++item; continue; }
            ++dropped[item->first];
            item = named.erase(item);
            changed = true;
        }
        if (step < kMaxGrowingSteps) {
            for (const auto& item : evidence) {
                const Function* function = functionAt(item.first);
                if ((function == nullptr || function->origin == FunctionOrigin::kLinearSweep) && dropped[item.first] < 2 && named.insert(item).second) changed = true;
            }
            for (Address label : labels) if (droppedLabels[label] < 2 && labels_.insert(label).second) changed = true;
        }
        addressEvidence_ = std::move(evidence);
        if (options.progress) options.progress->store(std::min(99, 83 + static_cast<int>(step)), std::memory_order_relaxed);
        if (!changed) { complete = true; break; }
    }
    if (settled && !complete) {
        // Without agreement no entry rests on an address alone.
        named.clear();
        labels_.clear();
        const Status status = settleIndirectFlow(image, effective, named, &flow, &settled);
        if (!status.ok()) return status;
        budget::note(warnings_, "address discovery after " + std::to_string(kMaxSteps) + " iterations");
    }
    if (!settled) {
        // Never retain stale proof edges when widening discovered an unknown path
        // or the fixedpoint exceeded its bound. The ordinary static/table pass is
        // the safe fallback; all failed general evidence remains display-only.
        labels_.clear();
        answersFromRuns_ = false;
        const Status status = analyzeDiscovery(image, effective, {}, {});
        if (!status.ok()) return status;
        discardedSwitchProposals_ = true;
        budget::note(warnings_, "general indirect-flow fixedpoint limit reached, general CFG targets left unresolved");
    } else {
        discardedSwitchProposals_ = warnAboutOpenJumps(flow) || !flow.refuted.empty();
    }
    if (!complete) {
        std::set<Address> labels;
        const Status status = collectAddressEvidence(image, effective, &addressEvidence_, &labels);
        if (!status.ok()) return status;
    }
    publishWarnings();
    if (options.progress) options.progress->store(100, std::memory_order_relaxed);
    return Status::success();
} catch (const budget::Exceeded& excess) {
    hasState_ = false;
    return excess.status();
}

const Function* CodeAnalyzer::functionAt(Address entry) const {
    auto it = functionByEntry_.find(entry);
    return it == functionByEntry_.end() ? nullptr : &functions_[it->second];
}

const Function* CodeAnalyzer::functionContaining(Address addr) const {
    auto it = functionByInstruction_.find(addr);
    return it == functionByInstruction_.end() ? nullptr : &functions_[it->second];
}

const std::vector<Address>& CodeAnalyzer::callersOf(Address entry) const {
    auto it = callers_.find(entry);
    return it == callers_.end() ? kNoCallers : it->second;
}

const std::vector<Address>& CodeAnalyzer::everyCallerOf(Address entry) const {
    const Function* function = functionAt(entry);
    if (function == nullptr || function->entryEvidence == EntryEvidence::kShared) return kNoCallers;
    return callersOf(entry);
}

}  // namespace mint
