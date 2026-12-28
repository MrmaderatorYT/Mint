#include "mint/analysis/code_analyzer.h"

#include <algorithm>
#include <deque>
#include <limits>
#include <memory>

#include "mint/analysis/address_entries.h"
#include "mint/analysis/no_return.h"
#include "mint/analysis/reference_analysis.h"
#include "mint/base/cancellation.h"
#include "mint/ir/lifter.h"
#include "mint/ir/normalize.h"
#include "mint/ir/tail_exits.h"
#include "mint/ssa/ssa_builder.h"

namespace mint {
namespace {

using AddressRange = CodeAnalyzer::AddressRange;

/// The longest body an unproven entry is followed through.
constexpr size_t kMaxProbedInstructions = 20000;
constexpr size_t kMaxLiftedInstructions = 65536;

std::vector<AddressRange> merged(std::vector<AddressRange> ranges) {
    size_t comparisons = 0;
    std::sort(ranges.begin(), ranges.end(), [&](const AddressRange& a, const AddressRange& b) {
        cancellation::poll(comparisons++);
        return a.start < b.start;
    });
    std::vector<AddressRange> result;
    for (const AddressRange& range : ranges) {
        if (range.start >= range.end) continue;
        if (!result.empty() && result.back().end >= range.start) result.back().end = std::max(result.back().end, range.end);
        else result.push_back(range);
    }
    return result;
}

const AddressRange* rangeAt(const std::vector<AddressRange>& ranges, Address address) {
    const auto next = std::upper_bound(ranges.begin(), ranges.end(), address,
        [](Address value, const AddressRange& range) { return value < range.start; });
    return next != ranges.begin() && address < std::prev(next)->end ? &*std::prev(next) : nullptr;
}

/// True when a range of the sorted list has an address in [first, last].
bool meets(const std::vector<AddressRange>& ranges, Address first, Address last) {
    const auto next = std::upper_bound(ranges.begin(), ranges.end(), last,
        [](Address value, const AddressRange& range) { return value < range.start; });
    return next != ranges.begin() && std::prev(next)->end > first;
}

/// Where the file keeps code. The section list is finer than the segments, which
/// can hold strings and tables next to the code.
std::vector<AddressRange> codeRanges(const ElfImage& image) {
    std::vector<AddressRange> result;
    for (const ElfSection& section : image.sections())
        if (section.executable() && section.size != 0 && section.addr <= std::numeric_limits<Address>::max() - section.size)
            result.push_back({section.addr, section.addr + section.size});
    if (result.empty())
        for (const MemorySegment& segment : image.memory().segments())
            if (segment.executable()) result.push_back({segment.start, segment.start + segment.data.size()});
    return merged(std::move(result));
}

/// The length of an instruction that only fills space, or 0.
size_t fillerLength(Arch arch, ByteView bytes) {
    const auto at = [&](size_t n) { return n < bytes.size() ? bytes.data()[n] : 0x100; };
    const auto word = [&] { u32 value = 0; return bytes.read(0, &value) ? u64{value} : ~u64{0}; };
    switch (arch) {
        case Arch::kX86_64: case Arch::kX86_32: {
            if (at(0) == 0x90 || at(0) == 0xcc) return 1;
            size_t n = 0;
            while (at(n) == 0x66 || at(n) == 0x2e) ++n;
            if (at(n) == 0x90) return n + 1;
            if (at(n) != 0x0f || at(n + 1) != 0x1f || at(n + 2) > 0xff || (at(n + 2) & 0x38) != 0) return 0;
            const unsigned mode = at(n + 2) >> 6, base = at(n + 2) & 7;
            if (mode == 3) return n + 3;
            const size_t scaled = base == 4 ? 1 : 0;
            return n + 3 + scaled + (mode == 1 ? 1 : mode == 2 ? 4 : base == 5 ? 4 : 0);
        }
        case Arch::kAArch64: return word() == 0xd503201f || word() == 0 ? 4 : 0;
        case Arch::kArm32: return word() == 0xe320f000 || word() == 0xe1a00000 || word() == 0 ? 4 : 0;
        case Arch::kThumb: return (at(0) == 0x00 && at(1) == 0xbf) || (at(0) == 0xc0 && at(1) == 0x46) || (at(0) == 0 && at(1) == 0) ? 2 : 0;
        case Arch::kRiscV32: case Arch::kRiscV64: return word() == 0x13 ? 4 : (at(0) == 0x01 || at(0) == 0) && at(1) == 0 ? 2 : 0;
        default: return 0;
    }
}

}  // namespace

bool CodeAnalyzer::hasBreakpointContinuation(const ElfImage& image, Arch arch, const InsnRecord& trap) const {
    // HLT #0xf000 is a semihosting call. Resuming it can change registers.
    if (!resumesAfterBreakpoint(image, arch, trap.address, false)) return false;
    const MemoryMap& memory = image.memory();

    // Probe without publishing any instructions or changing Thumb IT state. Even
    // in a stripped image never look through a function boundary or a data range.
    const Address start = trap.next();
    const auto* segment = memory.segmentAt(trap.address);
    if (!segment || start <= trap.address || start >= segment->end()) return false;
    const auto* extent = extentAround(trap.address);
    const Address end = std::min(segment->end(), extent ? extent->end : kNoAddress);
    if (start >= end) return false;
    const size_t limit = decodeLimit(trap.address, std::min<Address>(4096, end - trap.address));
    const Address stop = trap.address + limit;
    if (start >= stop) return false;
    const ByteView first = memory.viewAt(start, std::min<Address>(16, stop - start));
    if (first.empty()) return false;
    // In stripped code a run of filler is more likely to separate functions.
    // A single NOP is also common at a point where execution can resume.
    const size_t fill = fillerLength(arch, first);
    if (!extent && fill && (fill >= stop - start ||
        fillerLength(arch, memory.viewAt(start + fill, std::min<Address>(16, stop - start - fill))))) return false;

    Disassembler decoder;
    if (!decoder.open(arch).ok()) return false;
    std::vector<Address> pending{start}, exits;
    std::unordered_map<Address, std::vector<Address>> predecessors;
    predecessors.try_emplace(start);
    const size_t budget = std::min<size_t>(instructionLimit_, 512);
    while (!pending.empty()) {
        const Address at = pending.back();
        pending.pop_back();
        if (at < start || at >= stop || functionBoundaries_.count(at)) return false;
        if (predecessors.size() > budget) return false;
        const ByteView bytes = memory.viewAt(at, std::min<Address>(decoder.maxInstructionSize(), stop - at));
        InsnRecord next;
        if (bytes.empty() || !decoder.decode(at, bytes, &next) || !next.size || next.size > bytes.size()) return false;
        // Zero fill decodes as ADD on x86 and as a shift on Thumb.
        if (std::all_of(bytes.data(), bytes.data() + next.size, [](u8 byte) { return byte == 0; })) return false;
        const auto follow = [&](Address to) {
            const auto [where, added] = predecessors.try_emplace(to);
            if (added) pending.push_back(to);
            where->second.push_back(at);
        };
        switch (next.flow) {
            case FlowKind::kReturn: exits.push_back(at); break;
            case FlowKind::kCondReturn: exits.push_back(at); follow(next.next()); break;
            case FlowKind::kJump: case FlowKind::kCondJump:
                if (!next.hasKnownTarget()) return false;
                follow(image.canonicalAddress(next.target));
                if (next.flow == FlowKind::kCondJump) follow(next.next());
                break;
            case FlowKind::kNormal: case FlowKind::kCall: case FlowKind::kIndirectCall:
                follow(next.next());
                break;
            default: return false;
        }
    }
    // A return on one arm cannot justify an unrelated closed loop on another.
    while (!exits.empty()) {
        const auto found = predecessors.find(exits.back());
        exits.pop_back();
        if (found == predecessors.end()) continue;
        exits.insert(exits.end(), found->second.begin(), found->second.end());
        predecessors.erase(found);
    }
    return predecessors.empty();
}

std::unordered_map<Address, Address> CodeAnalyzer::definitionsBehindStubs(const ElfImage& image) const {
    std::unordered_map<Address, Address> own, result;
    for (const auto& stub : image.pltStubs())
        if (const Address linked = image.linkedFunction(stub.first); linked != kNoAddress) own.emplace(stub.first, linked);
    if (own.empty()) return result;
    std::unordered_set<Address> entries;
    for (const Function& function : functions_) entries.insert(function.entry);
    for (const Function& function : functions_) {
        if (std::none_of(function.callees.begin(), function.callees.end(), [&](Address callee) { return own.count(callee) != 0 && result.count(callee) == 0; })) continue;
        for (Address address : function.instructions) {
            const InsnRecord* record = code_.find(address);
            if (record == nullptr || record->flow != FlowKind::kCall || record->conditional || !record->hasKnownTarget()) continue;
            const auto found = own.find(record->target);
            if (found == own.end()) continue;
            Address next = record->next();
            for (unsigned n = 0; n < 32 && entries.count(next) == 0; ++n) {
                const size_t length = fillerLength(function.decodeArch, image.memory().viewAt(next, 16));
                if (length == 0) break;
                next += length;
            }
            if (entries.count(next) != 0) result.insert(*found);
        }
    }
    return result;
}

bool CodeAnalyzer::knownByAddressOnly(const Function& function) const {
    // A pointer relocation of an ELF file makes its target a boundary before anything is decoded.
    return function.origin == FunctionOrigin::kAddress ||
        (function.origin == FunctionOrigin::kRelocation && functionBoundaries_.count(function.entry) == 0);
}

Status CodeAnalyzer::collectAddressEvidence(const ElfImage& image, const Options& options,
                                            std::map<Address, AddressEvidence>* evidence, std::set<Address>* insideFunctions) const {
    evidence->clear();
    insideFunctions->clear();
    if (!options.followCalls || stats_.reachedInstructionLimit) return Status::success();
    ArchitectureDescription description;
    if (!architectureDescription(image.arch(), &description) || description.decode != nullptr) return Status::success();
    const auto cancelled = [&] { return options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed); };
    const auto stopped = [] { return Status::error(ErrorCode::kCancelled, "analysis cancelled"); };

    // An address says more than a prologue that the sweep has met.
    const auto weak = [&](const Function& function) { return knownByAddressOnly(function) || function.origin == FunctionOrigin::kLinearSweep; };

    // `left` is the code that no better-founded function owns, without the fill between functions. An unknown
    // function can only start in `open`, the part of it that lies in no known function.
    const std::vector<AddressRange> code = codeRanges(image);
    // In an ELF file every relocated pointer to code starts as the entry of a function. The ones
    // that nothing calls can still turn out to be labels or no code at all.
    std::unordered_set<Address> uncertain;
    for (const Function& function : functions_)
        if (function.origin == FunctionOrigin::kRelocation && !knownByAddressOnly(function)) uncertain.insert(function.entry);
    if (!uncertain.empty())
        for (const InsnRecord& record : code_.instructions()) if (record.flow == FlowKind::kCall) uncertain.erase(record.target);
    enum : u8 { kNobody, kUncertain, kFounded };
    std::vector<u8> owned(code_.size(), kNobody);
    for (const Function& function : functions_) {
        cancellation::checkpoint();
        if (weak(function) || function.instructions.empty()) continue;
        const u8 owner = uncertain.count(function.entry) != 0 ? kUncertain : kFounded;
        size_t n = code_.lowerBound(function.instructions.front());
        for (Address address : function.instructions) {
            while (n < code_.size() && code_.instructions()[n].address < address) ++n;
            if (n < code_.size() && code_.instructions()[n].address == address) owned[n] = std::max(owned[n], owner);
        }
    }
    const auto without = [&](std::vector<AddressRange> taken) {
        std::vector<AddressRange> rest;
        const auto leave = [&](Address start, Address end) {
            const Arch arch = image.arch();
            while (start < end) {
                cancellation::tick();
                const size_t length = fillerLength(arch, image.memory().viewAt(start, static_cast<size_t>(std::min<Address>(end - start, 16))));
                if (length == 0 || length > end - start) break;
                start += length;
            }
            if (start < end) rest.push_back({start, end});
        };
        taken = merged(std::move(taken));
        size_t n = 0;
        for (const AddressRange& range : code) {
            Address at = range.start;
            while (n < taken.size() && taken[n].end <= at) ++n;
            for (size_t k = n; k < taken.size() && taken[k].start < range.end; ++k) {
                if (taken[k].start > at) leave(at, taken[k].start);
                at = std::max(at, taken[k].end);
            }
            if (at < range.end) leave(at, range.end);
        }
        return rest;
    };
    std::vector<AddressRange> taken = excludedRanges_;
    for (size_t n = 0; n < code_.size(); ++n)
        if (owned[n] != kNobody) taken.push_back({code_.instructions()[n].address, code_.instructions()[n].next()});
    const std::vector<AddressRange> left = without(taken);
    for (const std::vector<AddressRange>* extents : {&unwindExtents_, &symbolExtents_}) taken.insert(taken.end(), extents->begin(), extents->end());
    const std::vector<AddressRange> open = without(std::move(taken));

    // A word can name a label although nothing tells which jump reads it, or whether any does.
    std::set<Address> unread;
    const bool elf = image.format() == ImageFormat::kElf64 || image.format() == ImageFormat::kElf32;
    if (elf && (!unwindExtents_.empty() || !symbolExtents_.empty())) for (const ElfRelocation& relocation : image.relocations()) {
        cancellation::tick();
        Address pointer = 0;
        if (!relocation.symbolName.empty() || !holdsPointer(image, relocation) || !image.resolvePointer(relocation.offset, &pointer)) continue;
        const Address target = image.canonicalAddress(pointer);
        if (insideExtent(target) && functionContaining(target) == nullptr && functionBoundaries_.count(target) == 0 && rangeAt(code, target) != nullptr) unread.insert(pointer);
    }
    // To the linker of a Mach-O file the table of a `switch` behind its function looks like another function.
    std::unordered_set<Address> listed;
    for (const ElfSymbol& symbol : image.symbols()) if (symbol.onlyListed) listed.insert(symbol.value);
    for (const Function& function : functions_)
        for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps) if (listed.count(jump.table) != 0) insideFunctions->insert(jump.table);
    if (open.empty() && uncertain.empty() && labels_.empty() && unread.empty()) return Status::success();

    std::unordered_set<Address> sectionStarts;
    for (const ElfSection& section : image.sections()) sectionStarts.insert(section.addr);
    const auto founded = [&](Address entry) {
        if (functionBoundaries_.count(entry) != 0) return true;
        const Function* function = functionAt(entry);
        return function != nullptr && !weak(*function);
    };
    std::vector<Address> certain;
    for (Address entry : sortedFunctionBoundaries_) if (uncertain.count(entry) == 0) certain.push_back(entry);
    for (const Function& function : functions_) if (!weak(function) && uncertain.count(function.entry) == 0) certain.push_back(function.entry);
    for (const ArmUnwindEntry& mark : unwindMarks_) certain.push_back(image.canonicalAddress(mark.start));  // No function goes on behind one.
    std::sort(certain.begin(), certain.end());

    Disassembler decoder;
    Lifter lifter;
    BranchJudge judge;
    const std::set<Address> nothing;
    struct Body {
        Function function;
        CodeMap code;
        IrFunction ir;
        SsaFunction ssa;
        struct Call { Address site, target; size_t behind; };  // `behind` is only for follow()
        std::vector<Call> calls;
    };
    const auto lift = [&](Body* body) {
        if (lifter.arch() != body->function.decodeArch || !lifter.ready()) if (!lifter.open(body->function.decodeArch).ok()) return false;
        if (!lifter.liftFunction(body->function, image.memory(), &body->ir).ok() || !body->ir.verify().empty()) return false;
        normalizeRegisterAccesses(&body->ir);
        return buildSsa(body->ir, &body->ssa).ok() && body->ssa.verify().empty();
    };

    // The linker puts a few instructions between a jump and a target that is too far away, and every
    // function that jumps there shares them.
    const auto passesOn = [&](Address address) {
        const Function* owner = functionContaining(address);
        const BasicBlock* block = owner == nullptr ? nullptr : owner->cfg.block(owner->cfg.blockAt(address));
        if (block == nullptr || block->terminator != FlowKind::kIndirectJump) return false;
        Address last = block->start;
        code_.follow(block->start, block->insnCount, [&](const InsnRecord& insn) { last = insn.address; return true; });
        return owner->leavesFor(last) != kNoAddress;
    };

    // Follows the code from `pointer` the way discovery would. False when it cannot be the code of a
    // function that starts there. A call target is followed only for what it contains, and so is a
    // label, which can go on in the rest of its function. Both are known to run: what goes wrong
    // behind one of their calls shows that the call does not return. The code that a corrected word
    // names is followed up to its calls, and what goes wrong there shows that it is no function.
    enum class Look { kEntry, kWord, kCalled, kLabel };
    size_t work = 0;
    std::unordered_set<Address> shared;  // entries in the code of a function that jumps there, see findShared()
    std::unordered_map<Address, Address> words;  // the code that corrected words name although nothing calls it, and the pointers
    const auto free = [&](Address address, Look look, Address entry) {
        if (rangeAt(look == Look::kLabel ? left : open, address) != nullptr) return true;
        const InsnRecord* record = code_.find(address);
        if (record == nullptr || insideExtent(address)) return false;
        return shared.count(entry) != 0 || (words.count(entry) != 0 && owned[static_cast<size_t>(record - code_.instructions().data())] == kUncertain);
    };
    const auto follow = [&](Address pointer, Arch mode, Body* body, Look look) {
        const Address entry = image.canonicalAddress(pointer);
        Function& function = body->function;
        function.entry = function.lowAddress = function.highAddress = entry;
        function.decodeArch = mode;
        // No function starts with four empty bytes.
        if (u32 first = 0; image.memory().viewAt(entry, 4).read(0, &first) && first == 0) return false;
        if (decoder.arch() != function.decodeArch || !decoder.isOpen()) if (!decoder.open(function.decodeArch).ok()) return false;
        // The calls have numbers in the order they are met. Each step knows the last one before it, or 0.
        struct Step { Address at; size_t behind; InsnRecord record; };
        struct Behind { size_t call; bool wrong; };
        std::vector<Behind> calls{{0, false}};
        std::unordered_set<Address> seen;
        std::vector<Step> pending{{entry, 0, {}}}, steps;
        BranchWalk walk(&judge, image.memory(), function.decodeArch, entry, nothing);
        size_t behind = 0;
        bool possible = true, leaves = false, turns = false;
        // A jump may end at the start of a function, and code may run into one only behind a call that does not return.
        const auto enter = [&](Address to, bool jump) {
            if (to == entry || seen.count(to)) { turns = turns || jump; return; }
            if (jump && (founded(to) || passesOn(to))) { leaves = true; return; }
            if (founded(to) && !(uncertain.count(to) != 0 && words.count(entry) != 0)) { possible = false; return; }
            if (!jump && sectionStarts.count(to) != 0) { possible = false; return; }  // Nor does code run on into the next section.
            if (!free(to, look, entry) && fillerLength(function.decodeArch, image.memory().viewAt(to, 16)) == 0) {
                possible = possible && look == Look::kLabel;
                return;
            }
            pending.push_back({to, behind, {}});
        };
        const auto jumpTo = [&](Address target) {
            const size_t own = behind;
            for (const DecidedBranch& both : walk.enter(target)) {
                const auto jump = std::find_if(steps.begin(), steps.end(), [&](const Step& done) { return done.at == both.jump.address; });
                behind = jump == steps.end() ? own : jump->behind;
                enter(both.otherWay(), !both.taken);
            }
            behind = own;
            enter(target, true);
        };
        // Data read as code calls places where no instruction starts. The other way round, the instruction there can be
        // data when its function has run into bytes that are none.
        const auto insideInstruction = [&](Address target) {
            const InsnRecord* covering = code_.find(target) == nullptr ? code_.covering(target) : nullptr;
            const Function* owner = covering != nullptr ? functionContaining(covering->address) : nullptr;
            return covering != nullptr && (look == Look::kEntry || owner == nullptr || owner->undecodableSites == 0);
        };
        const auto endsBehindCall = [&](Address next) {
            for (unsigned n = 0; n < 32; ++n) {
                if (founded(next) || rangeAt(code, next) == nullptr) return true;
                const size_t length = fillerLength(function.decodeArch, image.memory().viewAt(next, 16));
                if (length == 0) return false;
                next += length;
            }
            return true;
        };
        const auto step = [&](Step* next) {
            const Address at = next->at;
            InsnRecord& decoded = next->record;
            if (excluded(at) || rangeAt(code, at) == nullptr) return false;
            const ByteView bytes = image.memory().viewAt(at, decodeLimit(at, decoder.maxInstructionSize()));
            if (bytes.empty() || !decoder.decode(at, bytes, &decoded) || decoded.size == 0) return false;
            if (decoded.flow == FlowKind::kTrap && hasBreakpointContinuation(image, function.decodeArch, decoded))
                decoded.flow = FlowKind::kBreakpoint;
            const Address named = decoded.target;
            if (decoded.hasKnownTarget()) decoded.target = image.canonicalAddress(decoded.target);
            InsnRecord record = decoded;
            walk.add(&record);
            switch (record.flow) {
                case FlowKind::kBreakpoint:
                case FlowKind::kNormal:
                    enter(record.next(), false);
                    break;
                case FlowKind::kCondReturn:
                    leaves = true;
                    enter(record.next(), false);
                    break;
                case FlowKind::kReturn: leaves = true; break;
                case FlowKind::kTrap: break;
                case FlowKind::kInvalid: return false;
                case FlowKind::kCondIndirectJump:
                    enter(record.next(), false);
                    [[fallthrough]];
                case FlowKind::kIndirectJump:
                    leaves = true;
                    ++function.indirectJumps;
                    break;
                case FlowKind::kCondJump:
                    enter(record.next(), false);
                    [[fallthrough]];
                case FlowKind::kJump:
                    if (!record.hasKnownTarget()) return false;
                    jumpTo(record.target);
                    break;
                case FlowKind::kCall: case FlowKind::kIndirectCall: {
                    bool ends = callEndsPath(image, entry, record);
                    if (record.flow == FlowKind::kCall && record.hasKnownTarget() && record.target != record.next()) {
                        if (rangeAt(code, record.target) == nullptr || insideInstruction(record.target)) return false;
                        const Function* callee = functionAt(record.target);
                        ends = ends || (callee != nullptr && callee->noReturn && !record.conditional);
                        body->calls.push_back({at, named, behind});
                    }
                    if (look == Look::kWord) break;
                    calls.push_back({behind, false});
                    behind = calls.size() - 1;
                    if (!ends && !endsBehindCall(record.next())) enter(record.next(), false);
                    else leaves = true;
                    break;
                }
            }
            return possible;
        };
        while (!pending.empty()) {
            cancellation::tick();
            Step next = pending.back();
            pending.pop_back();
            behind = next.behind;
            if (calls[behind].wrong || !seen.insert(next.at).second) continue;
            if (steps.size() >= kMaxProbedInstructions || ++work > options.maxInstructions) return false;
            if (step(&next)) {
                steps.push_back(next);
                continue;
            }
            if (look == Look::kEntry || next.behind == 0) return false;
            calls[next.behind].wrong = possible = true;
        }
        if (look == Look::kEntry && !leaves && !turns) return false;
        for (Behind& item : calls) item.wrong = item.wrong || calls[item.call].wrong;
        body->calls.erase(std::remove_if(body->calls.begin(), body->calls.end(), [&](const Body::Call& item) { return calls[item.behind].wrong; }), body->calls.end());
        for (const Step& done : steps) {
            if (calls[done.behind].wrong) continue;
            body->code.insert(done.record);
            function.instructions.push_back(done.at);
            function.highAddress = std::max(function.highAddress, done.record.next());
            function.lowAddress = std::min(function.lowAddress, done.at);
        }
        std::sort(function.instructions.begin(), function.instructions.end());
        body->code.finalize();
        for (const auto& [address, branch] : walk.decided()) body->code.decide(address, branch.taken);
        function.cfg = ControlFlowGraph::build(body->code, function.instructions, entry);
        return true;
    };

    // Targets of the jumps of a function: labels, not functions. `inside` has the ones of jumps that cannot be tail calls.
    std::unordered_set<Address> labels, inside;
    std::unordered_set<Address> starts;  // addresses in the data that a relocated word or a function names
    struct Tables { Address entry; std::vector<Address> tables; };
    std::deque<Tables> jumps;
    const u64 width = image.pointerSize();
    const auto pointerRelocation = [&](const ElfRelocation& relocation) { return relocation.symbolName.empty() && holdsPointer(image, relocation); };
    const auto readsTables = [&](const Body& body) {
        for (Address value : namedAddresses(image, body.code, body.ir, body.ssa)) if (image.relocationAt(value) != nullptr) starts.insert(value);
        std::vector<SsaId> targets;
        for (const SsaInsn& insn : body.ssa.insns)
            // Without a frame the jump can be a tail call, and its targets functions.
            if (!insn.dead && insn.op == MintOp::kBranchInd && !leavesFrame(body.ir, insn.address)) targets.push_back(insn.use[0]);
        Tables found{body.function.entry, TargetTables(image, body.ssa).of(targets)};
        starts.insert(found.tables.begin(), found.tables.end());
        if (!found.tables.empty()) jumps.push_back(std::move(found));
    };

    struct Named { AddressEvidence evidence; bool called; };
    std::deque<Named> queue;
    std::unordered_set<Address> queued;
    const auto suggest = [&](Address pointer, Address site, FunctionOrigin origin, bool called) {
        const Address entry = image.canonicalAddress(pointer);
        ArchitectureDescription mode;
        if (!free(entry, Look::kEntry, entry) || !architectureDescription(image.calledArchitecture(pointer), &mode) || entry % mode.instructionAlignment != 0) return;
        if (queued.insert(entry).second) queue.push_back({{pointer, site, origin}, called});
    };
    const auto search = [&](const Body& body, const CodeMap& instructions) {
        for (const HandedOnAddress& address : handedOnAddresses(image, instructions, body.ir, body.ssa))
            suggest(address.pointer, address.site, FunctionOrigin::kAddress, false);
    };
    const auto visitLabel = [&](Address pointer) {
        const auto body = std::make_unique<Body>();
        if (functionAt(image.canonicalAddress(pointer)) != nullptr || !follow(pointer, image.architectureAt(pointer), body.get(), Look::kLabel)) return;
        // No function has this code, but it is known to run, so what it calls is a function,
        // also where another one jumps to it and has its code.
        for (const Body::Call& call : body->calls) {
            const Function* known = functionAt(image.canonicalAddress(call.target));
            if (known == nullptr || known->origin == FunctionOrigin::kCallTarget || known->origin == FunctionOrigin::kLinearSweep)
                (*evidence)[image.canonicalAddress(call.target)] = {call.target, call.site, FunctionOrigin::kCallTarget};
            suggest(call.target, call.site, FunctionOrigin::kCallTarget, true);
        }
        if (lift(body.get())) search(*body, body->code);
    };
    // A label lies between the entry of its function and the next function. A table can run on into the next one.
    const auto readLabels = [&] {
        for (; !jumps.empty(); jumps.pop_front()) {
            const Tables jump = jumps.front();
            const auto next = std::upper_bound(certain.begin(), certain.end(), jump.entry);
            const Address end = next == certain.end() ? kNoAddress : *next;
            for (Address table : jump.tables)
                for (Address slot = table; slot == table || starts.count(slot) == 0; slot += width) {
                    cancellation::tick();
                    const ElfRelocation* relocation = image.relocationAt(slot);
                    Address pointer = 0;
                    if (relocation == nullptr || !pointerRelocation(*relocation) || !image.resolvePointer(slot, &pointer)) break;
                    const Address target = image.canonicalAddress(pointer);
                    if (rangeAt(code, target) == nullptr) break;
                    if (target > jump.entry && target < end) inside.insert(target);
                }
        }
    };

    for (const ElfRelocation& relocation : image.relocations()) {
        cancellation::tick();
        Address pointer = 0;
        if (!pointerRelocation(relocation) || !image.resolvePointer(relocation.offset, &pointer)) continue;
        const Address entry = image.canonicalAddress(pointer);
        starts.insert(pointer);
        if (uncertain.count(entry) != 0) evidence->emplace(entry, AddressEvidence{pointer, relocation.offset, FunctionOrigin::kRelocation});
        if (uncertain.count(entry) != 0 || labels_.count(entry) != 0) words.emplace(entry, pointer);
    }
    for (const Function& function : functions_)
        for (const ResolvedIndirectJump& jump : function.resolvedIndirectJumps) labels.insert(jump.targets.begin(), jump.targets.end());

    // A function without a frame has no unwind data in a PE file. When only the data name it and another function ends with a
    // jump to it, it looks like a part of that one. It is none when no jump of that function takes its target from a table that
    // nobody could read.
    const auto findShared = [&] {
        for (const ElfRelocation& relocation : image.relocations()) {
            cancellation::tick();
            Address pointer = 0;
            if (!pointerRelocation(relocation) || rangeAt(code, relocation.offset) != nullptr || !image.resolvePointer(relocation.offset, &pointer)) continue;
            const Address entry = image.canonicalAddress(pointer);
            if (code_.find(entry) != nullptr && !founded(entry)) shared.insert(entry);
        }
        if (shared.empty()) return;
        for (const InsnRecord& record : code_.instructions()) if (fallsThrough(record.flow)) shared.erase(record.next());
        for (const Function& function : functions_)
            if (function.indirectJumps != function.resolvedIndirectJumps.size())
                for (Address address : function.instructions) shared.erase(address);
    };
    if (!elf) findShared();

    // A word next to instructions can belong to a table of the code around it.
    for (const ElfRelocation& relocation : image.relocations()) {
        cancellation::tick();
        Address pointer = 0;
        if (pointerRelocation(relocation) && rangeAt(code, relocation.offset) == nullptr && image.resolvePointer(relocation.offset, &pointer))
            suggest(pointer, relocation.offset, FunctionOrigin::kRelocation, false);
    }

    const Arch arch = image.arch();
    // Cheap look at the bytes: can an instruction of the function form an address of open code?
    const auto mayName = [&](const Function& function) {
        if (arch != Arch::kX86_64 && arch != Arch::kX86_32 && arch != Arch::kAArch64) return true;
        if (arch == Arch::kX86_32 && image.format() != ImageFormat::kPe64 && image.isPositionIndependent()) return true;
        size_t n = function.instructions.empty() ? 0 : code_.lowerBound(function.instructions.front());
        for (Address address : function.instructions) {
            while (n < code_.size() && code_.instructions()[n].address < address) ++n;
            if (n >= code_.size()) break;
            const InsnRecord& record = code_.instructions()[n];
            const ByteView bytes = image.memory().viewAt(address, record.size);
            u32 word = 0;
            if (arch == Arch::kAArch64) {
                if (!bytes.read(0, &word)) continue;
                const i64 high = static_cast<i32>(word << 8) >> 13, low = (word >> 29) & 3;
                if ((word & 0x9f000000u) == 0x10000000u && rangeAt(open, address + static_cast<u64>(high * 4 + low)) != nullptr) return true;
                if ((word & 0x9f000000u) == 0x90000000u) {
                    const Address page = (address & ~Address{0xfff}) + static_cast<u64>((high * 4 + low) * 4096);
                    if (meets(open, page, page + 0xfff)) return true;
                }
                if ((word & 0xff000000u) == 0x58000000u) return true;  // a pointer from a literal pool
                continue;
            }
            for (size_t at = 1; at + 4 <= record.size; ++at) {
                if (!bytes.read(at, &word)) break;
                if (rangeAt(open, word) != nullptr) return true;
                if (arch == Arch::kX86_64 && rangeAt(open, record.next() + static_cast<u64>(static_cast<i64>(static_cast<i32>(word)))) != nullptr) return true;
                u64 wide = 0;
                if (arch == Arch::kX86_64 && at + 8 <= record.size && bytes.read(at, &wide) && rangeAt(open, wide) != nullptr) return true;
            }
        }
        return false;
    };
    for (const Function& function : functions_) {
        if (cancelled()) return stopped();
        const bool jumpsByTable = elf ? function.indirectJumps != 0 && (!uncertain.empty() || !labels_.empty())
                                      : function.indirectJumps > function.resolvedIndirectJumps.size() && !starts.empty();
        if (function.instructions.empty() || function.instructions.size() > kMaxLiftedInstructions || (!jumpsByTable && !mayName(function))) continue;
        Body body;
        body.function = function;
        if (!lift(&body)) continue;
        readsTables(body);
        search(body, code_);
    }

    readLabels();
    for (Address pointer : unread) visitLabel(pointer);
    // Constants and the empty place behind the last function have addresses, too.
    for (const auto& [entry, pointer] : words) {
        if (cancelled()) return stopped();
        if (inside.count(entry) != 0) continue;
        const auto body = std::make_unique<Body>();
        if (!follow(pointer, wordArchitecture(image, pointer), body.get(), Look::kWord) || !lift(body.get()) || !entryContradiction(body->ssa).empty()) inside.insert(entry);
    }

    // The unwind table does not say ARM or Thumb, and the addresses above do.
    ArmModes modes;
    if (!unwindMarks_.empty())
        for (const Function& function : functions_) if (function.origin != FunctionOrigin::kPltStub) modes.add(function.entry, function.decodeArch);
    for (const ArmUnwindEntry& mark : unwindMarks_) suggest(modes.pointerTo(image, mark.start), mark.record, FunctionOrigin::kAddress, false);

    // What a new body names or calls can lead to more of them.
    while (!queue.empty()) {
        if (cancelled()) return stopped();
        const Named next = queue.front();
        queue.pop_front();
        const Address entry = image.canonicalAddress(next.evidence.pointer);
        const auto body = std::make_unique<Body>();
        if (!follow(next.evidence.pointer, image.calledArchitecture(next.evidence.pointer), body.get(), next.called ? Look::kCalled : Look::kEntry) || !lift(body.get())) continue;
        if (!next.called) {
            if (!entryContradiction(body->ssa).empty()) continue;
            evidence->emplace(entry, next.evidence);
        }
        if (functionAt(entry) != nullptr) continue;  // searched above
        readsTables(*body);
        search(*body, body->code);
        for (const Body::Call& call : body->calls) suggest(call.target, call.site, FunctionOrigin::kCallTarget, true);
        readLabels();
    }
    for (auto item = evidence->begin(); item != evidence->end();)
        item = inside.count(item->first) || (labels.count(item->first) && !uncertain.count(item->first)) ? evidence->erase(item) : std::next(item);
    for (Address label : inside) if (uncertain.count(label) != 0 || labels_.count(label) != 0) insideFunctions->insert(label);
    return Status::success();
}

}  // namespace mint
