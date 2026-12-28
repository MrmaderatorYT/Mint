#include "mint/analysis/release09_form.h"

#include <algorithm>
#include <cstdio>
#include <set>
#include <tuple>
#include <unordered_set>

#include "mint/analysis/address_entries.h"
#include "mint/analysis/local_variables.h"
#include "mint/disasm/disassembler.h"
#include "mint/ir/stack_analysis.h"

namespace mint {
namespace {

/// One edge for each protected range: from the first block that the range overlaps, or from
/// the last one in front of it.
void attachExceptionEdges(const std::vector<ExceptionRegion>& regions, ControlFlowGraph* cfg) {
    std::vector<BasicBlock>& blocks = cfg->mutableBlocks();
    for (BasicBlock& block : blocks) {
        block.exceptionSuccessors.clear();
        block.exceptionPredecessors.clear();
    }
    for (const ExceptionRegion& region : regions) {
        const u32 to = cfg->blockAt(region.landingPad);
        const auto overlap = std::lower_bound(blocks.begin(), blocks.end(), region.start,
            [](const BasicBlock& block, Address address) { return block.end <= address; });
        u32 from = cfg->blockAt(region.start);
        if (overlap != blocks.end() && overlap->start < region.end) from = overlap->id;
        else if (from == kNoBlock && overlap != blocks.begin()) from = (overlap - 1)->id;
        if (from == kNoBlock || to == kNoBlock || from == to) continue;
        std::vector<ExceptionCfgEdge>& edges = blocks[from].exceptionSuccessors;
        if (std::any_of(edges.begin(), edges.end(), [&](const ExceptionCfgEdge& edge) { return edge.target == to; })) continue;
        ExceptionCfgEdge edge;
        edge.target = to;
        edge.actions = region.actions;
        edges.push_back(std::move(edge));
        blocks[to].exceptionPredecessors.push_back(from);
    }
}

u32 wordAt(const ElfImage& image, Address address) {
    u32 word = 0;
    const ByteView bytes = image.memory().viewAt(address, 4);
    return bytes.size() == 4 && bytes.read<u32>(0, &word) ? word : 0;
}

/// `tbz` or `tbnz`.
bool testsBit(u32 word) { return (word & 0x7e000000u) == 0x36000000u; }

/// `stp x29, x30, [sp, #n]`, with or without writeback, `sub sp, sp, #n` or `paciasp`.
bool setsUpFrame(u32 word) {
    return (word & 0xffc07fffu) == 0xa9807bfdu || (word & 0xffc07fffu) == 0xa9007bfdu ||
           (word & 0xffc003ffu) == 0xd10003ffu || word == 0xd503233fu;
}

using Addresses = std::unordered_set<Address>;

/// Instructions of `owned` that a pointer in the file names.
Addresses pointedAt(const Addresses& owned, const ElfImage& image) {
    Addresses result;
    if (image.format() != ImageFormat::kElf64 && image.format() != ImageFormat::kElf32) return result;
    for (const ElfRelocation& relocation : image.relocations()) {
        Address target = 0;
        if (holdsPointer(image, relocation) && image.resolvePointer(relocation.offset, &target) &&
            owned.count(image.canonicalAddress(target)) != 0)
            result.insert(image.canonicalAddress(target));
    }
    return result;
}

InsnRecord decodeAt(const ElfImage& image, Address address, Disassembler* disassembler) {
    InsnRecord record;
    if (!disassembler->decode(address, image.memory().viewAt(address, disassembler->maxInstructionSize()), &record)) {
        record.address = address;
        record.size = disassembler->minInstructionSize();
        record.flow = FlowKind::kInvalid;
        record.target = kNoAddress;
    }
    if (record.hasKnownTarget()) record.target = image.canonicalAddress(record.target);
    return record;
}

/// Reads code as 0.9 did where that differs from now. On RISC-V it did not know the bit-manipulation
/// extensions, so a function ended at the first such instruction. On ARM and Thumb the order matters:
/// its decoder kept the alias of an earlier instruction, and Capstone took whatever named pc after a
/// `pop` for a return, until the next alias. Many functions ended at an `add r0, pc, r0` that way.
class Release09Reader {
public:
    static bool needed(Arch arch) {
        return arch == Arch::kArm32 || arch == Arch::kThumb || arch == Arch::kRiscV32 || arch == Arch::kRiscV64;
    }
    /// `afterPop`: what the function that 0.9 read before this one left behind, on ARM.
    Release09Reader(const ElfImage& image, Arch arch, bool afterPop) : image_(image) {
        if (!disassembler_.open(arch, true).ok() || (arch != Arch::kArm32 && arch != Arch::kThumb)) return;
        // `pop.w {r4, r5}` or `push.w {r4, r5}`.
        const u8 thumb[] = {static_cast<u8>(afterPop ? 0xbd : 0x2d), static_cast<u8>(afterPop ? 0xe8 : 0xe9), 0x30, 0x00};
        const u8 arm[] = {0x30, 0x00, static_cast<u8>(afterPop ? 0xbd : 0x2d), static_cast<u8>(afterPop ? 0xe8 : 0xe9)};
        InsnRecord ignored;
        (void)disassembler_.decode(0, ByteView(arch == Arch::kThumb ? thumb : arm, 4), &ignored);
    }
    InsnRecord read(const InsnRecord& present) {
        if (!disassembler_.isOpen()) return present;
        InsnRecord record = decodeAt(image_, present.address, &disassembler_);
        if (record.flow == FlowKind::kCondReturn) record.flow = FlowKind::kCondJump;
        return record;
    }

private:
    const ElfImage& image_;
    Disassembler disassembler_;
};

bool coveredBySymbol(const ElfImage& image, Address address) {
    const std::vector<ElfSymbol>& symbols = image.symbols();
    return std::any_of(symbols.begin(), symbols.end(), [&](const ElfSymbol& symbol) {
        return !symbol.undefined && symbol.isFunction() && address >= symbol.value && address - symbol.value < symbol.size;
    });
}

std::string hex(u64 value) {
    char text[24];
    std::snprintf(text, sizeof(text), "%llx", static_cast<unsigned long long>(value));
    return text;
}

void mix(u64* hash, u64 value) {
    for (unsigned n = 0; n < 8; ++n) *hash = (*hash ^ static_cast<u8>(value >> (n * 8))) * 1099511628211ULL;
}

/// What 0.9 put into the identities of a function: everything in its SSA form, numbers included.
u64 fingerprint(const SsaFunction& function) {
    u64 hash=1469598103934665603ULL;
    mix(&hash,1);mix(&hash,function.entry);mix(&hash,static_cast<u8>(function.arch));
    for(const auto& v:function.values) {
        mix(&hash,static_cast<u8>(v.def));mix(&hash,v.defIndex);mix(&hash,static_cast<u8>(v.storage.space));mix(&hash,v.storage.offset);mix(&hash,v.storage.size);
    }
    for(const auto& insn:function.insns) {
        mix(&hash,static_cast<u8>(insn.op));mix(&hash,insn.address);mix(&hash,insn.dest);mix(&hash,insn.block);mix(&hash,insn.dead);mix(&hash,insn.laneWidth);
        for(auto use:insn.use)mix(&hash,use);
        for(auto def:insn.clobbers)mix(&hash,def);
        if(insn.op==MintOp::kTailCall && !insn.callInputs.empty()) {
            mix(&hash,0x7461696cULL);mix(&hash,insn.callInputs.size());
            for(auto input:insn.callInputs)mix(&hash,input);
        }
        if(!insn.switchCases.empty()) {
            mix(&hash,0x737769746368ULL);mix(&hash,insn.switchCases.size());
            for(const auto& arm:insn.switchCases){mix(&hash,arm.value);mix(&hash,arm.target);}
        }
    }
    for(const auto& phi:function.phis) {mix(&hash,phi.dest);mix(&hash,phi.block);mix(&hash,phi.dead);for(auto arg:phi.args)mix(&hash,arg);}
    for(const auto& block:function.blocks) {mix(&hash,block.start);mix(&hash,block.end);for(auto next:block.successors)mix(&hash,next);}
    for(const auto& returned:function.abiReturnValues){mix(&hash,returned.instruction);mix(&hash,returned.storage.offset);mix(&hash,returned.storage.size);mix(&hash,returned.value);}
    return hash;
}

/// Slots of `shape` that have another offset in `present`, because 0.9 began the function behind the
/// instruction that makes the frame. The instructions that use a slot are the same in both.
std::map<std::string, std::string> movedSlots(const SsaFunction& shape, const SsaFunction& present) {
    std::map<std::string, std::string> result;
    if (shape.entry == present.entry) return result;
    // The slot of each access: the instruction, the accesses of this width in front of it there, and the width.
    using Access = std::tuple<Address, u8, u32>;
    const auto slots = [](const SsaFunction& function) {
        std::map<Access, std::string> found;
        std::map<std::pair<i64, u8>, std::string> names;
        for (const LocalVariable& variable : localVariables(function))
            if (variable.stack) names.emplace(std::make_pair(variable.stackOffset, variable.width), variable.identity);
        StackAnalysis stack;
        if (!analyzeStackMemory(function, &stack).ok()) return found;
        std::map<std::pair<Address, u8>, u32> seen;
        for (const StackAccess& access : stack.accesses) {
            const StackSlot& slot = stack.slots[access.slot];
            const Address at = function.insns[access.instruction].address;
            const auto name = names.find({slot.offset, slot.width});
            const u32 number = seen[{at, slot.width}]++;
            if (name != names.end()) found.emplace(Access(at, slot.width, number), name->second);
        }
        return found;
    };
    const std::map<Access, std::string> now = slots(present);
    std::map<std::string, std::set<std::string>> forward, backward;
    for (const auto& [access, slot] : slots(shape))
        if (const auto same = now.find(access); same != now.end()) {
            forward[slot].insert(same->second);
            backward[same->second].insert(slot);
        }
    for (const auto& [slot, others] : forward)
        if (others.size() == 1 && backward[*others.begin()].size() == 1) result.emplace(slot, *others.begin());
    return result;
}

}  // namespace

bool startedFunctionInRelease09(const Function& function, Address at, const ElfImage& image) {
    const u32 first = function.cfg.entry();
    if (first >= function.cfg.blocks().size() || at <= function.entry || at >= function.cfg.blocks()[first].end) return false;
    if (image.arch() == Arch::kAArch64) return setsUpFrame(wordAt(image, at)) && !coveredBySymbol(image, at);
    return image.arch() == Arch::kX86_32 && at - function.entry >= 5 && pushesProgramCounter(image.memory().viewAt(at - 5, 6));
}

std::string release09Guard(const SsaFunction& shape) { return hex(fingerprint(shape)); }

std::map<std::string, std::string> release09Identities(const SsaFunction& shape, const SsaFunction& present) {
    std::map<std::string, std::string> result;
    std::set<std::string> known;
    for (const LocalVariable& variable : localVariables(present)) known.insert(variable.identity);
    const std::string guard = release09Guard(shape);
    const std::map<std::string, std::string> moved = movedSlots(shape, present);
    for (const LocalVariable& variable : localVariables(shape)) {
        const bool below = variable.stackOffset < 0;
        const u64 distance = below ? u64{0} - static_cast<u64>(variable.stackOffset) : static_cast<u64>(variable.stackOffset);
        const std::string identity = variable.stack ? "stack:" + guard + (below ? ":m" : ":p") + hex(distance) + ":" + hex(variable.width)
                                                    : "ssa:" + guard + ":" + hex(variable.value);
        const auto slot = moved.find(variable.identity);
        const std::string& now = slot == moved.end() ? variable.identity : slot->second;
        if (known.count(now) != 0) result.emplace(identity, now);
    }
    return result;
}

bool isRelease09Identity(const std::string& identity) {
    // `ssa:<64-bit hash>:<number>` or `stack:<64-bit hash>:<place>`. The present ones name a place after
    // `ssa:` and have a guard of 32 bits.
    const size_t first = identity.find(':'), second = identity.find(':', first + 1);
    if (first == std::string::npos || second == std::string::npos) return false;
    if (identity.compare(0, first, "stack") == 0) return second - first - 1 > 8;
    return identity.find_first_not_of("0123456789abcdef", second + 1) == std::string::npos;
}

void release09Shapes(const Function& function, Address entry, const CodeAnalyzer& analyzer, const ElfImage& image,
                     const std::function<bool(const Function&)>& visit) {
    const Arch arch = image.arch(), decoded = function.decodeArch == Arch::kUnknown ? arch : function.decodeArch;
    Addresses owned(function.instructions.begin(), function.instructions.end());
    if (owned.count(entry) == 0) return;
    CodeMap body;
    // Code that 0.9 read as well: behind a call without return, where a jump never leads, or where one leaves for
    // another function that no symbol names.
    std::vector<Address> behind;
    std::vector<ResolvedIndirectJump> further;
    // What 0.9 read on ARM depends on the order, so only the reader below may read the code like that.
    Disassembler disassembler, former;
    const bool onX86 = arch == Arch::kX86_64 || arch == Arch::kX86_32;
    const auto add = [&](InsnRecord record) {
        if (record.decided) {
            record = record.undecided();
            behind.insert(behind.end(), {record.next(), record.target});
        }
        // Some traps were nothing special for 0.9, and neither was `loop`.
        const bool another = record.flow == FlowKind::kTrap || record.flow == FlowKind::kBreakpoint ||
                             (onX86 && record.flow == FlowKind::kCondJump);
        if (another && (former.isOpen() || former.open(decoded, true).ok())) {
            record = decodeAt(image, record.address, &former);
            if (record.flow == FlowKind::kNormal) behind.push_back(record.next());
        }
        if (arch == Arch::kAArch64 && record.flow == FlowKind::kCondJump && testsBit(wordAt(image, record.address)))
            record.target = kNoAddress;
        if ((record.flow == FlowKind::kCall || record.flow == FlowKind::kIndirectCall) && owned.count(record.next()) == 0)
            behind.push_back(record.next());
        if ((record.flow == FlowKind::kJump || record.flow == FlowKind::kCondJump) && record.hasKnownTarget()) behind.push_back(record.target);
        body.insert(record);
    };
    for (const Address address : function.instructions) {
        const InsnRecord* found = analyzer.code().find(address);
        if (found == nullptr) return;
        add(*found);
    }
    constexpr size_t kMostBehind = 20000;
    const std::vector<Address>& boundaries = analyzer.functionBoundaries();
    while (!behind.empty() && owned.size() < function.instructions.size() + kMostBehind) {
        const Address address = behind.back();
        behind.pop_back();
        if (owned.count(address) != 0 || !image.memory().isExecutable(address) ||
            std::binary_search(boundaries.begin(), boundaries.end(), address)) continue;
        if (!disassembler.isOpen() && !disassembler.open(decoded).ok()) return;
        owned.insert(address);
        const InsnRecord record = decodeAt(image, address, &disassembler);
        add(record);
        if (fallsThrough(record.flow)) behind.push_back(record.next());
        if (const Function* other = analyzer.functionAt(address); other != nullptr && other->entry != function.entry)
            for (const ResolvedIndirectJump& jump : other->resolvedIndirectJumps) {
                further.push_back(jump);
                behind.insert(behind.end(), jump.targets.begin(), jump.targets.end());
            }
    }
    body.finalize();
    Addresses cuts = pointedAt(owned, image);
    // What the linker moved out of a function was a function when the file has a name for it.
    for (const ElfSymbol& symbol : image.symbols()) if (symbol.moved && owned.count(symbol.value) != 0) cuts.insert(symbol.value);
    if (arch == Arch::kX86_32)
        for (const Address address : owned)
            if (pushesProgramCounter(image.memory().viewAt(address, 6))) cuts.insert(address + 5);

    // Only a function with unwind data has handlers, and that data names its first instruction.
    Function base = function;
    base.entry = entry;
    base.resolvedIndirectJumps.insert(base.resolvedIndirectJumps.end(), further.begin(), further.end());
    // 0.9 did not follow a computed jump with a condition.
    auto& jumps = base.resolvedIndirectJumps;
    jumps.erase(std::remove_if(jumps.begin(), jumps.end(), [&](const ResolvedIndirectJump& jump) {
        const InsnRecord* record = body.find(jump.branch);
        return record != nullptr && record->flow == FlowKind::kCondIndirectJump;
    }), jumps.end());
    if (entry != function.entry) base.exceptionRegions.clear();
    cuts.erase(entry);

    // The order of 0.9, without the code at `ends`. `targets` receives everything that a branch in the
    // result leads to, `read` the instructions as `reader` sees them.
    const auto walk = [&](const Function& shape, const CodeMap& code, const Addresses& ends, Addresses* targets, Release09Reader* reader, CodeMap* read) {
        Addresses reached;
        std::vector<Address> pending{entry};
        const auto branch = [&](Address target) {
            if (targets != nullptr) targets->insert(target);
            pending.push_back(target);
        };
        for (const ExceptionRegion& region : shape.exceptionRegions) branch(region.landingPad);
        while (!pending.empty()) {
            const Address address = pending.back();
            pending.pop_back();
            const InsnRecord* found = code.find(address);
            if (found == nullptr || ends.count(address) != 0 || !reached.insert(address).second) continue;
            InsnRecord record = *found;
            if (reader != nullptr) {
                record = reader->read(record);
                read->insert(record);
            }
            if (fallsThrough(record.flow)) pending.push_back(record.next());
            if (record.hasKnownTarget() && (record.flow == FlowKind::kJump || record.flow == FlowKind::kCondJump))
                branch(record.target);
            for (const ResolvedIndirectJump& jump : shape.resolvedIndirectJumps)
                if (jump.branch == address)
                    for (const Address target : jump.targets) branch(target);
        }
        return reached;
    };
    const bool onArm = decoded == Arch::kArm32 || decoded == Arch::kThumb, reads = Release09Reader::needed(decoded);
    const auto tryShape = [&](Function shape, bool afterPop) {
        // First everything that the code leads to. Then a function ended where another one began, unless
        // a branch in it led there.
        Release09Reader reader(image, decoded, afterPop);
        CodeMap read;
        Addresses targets, ends = cuts;
        for (const Address address : walk(shape, body, cuts, &targets, reads ? &reader : nullptr, &read))
            if (address != entry && (analyzer.functionAt(address) != nullptr ||
                (arch == Arch::kAArch64 && setsUpFrame(wordAt(image, address)) && !coveredBySymbol(image, address)))) ends.insert(address);
        for (const Address target : targets) if (cuts.count(target) == 0) ends.erase(target);
        read.finalize();
        const CodeMap& code = reads ? read : body;
        const Addresses reached = walk(shape, code, ends, nullptr, nullptr, nullptr);
        const auto outside = [&](const auto& jump) { return reached.count(jump.branch) == 0; };
        shape.instructions.assign(reached.begin(), reached.end());
        std::sort(shape.instructions.begin(), shape.instructions.end());
        shape.tailCalls.erase(std::remove_if(shape.tailCalls.begin(), shape.tailCalls.end(), outside), shape.tailCalls.end());
        shape.resolvedIndirectJumps.erase(std::remove_if(shape.resolvedIndirectJumps.begin(), shape.resolvedIndirectJumps.end(), outside),
                                          shape.resolvedIndirectJumps.end());
        shape.cfg = ControlFlowGraph::build(code, shape.instructions, entry, shape.resolvedIndirectJumps, shape.exceptionRegions);
        attachExceptionEdges(shape.exceptionRegions, &shape.cfg);
        for (;;) {
            if (visit(shape)) return true;
            if (!shape.tailCalls.empty()) {
                const std::vector<ResolvedTailCall> tailCalls = std::move(shape.tailCalls);
                shape.tailCalls.clear();
                if (visit(shape)) return true;
                shape.tailCalls = tailCalls;
            }
            bool cases = false;
            for (ResolvedIndirectJump& jump : shape.resolvedIndirectJumps) {
                cases |= !jump.switchCases.empty();
                jump.switchCases.clear();
            }
            if (!cases) return false;
        }
    };
    if (tryShape(base, false) || (onArm && tryShape(base, true)) || base.resolvedIndirectJumps.empty()) return;
    base.resolvedIndirectJumps.clear();
    if (!tryShape(base, false) && onArm) (void)tryShape(std::move(base), true);
}

}  // namespace mint
