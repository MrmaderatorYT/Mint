#include "mint/ir/ir_function.h"

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>

#include "mint/ir/registers.h"
#include "mint/plugin/architecture_bridge.h"

namespace mint {
namespace {

std::string formatAddress(Address address) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llx",
                  static_cast<unsigned long long>(address));
    return buffer;
}

/// Sign-extends the low `fromBytes` bytes of `value` to 64 bits.
u64 signExtendValue(u64 value, u8 fromBytes) {
    if (fromBytes >= 8) return value;
    const unsigned bits = unsigned(fromBytes) * 8;
    const u64 signBit = u64(1) << (bits - 1);
    const u64 mask = (u64(1) << bits) - 1;
    value &= mask;
    return (value & signBit) != 0 ? value | ~mask : value;
}

u64 truncateValue(u64 value, u8 toBytes) {
    if (toBytes >= 8) return value;
    return value & ((u64(1) << (unsigned(toBytes) * 8)) - 1);
}

}  // namespace

// ------------------------------------------------------------------ IrBuilder

void IrBuilder::emit(MintOp op, const Varnode& dest, const Varnode& a,
                     const Varnode& b, const Varnode& c) {
    IrInsn insn;
    insn.op = op;
    insn.dest = dest;
    insn.a = a;
    insn.b = b;
    insn.c = c;
    insn.address = address_;
    function_->insns.push_back(insn);
}

void IrBuilder::emitIntrinsic(u16 capstoneId) {
    IrInsn insn;
    insn.op = MintOp::kIntrinsic;
    insn.address = address_;
    insn.intrinsicId = capstoneId;
    function_->insns.push_back(insn);
    ++function_->intrinsicCount;
}

Varnode IrBuilder::binary(MintOp op, const Varnode& a, const Varnode& b) {
    const u8 size = producesBoolean(op) ? 1 : a.size;
    Varnode dest = newTemp(size);
    emit(op, dest, a, b);
    return dest;
}

Varnode IrBuilder::ternary(MintOp op, const Varnode& a, const Varnode& b,
                           const Varnode& c) {
    Varnode dest = newTemp(producesBoolean(op) ? 1 : a.size);
    emit(op, dest, a, b, c);
    return dest;
}

Varnode IrBuilder::vector(MintOp op, u8 laneWidth, const Varnode& a, const Varnode& b,
                          const Varnode& c, u8 destSize) {
    Varnode dest = newTemp(destSize);
    emit(op, dest, a, b, c);
    function_->insns.back().laneWidth = laneWidth;
    return dest;
}

void IrBuilder::vectorVoid(MintOp op, u8 laneWidth, const Varnode& a, const Varnode& b) {
    emit(op, Varnode::invalid(), a, b);
    function_->insns.back().laneWidth = laneWidth;
}

Varnode IrBuilder::unary(MintOp op, const Varnode& a, u8 destSize) {
    Varnode dest = newTemp(destSize);
    emit(op, dest, a);
    return dest;
}

void IrBuilder::assign(const Varnode& dest, const Varnode& value) {
    emit(MintOp::kCopy, dest, value);
}

Varnode IrBuilder::resize(const Varnode& value, u8 size, bool signExtend) {
    if (value.size == size) return value;

    // Folding constants here rather than emitting a widening op keeps a lot of
    // noise out of the listing: immediates get resized constantly during lifting,
    // and every folded case is one less op for every later pass to walk.
    if (value.isConstant()) {
        const u64 folded = value.size < size
                               ? (signExtend ? signExtendValue(value.offset, value.size)
                                             : truncateValue(value.offset, value.size))
                               : truncateValue(value.offset, size);
        return Varnode::constant(truncateValue(folded, size), size);
    }

    const MintOp op = value.size < size
                          ? (signExtend ? MintOp::kSignExt : MintOp::kZeroExt)
                          : MintOp::kTrunc;
    return unary(op, value, size);
}

// ----------------------------------------------------------------- IrFunction

std::vector<Varnode> abiResultRegisters(const IrFunction& function) {
    std::vector<Varnode> result = abiResultRegisters(function.arch);
    const bool onArm = function.arch == Arch::kArm32 || function.arch == Arch::kThumb;
    if (onArm && function.form == LiftForm::kRelease09) result.resize(2);
    return result;
}

void separateEntryBlock(IrFunction* function, u32 entry) {
    std::vector<IrBlock>& blocks = function->blocks;
    if (entry >= blocks.size()) return;
    const bool entered = std::any_of(blocks.begin(), blocks.end(), [&](const IrBlock& block) {
        return std::find(block.successors.begin(), block.successors.end(), entry) != block.successors.end() ||
               std::any_of(block.exceptionSuccessors.begin(), block.exceptionSuccessors.end(),
                           [&](const ExceptionCfgEdge& edge) { return edge.target == entry; });
    });
    if (entry == 0 && !entered) return;
    for (IrBlock& block : blocks) {
        ++block.id;
        for (u32& successor : block.successors) if (successor != kNoBlock) ++successor;
        for (ExceptionCfgEdge& edge : block.exceptionSuccessors) if (edge.target != kNoBlock) ++edge.target;
    }
    IrBlock front;
    front.id = 0;
    front.start = front.end = blocks[entry].start;
    front.successors.push_back(entry + 1);
    blocks.insert(blocks.begin(), std::move(front));
}

void shareComputedJumps(IrFunction* function) {
    constexpr size_t kMostCopiedEdges = 256;
    std::vector<IrBlock>& blocks = function->blocks;
    const auto last = [&](u32 block) -> IrInsn& { return function->insns[blocks[block].firstInsn + blocks[block].insnCount - 1]; };
    const auto alike = [&](u32 a, u32 b) {
        const IrInsn &first = last(a), &second = last(b);
        return blocks[a].successors == blocks[b].successors && first.targetsProven == second.targetsProven && first.openEnded == second.openEnded &&
            first.a.size == second.a.size && first.b.size == second.b.size &&
            std::equal(first.switchCases.begin(), first.switchCases.end(), second.switchCases.begin(), second.switchCases.end(),
                       [](const IrSwitchCase& x, const IrSwitchCase& y) { return x.value == y.value && x.target == y.target; });
    };
    std::vector<std::vector<u32>> groups;
    for (const IrBlock& block : blocks) {
        if (block.insnCount == 0 || block.successors.size() < 2 || last(block.id).op != MintOp::kBranchInd) continue;
        const auto group = std::find_if(groups.begin(), groups.end(), [&](const auto& members) { return alike(members[0], block.id); });
        if (group == groups.end()) groups.push_back({block.id}); else group->push_back(block.id);
    }
    bool changed = false;
    for (const std::vector<u32>& members : groups) {
        const bool proven = last(members[0]).targetsProven || (!last(members[0]).switchCases.empty() && !last(members[0]).openEnded);
        if (members.size() < 2 || (proven && members.size() * blocks[members[0]].successors.size() <= kMostCopiedEdges)) continue;
        IrBlock shared;
        shared.id = static_cast<u32>(blocks.size());
        shared.successors = blocks[members[0]].successors;
        IrInsn jump = last(members[0]);
        for (u32 member : members) jump.address = std::min(jump.address, last(member).address);
        shared.start = shared.end = jump.address;
        const Varnode index = jump.b.valid() ? Varnode::temp(function->tempCount++, jump.b.size) : Varnode::invalid();
        const Varnode target = Varnode::temp(function->tempCount++, jump.a.size);
        // A copy takes the place of each jump. The one of the index has none, so it goes to the end of the list with its block.
        for (u32 member : members) {
            IrInsn& insn = last(member);
            IrInsn copy;
            copy.op = MintOp::kCopy;
            copy.address = insn.address;
            copy.dest = target;
            copy.a = insn.a;
            const Varnode selector = insn.b;
            insn = copy;
            blocks[member].successors = {shared.id};
            if (!index.valid()) continue;
            copy.dest = index;
            copy.a = selector;
            const auto first = function->insns.begin() + blocks[member].firstInsn;
            const std::vector<IrInsn> body(first, first + blocks[member].insnCount);
            blocks[member].firstInsn = static_cast<u32>(function->insns.size());
            ++blocks[member].insnCount;
            function->insns.insert(function->insns.end(), body.begin(), body.end());
            function->insns.push_back(copy);
        }
        jump.a = target;
        jump.b = index;
        shared.firstInsn = static_cast<u32>(function->insns.size());
        shared.insnCount = 1;
        function->insns.push_back(std::move(jump));
        blocks.push_back(std::move(shared));
        changed = true;
    }
    if (!changed) return;
    // The blocks have to tile the instructions in order.
    std::vector<IrInsn> insns;
    insns.reserve(function->insns.size());
    for (IrBlock& block : blocks) {
        const auto first = function->insns.begin() + block.firstInsn;
        block.firstInsn = static_cast<u32>(insns.size());
        insns.insert(insns.end(), first, first + block.insnCount);
        block.predecessors.clear();
    }
    function->insns = std::move(insns);
    for (const IrBlock& block : blocks) for (u32 next : block.successors) if (next < blocks.size()) blocks[next].predecessors.push_back(block.id);
}

u32 separateProtectedCalls(IrFunction* function, u32 entry) {
    std::vector<IrBlock>& blocks = function->blocks;
    std::vector<u8> pad(blocks.size(), 0);
    bool protects = false;
    for (const IrBlock& block : blocks)
        for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) if (edge.target < pad.size()) protects = pad[edge.target] = 1;
    if (!protects) return entry;

    // The unwinder hands over the exception and the selector in the integer registers a
    // call returns its result in. A call in the pad reads the first one by contract, which
    // is no operand here, so it is written even where nothing seems to read it.
    std::vector<Varnode> handed;
    const auto overlap = [](const Varnode& a, const Varnode& b) {
        return a.isRegister() && a.offset < b.offset + b.size && b.offset < a.offset + a.size;
    };
    for (const Varnode& result : abiResultRegisters(function->arch)) {
        if (result.size > 8 || handed.size() == 2) break;
        const bool read = std::any_of(function->insns.begin(), function->insns.end(), [&](const IrInsn& insn) {
            return overlap(insn.a, result) || overlap(insn.b, result) || overlap(insn.c, result);
        });
        if (handed.empty() || read) handed.push_back(result);
    }

    // A branch enters a pad with registers of its own. The usual ones do not: a pad that only
    // jumps on to a shared pad still holds the exception, and code runs from a call into the
    // pad behind it only because nothing says that the callee never returns.
    const auto isCall = [](const IrInsn& insn) { return insn.op == MintOp::kCall || insn.op == MintOp::kCallInd; };
    const auto keepsException = [&](const IrInsn& insn) {
        return !isCall(insn) && insn.op != MintOp::kIntrinsic &&
            std::none_of(handed.begin(), handed.end(), [&](const Varnode& result) { return overlap(insn.dest, result); });
    };
    std::vector<u8> own(blocks.size(), 0), entered(blocks.size(), 0);
    std::vector<u32> pending;
    const auto endsInCall = [&](u32 b) {
        return blocks[b].insnCount && isCall(function->insns[blocks[b].firstInsn + blocks[b].insnCount - 1]);
    };
    const auto enter = [&](u32 b) {
        if (b >= entered.size() || entered[b]) return;
        entered[b] = 1;
        if (!own[b] && !endsInCall(b)) { own[b] = 1; pending.push_back(b); }
    };
    for (u32 b = 0; b < blocks.size(); ++b) {
        const auto first = function->insns.begin() + blocks[b].firstInsn;
        if (endsInCall(b) || (pad[b] && std::all_of(first, first + blocks[b].insnCount, keepsException))) continue;
        own[b] = 1;
        pending.push_back(b);
    }
    enter(entry);
    while (!pending.empty()) {
        const u32 from = pending.back();
        pending.pop_back();
        for (u32 successor : blocks[from].successors) enter(successor);
    }

    // Without one of its calls among the lifted ones, an edge stands for the whole block.
    std::set<Address> lifted;
    for (const IrInsn& insn : function->insns) if (isCall(insn)) lifted.insert(insn.address);
    const auto located = [&](const ExceptionCfgEdge& edge) {
        return std::any_of(edge.calls.begin(), edge.calls.end(), [&](const auto& call) { return lifted.count(call.address) != 0; });
    };

    std::vector<IrInsn> insns;
    insns.reserve(function->insns.size() + 16);
    std::vector<IrBlock> pieces;
    std::vector<u32> origin;              // Old block of a piece. Pieces of one block run into each other.
    std::vector<u32> byUnwinder, byCode;  // First piece of an old block, for either kind of entry.
    const auto close = [&](IrBlock piece) {
        origin.push_back(piece.id);
        piece.id = static_cast<u32>(pieces.size());
        piece.insnCount = static_cast<u32>(insns.size()) - piece.firstInsn;
        pieces.push_back(std::move(piece));
    };
    const auto handOver = [&](Address start) {
        for (const Varnode& result : handed) {
            IrInsn insn;
            insn.op = MintOp::kUndefined;
            insn.dest = result;
            insn.address = start;
            insns.push_back(insn);
        }
    };
    for (size_t b = 0; b < blocks.size(); ++b) {
        const IrBlock& block = blocks[b];
        IrBlock piece = block;
        piece.id = static_cast<u32>(b);
        piece.exceptionSuccessors.clear();
        piece.firstInsn = static_cast<u32>(insns.size());
        byUnwinder.push_back(static_cast<u32>(pieces.size()));
        if (pad[b]) handOver(block.start);
        if (pad[b] && entered[b]) {
            piece.end = block.start;
            close(piece);
            piece.end = block.end;
            piece.firstInsn = static_cast<u32>(insns.size());
        }
        byCode.push_back(static_cast<u32>(pieces.size()));
        for (u32 i = 0; i < block.insnCount; ++i) {
            const IrInsn& insn = function->insns[block.firstInsn + i];
            insns.push_back(insn);
            if (!isCall(insn)) continue;
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) {
                const auto call = std::find_if(edge.calls.begin(), edge.calls.end(), [&](const auto& item) { return item.address == insn.address; });
                if (call == edge.calls.end()) continue;
                piece.exceptionSuccessors.push_back(edge);
                piece.exceptionSuccessors.back().calls = {*call};
            }
            if (piece.exceptionSuccessors.empty() || i + 1 == block.insnCount) continue;
            const Address next = function->insns[block.firstInsn + i + 1].address;
            piece.end = next;
            close(piece);
            piece.start = next;
            piece.end = block.end;
            piece.firstInsn = static_cast<u32>(insns.size());
            piece.exceptionSuccessors.clear();
        }
        for (const ExceptionCfgEdge& edge : block.exceptionSuccessors)
            if (!located(edge)) piece.exceptionSuccessors.push_back(edge);
        close(std::move(piece));
    }
    // Edges have kept the old numbers up to here.
    const auto renumber = [](const std::vector<u32>& first, u32 target) { return target < first.size() ? first[target] : target; };
    for (IrBlock& block : pieces) {
        const u32 old = origin[block.id];
        for (u32& successor : block.successors) successor = renumber(own[old] ? byCode : byUnwinder, successor);
        for (ExceptionCfgEdge& edge : block.exceptionSuccessors) edge.target = renumber(byUnwinder, edge.target);
        if (block.id + 1 < origin.size() && origin[block.id + 1] == old) block.successors = {block.id + 1};
    }
    entry = renumber(byCode, entry);
    if (function->arch == Arch::kX86_64 || function->arch == Arch::kX86_32) {
        const Varnode stack = Varnode::reg(x86::kRsp, function->arch == Arch::kX86_64 ? 8 : 4);
        std::map<std::pair<u32, u32>, u32> dropped;  // Pad and bytes to the block that enters it.
        for (size_t p = 0; p < pieces.size(); ++p) for (size_t e = 0; e < pieces[p].exceptionSuccessors.size(); ++e) {
            ExceptionCfgEdge& edge = pieces[p].exceptionSuccessors[e];
            if (edge.calls.size() != 1 || !edge.calls[0].pushed || edge.target >= pieces.size()) continue;
            const auto [found, added] = dropped.emplace(std::make_pair(edge.target, edge.calls[0].pushed), static_cast<u32>(pieces.size()));
            const u32 target = edge.target, bytes = edge.calls[0].pushed;
            edge.target = found->second;
            edge.calls[0].pushed = 0;
            if (!added) continue;
            IrBlock front;
            front.id = origin[target];
            front.start = front.end = pieces[target].start;
            front.firstInsn = static_cast<u32>(insns.size());
            front.successors = {byCode[origin[target]]};
            handOver(front.start);
            IrInsn insn;
            insn.op = MintOp::kAdd;
            insn.dest = insn.a = stack;
            insn.b = Varnode::constant(bytes, stack.size);
            insn.address = front.start;
            insns.push_back(insn);
            close(std::move(front));
        }
    }
    blocks = std::move(pieces);
    function->insns = std::move(insns);
    return entry;
}

const IrBlock* IrFunction::blockAt(Address address) const {
    for (const IrBlock& block : blocks) {
        if (address >= block.start && address < block.end) return &block;
    }
    return nullptr;
}

std::vector<std::string> IrFunction::verify() const {
    std::vector<std::string> problems;
    const u64 fileSize = registerFileSize(arch);

    auto report = [&](size_t index, const std::string& what) {
        if (problems.size() >= 64) return;  // A broken lifter would flood this.
        const char* name = index < insns.size() ? opName(insns[index].op) : "?";
        const Address at = index < insns.size() ? insns[index].address : 0;
        problems.push_back("insn[" + std::to_string(index) + "] @" +
                           formatAddress(at) + " " + name + ": " + what);
    };

    // A vector op carrying no lane width is only half-lifted: it says something
    // happened to sixteen bytes without saying how those bytes divide, and adding
    // bytes is not adding words. The mistake is invisible downstream — the IR still
    // reads plausibly — so it has to be caught where the IR is checked.
    auto checkLaneWidth = [&](const IrInsn& insn, size_t index) {
        if (insn.laneWidth == 0 || 16 % insn.laneWidth != 0) {
            report(index, "vector op has no usable lane width");
        }
    };

    MintArchitectureSemanticsV2 custom{};
    const u8 pointerWidth=architecturePluginAbi(arch,&custom) ? custom.pointer_size : (arch==Arch::kArm32 || arch==Arch::kThumb || arch==Arch::kX86_32 || arch==Arch::kRiscV32?4:8);
    for (size_t i = 0; i < insns.size(); ++i) {
        const IrInsn& insn = insns[i];
        if (insn.op == MintOp::kInvalid) {
            report(i, "opcode is kInvalid");
            continue;
        }
        const OpInfo& info = opInfo(insn.op);

        if (info.hasDest != insn.dest.valid()) {
            report(i, info.hasDest ? "missing destination" : "unexpected destination");
        }
        for (unsigned slot = 0; slot < 3; ++slot) {
            const bool wanted = slot < info.sources || (slot == 1 && insn.op == MintOp::kBranchInd && !insn.switchCases.empty());
            // A method of Dalvik that gives nothing back has no operand at its end.
            if (insn.op == MintOp::kReturn && arch == Arch::kDalvik && !insn.source(slot).valid()) continue;
            if (insn.source(slot).valid() != wanted) {
                report(i, "source slot " + std::to_string(slot) +
                              (wanted ? " is missing" : " should be unused"));
            }
        }
        if(!insn.switchCases.empty()) {
            if(insn.op!=MintOp::kBranchInd || !insn.b.valid() || insn.b.size>8 || insn.switchCases.size()>256)report(i,"invalid table-index switch metadata");
            std::set<u64> cases;
            for(const auto& arm:insn.switchCases) {
                if(!cases.insert(arm.value).second || (insn.b.size<8 && insn.b.size && arm.value>>unsigned(insn.b.size*8)))report(i,"duplicate or out-of-width switch case value");
            }
        }
        if(!validCallInputs(insn.op,insn.callInputs.size()))report(i,"invalid call input metadata");

        auto checkStorage = [&](const Varnode& node, const char* role) {
            if (!node.valid()) return;
            if (node.size == 0 || node.size > 16) {
                report(i, std::string(role) + " has width " + std::to_string(node.size));
            }
            if (node.isTemp() && node.offset >= tempCount) {
                report(i, std::string(role) + " uses temp " +
                              std::to_string(node.offset) + " but only " +
                              std::to_string(tempCount) + " were allocated");
            }
            if (node.isRegister() && fileSize != 0 && node.offset + node.size > fileSize) {
                report(i, std::string(role) + " reaches past the register file");
            }
            // A constant wider than its declared width means the lifter computed
            // an immediate at the wrong size, which silently produces wrong
            // arithmetic rather than a crash.
            if (node.isConstant() && node.size < 8 &&
                truncateValue(node.offset, node.size) != node.offset) {
                report(i, std::string(role) + " constant does not fit its width");
            }
        };
        checkStorage(insn.dest, "dest");
        checkStorage(insn.a, "a");
        checkStorage(insn.b, "b");
        for(const auto& input:insn.callInputs){checkStorage(input,"call input");if(!input.valid()||(input.size>8&&insn.op==MintOp::kTailCall))report(i,"invalid call input operand");}
        checkStorage(insn.c, "c");

        const Varnode& d = insn.dest;
        const Varnode& a = insn.a;
        const Varnode& b = insn.b;
        const Varnode& c = insn.c;

        switch (insn.op) {
            case MintOp::kCopy:
                if (d.size != a.size) report(i, "copy changes width");
                break;
            case MintOp::kLoad:
                if (a.size != pointerWidth) report(i, "load address width differs from target pointer width");
                break;
            case MintOp::kStore:
                if (a.size != pointerWidth) report(i, "store address width differs from target pointer width");
                break;
            case MintOp::kAtomicLoad:
            case MintOp::kAtomicExchange:
            case MintOp::kAtomicAdd:
            case MintOp::kAtomicAnd:case MintOp::kAtomicOr:case MintOp::kAtomicXor:
            case MintOp::kAtomicMinS:case MintOp::kAtomicMaxS:
            case MintOp::kAtomicMinU:case MintOp::kAtomicMaxU:
            case MintOp::kAtomicCompareExchange:
                if(a.size!=pointerWidth || (d.size!=1&&d.size!=2&&d.size!=4&&d.size!=8)) report(i,"invalid scalar atomic widths");
                if(insn.op!=MintOp::kAtomicLoad && b.size!=d.size) report(i,"atomic value width differs from destination");
                if(insn.op==MintOp::kAtomicCompareExchange && c.size!=d.size) report(i,"atomic replacement width differs from destination");
                break;
            case MintOp::kAtomicStore:
                if(a.size!=pointerWidth || (b.size!=1&&b.size!=2&&b.size!=4&&b.size!=8)) report(i,"invalid scalar atomic store widths");
                break;
            case MintOp::kAdd:
            case MintOp::kSub:
            case MintOp::kMul:
            case MintOp::kMulHiU:
            case MintOp::kMulHiS:
            case MintOp::kDivU:
            case MintOp::kDivS:
            case MintOp::kRemU:
            case MintOp::kRemS:
            case MintOp::kAnd:
            case MintOp::kOr:
            case MintOp::kXor:
                if (d.size != a.size || a.size != b.size) {
                    report(i, "operand widths disagree");
                }
                break;
            // Lane-wise over two full vectors. Both sources are 128 bits and the
            // lane width says how those bits divide.
            case MintOp::kVectorAdd:
            case MintOp::kVectorSub:
            case MintOp::kVectorMul:
            case MintOp::kVectorMulWideU:
            case MintOp::kVectorMulWideS:
            case MintOp::kVectorCmpEq:
            case MintOp::kVectorCmpGtS:
            case MintOp::kVectorMinU:
            case MintOp::kVectorMinS:
            case MintOp::kVectorMaxU:
            case MintOp::kVectorMaxS:
            case MintOp::kVectorPackS:
            case MintOp::kVectorPackU:
            case MintOp::kVectorSelect:
                if (d.size != 16 || a.size != 16 || b.size != 16) {
                    report(i, "vector arithmetic is not 128 bits");
                }
                checkLaneWidth(insn, i);
                break;
            // Same family, but the second source is a scalar: a shift count, an
            // inserted element, a lane index. Only the destination and the first
            // source are guaranteed to be vectors — and not even the first, for a
            // widening extend reading four bytes of memory.
            case MintOp::kVectorShl:
            case MintOp::kVectorShrU:
            case MintOp::kVectorShrS:
            case MintOp::kVectorExtendS:
            case MintOp::kVectorExtendU:
            case MintOp::kVectorInsert:
                if (d.size != 16) report(i, "vector result is not 128 bits");
                checkLaneWidth(insn, i);
                break;
            case MintOp::kDivWideU:
            case MintOp::kDivWideS:
            case MintOp::kRemWideU:
            case MintOp::kRemWideS:
                // All four are one machine width: the dividend is double-width only
                // as a pair of same-width halves, never as a wider varnode.
                if (d.size != a.size || a.size != b.size || b.size != insn.c.size) {
                    report(i, "wide division operand widths disagree");
                }
                break;
            case MintOp::kNeg:
            case MintOp::kNot:
            case MintOp::kPopCount:
            case MintOp::kClz:
            case MintOp::kCtz:
            case MintOp::kBitReverse:
                if (d.size != a.size) report(i, "operand widths disagree");
                break;
            case MintOp::kByteSwap:
                if (d.size != a.size) report(i, "operand widths disagree");
                if (a.size != 2 && a.size != 4 && a.size != 8) report(i, "byte swap needs 2, 4 or 8 bytes");
                break;
            case MintOp::kShl:
            case MintOp::kShrU:
            case MintOp::kShrS:
            case MintOp::kRotL:
            case MintOp::kRotR:
                // The shift amount is free: machine encodings supply it at all
                // sorts of widths and it is a count, not a value in the same
                // domain as the operand.
                if (d.size != a.size) report(i, "shift changes operand width");
                break;
            case MintOp::kEqual:
            case MintOp::kNotEqual:
            case MintOp::kLessU:
            case MintOp::kLessS:
            case MintOp::kLessEqU:
            case MintOp::kLessEqS:
            case MintOp::kCarryAdd:
            case MintOp::kBorrowSub:
            case MintOp::kOverflowAdd:
            case MintOp::kOverflowSub:
            case MintOp::kFloatEqual:
            case MintOp::kFloatLess:
            case MintOp::kFloatUnordered:
                if (d.size != 1) report(i, "boolean result is not 1 byte");
                if (a.size != b.size) report(i, "compared operands differ in width");
                break;
            case MintOp::kFloatFma:
                if ((d.size!=4 && d.size!=8) || d.size!=a.size || a.size!=b.size || b.size!=c.size)
                    report(i,"fused floating-point operands require matching IEEE32/64 widths");
                break;
            case MintOp::kFloatAdd:
            case MintOp::kFloatSub:
            case MintOp::kFloatMul:
            case MintOp::kFloatDiv:
                if (d.size != a.size || a.size != b.size) {
                    report(i, "floating-point operand widths disagree");
                }
                break;
            case MintOp::kFloatSqrt:
            case MintOp::kFloatAbs:
            case MintOp::kFloatNeg:
                if (d.size != a.size) report(i, "floating-point unary width disagrees");
                break;
            case MintOp::kFloatRound:
                if (d.size != a.size || (b.isConstant() ? b.offset > 4 : b.size != 1)) report(i, "invalid floating-point rounding");
                break;
            case MintOp::kFloatCmp:
                if (d.size != 4) report(i, "packed floating-point flags are not 4 bytes");
                if (a.size != b.size) report(i, "floating-point compare widths disagree");
                break;
            case MintOp::kIntToFloat:
            case MintOp::kIntToFloatU:
            case MintOp::kFloatToInt:
            case MintOp::kFloatToIntU:
            case MintOp::kFloatConvert:
                if (d.size == 0 || a.size == 0) report(i, "invalid conversion width");
                break;
            case MintOp::kVectorShuffle:
                if (d.size != 16 || a.size != 16 || b.size != 16 || c.size != 16) {
                    report(i, "vector shuffle operands are not 128 bits");
                }
                break;
            case MintOp::kVectorPermute:
                if (d.size != 16 || a.size != 16) {
                    report(i, "vector permute operands are not 128 bits");
                }
                checkLaneWidth(insn, i);
                break;
            case MintOp::kVectorSplat:
                if (d.size != 16) report(i, "vector splat destination is not 128 bits");
                break;
            case MintOp::kVectorLoad:
                if (d.size != 16 || a.size != pointerWidth) report(i, "invalid vector load widths");
                break;
            case MintOp::kVectorStore:
                if (a.size != pointerWidth || b.size != 16) report(i, "invalid vector store widths");
                break;
            case MintOp::kVectorBit:
            case MintOp::kVectorBif:
                if (d.size != 16 || a.size != 16 || b.size != 16 || c.size != 16) {
                    report(i, "vector bitwise operands are not 128 bits");
                }
                break;
            case MintOp::kZeroExt:
            case MintOp::kSignExt:
                if (d.size <= a.size) report(i, "extension does not widen");
                break;
            case MintOp::kTrunc:
                if (d.size >= a.size) report(i, "truncation does not narrow");
                break;
            case MintOp::kSelect:
                if (a.size != 1) report(i, "condition is not 1 byte");
                if (d.size != b.size || b.size != c.size) {
                    report(i, "select arms differ in width");
                }
                break;
            case MintOp::kBranch:
            case MintOp::kCall:
                if (!a.isConstant()) report(i, "direct transfer target is not constant");
                break;
            case MintOp::kTailCall:
                if(arch!=Arch::kX86_64||!a.isConstant()||a.size!=8)report(i,"tail transfer requires a direct x86-64 target");
                break;
            case MintOp::kCondBranch:
                if (a.size != 1) report(i, "branch condition is not 1 byte");
                // A conditional computed transfer (`bxeq r1`) carries its target in a
                // temporary; anything else here is a lifter defect.
                if (!b.isConstant() && !(b.isTemp() && b.size == pointerWidth))
                    report(i, "branch target is neither constant nor a computed address");
                break;
            default:
                break;
        }
    }

    // Blocks must tile the instruction list exactly. A gap or an overlap means the
    // lifter and the CFG disagree about what it produced, and every pass above
    // walks blocks rather than the flat list, so the mismatch would show up as
    // quietly missing code.
    u32 expected = 0;
    for (size_t bi = 0; bi < blocks.size(); ++bi) {
        const IrBlock& block = blocks[bi];
        if (block.firstInsn != expected) {
            problems.push_back("block " + std::to_string(bi) + " starts at insn " +
                               std::to_string(block.firstInsn) + ", expected " +
                               std::to_string(expected));
        }
        if (u64(block.firstInsn) + block.insnCount > insns.size()) {
            problems.push_back("block " + std::to_string(bi) + " runs past the end");
            break;
        }
        for (u32 j = 0; j < block.insnCount; ++j) {
            const u32 index = block.firstInsn + j;
            if (isTerminator(insns[index].op) && j + 1 != block.insnCount) {
                problems.push_back("block " + std::to_string(bi) + " has a " +
                                   opName(insns[index].op) +
                                   " before its last instruction");
            }
        }
        for (u32 successor : block.successors) {
            if (successor >= blocks.size()) {
                problems.push_back("block " + std::to_string(bi) +
                                   " has out-of-range successor " +
                                   std::to_string(successor));
            }
        }
        for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) {
            if (edge.target >= blocks.size()) {
                problems.push_back("block " + std::to_string(bi) +
                                   " has out-of-range exception successor " +
                                   std::to_string(edge.target));
            }
        }
        if(block.insnCount&&insns[block.firstInsn+block.insnCount-1].op==MintOp::kTailCall&&!block.successors.empty())problems.push_back("tail transfer has local CFG successors");
        if(block.insnCount && !insns[block.firstInsn+block.insnCount-1].switchCases.empty()) {
            std::set<Address> expectedTargets,caseTargets;
            for(auto successor:block.successors)if(successor<blocks.size())expectedTargets.insert(blocks[successor].start);
            for(const auto& arm:insns[block.firstInsn+block.insnCount-1].switchCases)caseTargets.insert(arm.target);
            if(expectedTargets!=caseTargets)problems.push_back("switch case targets do not match the original CFG successors");
        }
        expected += block.insnCount;
    }
    if (!blocks.empty() && expected != insns.size()) {
        problems.push_back("blocks cover " + std::to_string(expected) + " of " +
                           std::to_string(insns.size()) + " instructions");
    }

    return problems;
}

std::string IrFunction::toText() const {
    std::string out;
    out += name.empty() ? formatAddress(entry) : name;
    out += "  (" + std::to_string(machineInsnCount) + " machine insns -> " +
           std::to_string(insns.size()) + " ir ops";
    if (intrinsicCount != 0) {
        out += ", " + std::to_string(intrinsicCount) + " unmodelled";
    }
    out += ")\n";

    auto renderInsn = [&](const IrInsn& insn) {
        const OpInfo& info = opInfo(insn.op);
        std::string line = "    ";
        if (info.hasDest) {
            line += describeVarnode(insn.dest, arch);
            line += " = ";
        }
        line += info.name;
        const unsigned sources=info.sources+(!insn.switchCases.empty()&&insn.op==MintOp::kBranchInd?1:0);
        for (unsigned slot = 0; slot < sources; ++slot) {
            line += slot == 0 ? " " : ", ";
            line += describeVarnode(insn.source(slot), arch);
        }
        if (insn.op == MintOp::kIntrinsic) {
            line += " #" + std::to_string(insn.intrinsicId);
            const auto name = intrinsicNames.find(insn.intrinsicId);
            if (name != intrinsicNames.end()) line += " " + name->second;
        }
        if(!insn.callInputs.empty()){line+=" [inputs";for(const auto& input:insn.callInputs)line+=" "+describeVarnode(input,arch);line+="]";}
        return line;
    };

    if (blocks.empty()) {
        for (const IrInsn& insn : insns) out += renderInsn(insn) + "\n";
        return out;
    }

    Address lastAddress = kNoAddress;
    for (const IrBlock& block : blocks) {
        char header[128];
        std::snprintf(header, sizeof(header), "  block %u [0x%llx..0x%llx)",
                      block.id, static_cast<unsigned long long>(block.start),
                      static_cast<unsigned long long>(block.end));
        out += header;
        if (!block.successors.empty()) {
            out += " ->";
            for (u32 successor : block.successors) {
                out += " " + std::to_string(successor);
            }
        }
        out += "\n";

        for (u32 j = 0; j < block.insnCount; ++j) {
            const IrInsn& insn = insns[block.firstInsn + j];
            // Print the machine address once per group, so the mapping between a
            // machine instruction and the ops it expanded to stays readable.
            if (insn.address != lastAddress) {
                out += "   " + formatAddress(insn.address) + ":\n";
                lastAddress = insn.address;
            }
            out += renderInsn(insn) + "\n";
        }
    }
    return out;
}

}  // namespace mint
