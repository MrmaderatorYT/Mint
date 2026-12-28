#include "mint/decompile/c_emitter.h"
#include "mint/decompile/decompiler.h"
#include "mint/decompile/tail_call.h"
#include "mint/ir/interprocedural_types.h"
#include "mint/ir/memory_analysis.h"
#include "mint/ir/memory_model.h"
#include "mint/analysis/abi_model.h"
#include "mint/plugin/architecture_bridge.h"

#include <cctype>
#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <set>

#include <sstream>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "mint/analysis/cfg.h"
#include "mint/base/analysis_budget.h"
#include "mint/analysis/library_contracts.h"
#include "mint/decompile/control_flow_ast.h"
#include "mint/decompile/tail_call.h"
#include "mint/ir/dominance.h"
#include "mint/ir/registers.h"
#include "mint/ir/stack_analysis.h"
#include "mint/ir/type_recovery.h"
#include "mint/loader/image_text.h"
#include "mint/ssa/operand_bits.h"
#include "mint/ssa/ssa_reduce.h"

namespace mint {
namespace {

std::string blockLabel(u32 id) { return "block_" + std::to_string(id); }

/// Text output whose lines can be shifted right, so that statements written for the
/// function level read as part of the construct around them.
class IndentedStream : public std::ostream {
public:
    IndentedStream() : std::ostream(nullptr) {
        rdbuf(&buffer_);
        exceptions(std::ios::badbit);
    }
    std::string str() const { buffer_.check(0); return buffer_.str(); }
    void str(std::string text) { buffer_.str(std::move(text)); }
    void indent(unsigned spaces) { buffer_.spaces = spaces; }

private:
    class Buffer : public std::stringbuf {
    public:
        Buffer() : std::stringbuf(std::ios_base::out | std::ios_base::ate) {}
        unsigned spaces = 0;
        void check(size_t count) const {
            const size_t used = pptr() ? static_cast<size_t>(pptr() - pbase()) : 0;
            if (used > cap_ || count > cap_ - used) throw budget::Exceeded{"pseudo-C bytes", cap_};
        }
    protected:
        int_type overflow(int_type ch) override {
            if (ch != traits_type::eof()) check(1);
            return std::stringbuf::overflow(ch);
        }
        std::streamsize xsputn(const char* text, std::streamsize count) override {
            for (std::streamsize at = 0; at < count;) {
                const auto* end = static_cast<const char*>(std::memchr(text + at, '\n', static_cast<size_t>(count - at)));
                const std::streamsize size = end ? end - (text + at) + 1 : count - at;
                const bool starts = pptr() == pbase() || pptr()[-1] == '\n';
                if (spaces && starts && text[at] != '\n') {
                    check(spaces);
                    const std::string margin(spaces, ' ');
                    std::stringbuf::xsputn(margin.data(), static_cast<std::streamsize>(margin.size()));
                }
                check(static_cast<size_t>(size));
                std::stringbuf::xsputn(text + at, size);
                at += size;
            }
            return count;
        }
    private:
        const size_t cap_ = budget::limits().outputBytes;
    };
    Buffer buffer_;
};
std::string abiStorageBits(const AbiStoragePiece& piece,const std::string& value) {
    if(piece.registerShift)return "op_abi_register_piece("+value+", "+std::to_string(piece.width)+", "+std::to_string(piece.registerShift)+")";
    return piece.nanBoxed ? "(0xffffffff00000000ULL | ((uint64_t)("+value+") & 0xffffffffULL))" : value;
}
std::string abiContentBits(const AbiStoragePiece& piece,const std::string& value) {
    if(!piece.registerShift)return value;
    if(piece.storage.size==16)return "((uint"+std::to_string(piece.width*8)+"_t)((__uint128_t)("+value+") >> "+std::to_string(piece.registerShift)+"))";
    return "(((uint64_t)("+value+") >> "+std::to_string(piece.registerShift)+") & ((1ULL << "+std::to_string(piece.width*8)+") - 1))";
}
/// SSA keeps ARM VFP state in whole Q registers, while AAPCS32-VFP names S and D registers.
/// Address each piece as bits of the register that carries it.
void carryVfpPieces(Arch arch,AbiModel* model) {
    if(arch!=Arch::kArm32&&arch!=Arch::kThumb)return;
    const auto carry=[](AbiValue& value) {
        for(auto& piece:value.pieces)if(piece.floating && piece.storage.valid() && piece.storage.size<16) {
            const u64 at=piece.storage.offset-arm32::kV0;
            piece.registerShift=static_cast<u8>((at&15)*8);piece.storage=Varnode::reg(arm32::kV0+(at&~u64{15}),16);
        }
    };
    for(auto& parameter:model->parameters)carry(parameter);
    carry(model->result);
}
Varnode stackPointer(Arch arch,u8 width) {
    const u64 offset=arch==Arch::kAArch64 ? arm64::kSp : arch==Arch::kArm32||arch==Arch::kThumb ? arm32::kSp : arch==Arch::kRiscV32||arch==Arch::kRiscV64 ? riscv::kSp : x86::kRsp;
    return Varnode::reg(offset,width);
}
bool riscvNarrowInteger(Arch arch,const AbiStoragePiece& piece,const DataTypeLayout& layout) {
    return (arch==Arch::kRiscV32||arch==Arch::kRiscV64) && piece.storage.valid() && !piece.floating &&
        !layout.isFloating && (layout.kind==DataTypeKind::kPrimitive||layout.kind==DataTypeKind::kEnum) && layout.size<piece.storage.size;
}
std::string abiScalarBits(Arch arch,const AbiStoragePiece& piece,const DataTypeLayout& layout,const std::string& value) {
    if(riscvNarrowInteger(arch,piece,layout)) {
        // psABI integer scalars first widen according to their type to 32 bits,
        // then sign-extend to XLEN. RV64 uint32_t therefore sign-extends too.
        const bool sign=layout.isSigned || layout.size==4;
        return "(uint"+std::to_string(piece.storage.size*8)+"_t)("+(sign?"int":"uint")+std::to_string(layout.size*8)+"_t)("+value+")";
    }
    return abiStorageBits(piece,value);
}

/// A symbol name is not necessarily a C identifier — compiler-generated names such
/// as `__cxx_global_array_dtor.80` carry a dot — so anything outside the identifier
/// alphabet is replaced rather than passed through into the output.
std::string identifier(const std::string& name) {
    std::string out;
    out.reserve(name.size());
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_';
        out += ok ? c : '_';
    }
    if (out.empty() || (out[0] >= '0' && out[0] <= '9')) out.insert(out.begin(), '_');
    return out;
}

/// The register a return value comes back in.
Varnode returnRegister(Arch arch) {
    switch (arch) {
        case Arch::kAArch64: return Varnode::reg(arm64::kXn(0), 8);
        case Arch::kX86_64: return Varnode::reg(x86::kRax, 8);
        case Arch::kX86_32:return Varnode::reg(x86::kRax,4);
        case Arch::kArm32:case Arch::kThumb:return Varnode::reg(arm32::kRn(0),4);
        case Arch::kRiscV32:case Arch::kRiscV64:return Varnode::reg(riscv::kXn(10),arch==Arch::kRiscV32?4:8);
        default:{const auto candidates=abiResultRegisters(arch);return candidates.empty()?Varnode::invalid():candidates[0];}
    }
}

/// The register a call leaves the return address in. Invalid where a call pushes it.
Varnode returnAddressRegister(Arch arch) {
    switch (arch) {
        case Arch::kAArch64: return Varnode::reg(arm64::kXn(30), 8);
        case Arch::kArm32: case Arch::kThumb: return Varnode::reg(arm32::kLr, 4);
        case Arch::kRiscV32: case Arch::kRiscV64: return Varnode::reg(riscv::kXn(1), arch == Arch::kRiscV32 ? 4 : 8);
        default: return Varnode::invalid();
    }
}

std::string hexText(u64 value) { std::ostringstream out; out << "0x" << std::hex << value; return out.str(); }
/// `field_10` lies 0x10 bytes behind the pointer, `field_m10` in front of it.
std::string fieldName(i64 offset) {
    std::ostringstream out; out << (offset < 0 ? "field_m" : "field_") << std::hex << (offset < 0 ? -offset : offset);
    return out.str();
}

/// The observed fields as a declaration of the type language. Nothing is added between or after them.
LayoutSuggestion suggestLayout(const std::vector<RecoveredField>& fields, bool conflict, u8 pointerWidth, u64 size = 0) {
    LayoutSuggestion result;
    if (conflict) { result.notes.push_back("accesses in this function and in the functions around it contradict each other"); return result; }
    if (!fields.empty() && fields.front().offset < 0) {
        result.notes.push_back("the pointer lies inside the object, fields begin " + hexText(static_cast<u64>(-fields.front().offset)) + " bytes in front of it"); return result;
    }
    std::ostringstream body; i64 end = 0; bool packed = false;
    for (const auto& field : fields) {
        if (field.width != 1 && field.width != 2 && field.width != 4 && field.width != 8) {
            result.notes.push_back("the access at offset " + std::to_string(field.offset) + " has no scalar type"); return result;
        }
        if (field.offset < end || field.offset >= static_cast<i64>(DataTypeManager::kMaxTypeBytes)) {
            result.notes.push_back("the access at offset " + std::to_string(field.offset) + " overlaps another field or lies too far"); return result;
        }
        const bool floating = field.type.kind == RecoveredTypeKind::kFloat && field.width >= 4;
        const char* prefix = floating ? "f" : field.type.kind == RecoveredTypeKind::kSignedInteger ? "i" : "u";
        const std::string name = fieldName(field.offset);
        body << (end ? ";" : "") << name << ':' << prefix << unsigned(field.width) * 8 << '@' << field.offset;
        if (field.type.kind == RecoveredTypeKind::kPointer && field.width == pointerWidth) result.notes.push_back(name + " holds an address");
        packed = packed || field.offset % field.width; end = field.offset + field.width;
    }
    if (packed) result.notes.push_back("fields are not aligned, so the code keeps raw accesses");
    if (size > static_cast<u64>(end)) result.notes.push_back("the allocation has " + std::to_string(size) + " bytes");
    result.declaration = (packed ? "packed{" : "struct{") + body.str() + '}';
    return result;
}

const char* numberType(u8 bytes) { return bytes == 4 ? "float" : bytes > 8 ? "long double" : "double"; }

const char* typeName(RecoveredTypeKind kind, u8 width) {
    switch (kind) {
        case RecoveredTypeKind::kPointer: return "uintptr_t";
        case RecoveredTypeKind::kBoolean: return "bool";
        case RecoveredTypeKind::kFloat: return numberType(width);
        case RecoveredTypeKind::kSignedInteger:
            switch (width) {
                case 1: return "int8_t";
                case 2: return "int16_t";
                case 4: return "int32_t";
                default: return "int64_t";
            }
        default:
            switch (width) {
                case 1: return "uint8_t";
                case 2: return "uint16_t";
                case 4: return "uint32_t";
                case 10: case 16: return "__uint128_t";
                default: return "uint64_t";
            }
    }
}

/// The declaration of one local. An SSA value is a bit pattern and every op_* helper
/// takes and returns bits, so a C float here would convert numerically on assignment.
std::string localDeclaration(const std::string& type, u8 width, const std::string& name) {
    if (type != "float" && type != "double" && type != "long double") return type + " " + name + ";";
    return (width == 4 ? "uint32_t " : width > 8 ? "__uint128_t " : "uint64_t ") + name + "; /* " + type + " bits */";
}

/// The value of `unit` that reaches a point on every path to it.
///
/// This is what a `ret` needs. The IR's return carries the return *address* — the
/// link register — because that is what the instruction reads; the return *value* is
/// whatever the convention's result register holds at that moment, and only a
/// reaching-definition query can say what that is. Printing the instruction's operand
/// instead produced `return in_x30`, which is the address the function returns to.
///
/// Each call of a function asks for several registers, so what happens to a register is found once.
class ReachingDefs {
public:
    ReachingDefs(const SsaFunction& function, const std::vector<bool>& pinned) : function_(function), pinned_(pinned) {}

    /// kNoValue also means that paths disagree: SSA has a phi only for a value something
    /// reads, so a definition in the dominator can be stale on one of them.
    SsaId at(u32 block, u32 insnLimit, const Varnode& unit) const {
        if (block >= function_.blocks.size()) return kNoValue;
        const History& history = historyOf(unit);
        const SsaId found = through(history, block, insnLimit);
        return found == kUnset ? kNoValue : found == kCallerState ? history.caller : found;
    }

    /// True when nothing on any path from the entry to this point writes a byte of
    /// `unit`, so it still holds what the caller passed. SSA creates an entry value
    /// only for a register the body reads, and a call reads its arguments by contract.
    bool untouched(u32 block, u32 insnLimit, const Varnode& unit) const {
        if (block >= function_.blocks.size()) return false;
        const Writes& writes = writesOf(unit);
        const auto first = std::lower_bound(writes.insns.begin(), writes.insns.end(), function_.blocks[block].firstInsn);
        return !writes.before[block] && (first == writes.insns.end() || *first >= insnLimit);
    }

private:
    static constexpr SsaId kCallerState = kNoValue - 1;  // Nothing wrote the unit yet.
    static constexpr SsaId kUnset = kNoValue - 2;

    using Unit = std::tuple<u8, u64, u8>;
    struct History {
        std::vector<std::pair<u32, SsaId>> changes;  // What the unit holds behind each instruction that changes it.
        std::vector<SsaId> start;                    // What it holds in front of the first instruction of every block.
        SsaId caller = kNoValue;                     // The value that stands for what the caller left there.
    };
    struct Writes {
        std::vector<u32> insns;    // Those that write a byte of it.
        std::vector<bool> before;  // Whether one of them can run before a block starts.
    };

    static Unit key(const Varnode& unit) { return {static_cast<u8>(unit.space), unit.offset, unit.size}; }

    SsaId through(const History& history, u32 block, u32 limit) const {
        const auto next = std::lower_bound(history.changes.begin(), history.changes.end(), limit, [](const auto& change, u32 index) { return change.first < index; });
        return next != history.changes.begin() && std::prev(next)->first >= function_.blocks[block].firstInsn ? std::prev(next)->second : history.start[block];
    }

    /// Paths agree when the register holds the same value on them, not when the same
    /// instruction put it there: compilers load an argument again on every path.
    SsaId held(SsaId id, const Varnode& unit) const {
        id = copySource(function_, id, pinned_);
        return function_.values[id].def == SsaDef::kEntry && matches(id, unit) ? kCallerState : id;
    }

    const History& historyOf(const Varnode& unit) const {
        const auto [known, added] = histories_.try_emplace(key(unit));
        History& history = known->second;
        if (!added) return history;
        for (SsaId id = 0; id < function_.values.size() && history.caller == kNoValue; ++id)
            if (function_.values[id].def == SsaDef::kEntry && matches(id, unit)) history.caller = id;
        for (u32 index = 0; index < function_.insns.size(); ++index) {
            const SsaInsn& insn = function_.insns[index];
            SsaId state = insn.op == MintOp::kIntrinsic && !insn.dead ? kNoValue : kUnset;
            for (SsaId clobber : insn.clobbers) if (matches(clobber, unit)) state = clobber;
            if (matches(insn.dest, unit)) state = held(insn.dest, unit);
            if (state != kUnset) history.changes.push_back({index, state});
        }
        // All paths to a block have to agree, unless it joins them itself.
        std::vector<SsaId>& start = history.start;
        start.assign(function_.blocks.size(), kUnset);
        if (start.empty()) return history;
        std::vector<bool> joined(start.size()), queued(start.size());
        start[0] = kCallerState;
        for (u32 block = 0; block < start.size(); ++block) for (u32 index : function_.blocks[block].phis)
            if (const SsaPhi& phi = function_.phis[index]; !phi.dead && matches(phi.dest, unit)) {
                start[block] = phi.dest;
                joined[block] = true;
            }
        std::vector<bool> reached(start.size());
        std::vector<u32> pending{0};
        reached[0] = true;
        while (!pending.empty()) {
            const u32 block = pending.back();
            pending.pop_back();
            queued[block] = false;
            const SsaBlock& current = function_.blocks[block];
            const SsaId out = through(history, block, current.firstInsn + current.insnCount);
            const auto reach = [&](u32 next) {
                if (next >= start.size()) return;
                const SsaId merged = joined[next] || start[next] == out ? start[next] : start[next] == kUnset ? out : kNoValue;
                if (reached[next] && merged == start[next]) return;
                reached[next] = true;
                start[next] = merged;
                if (!queued[next]) { queued[next] = true; pending.push_back(next); }
            };
            for (u32 next : current.successors) reach(next);
            for (const ExceptionCfgEdge& edge : current.exceptionSuccessors) reach(edge.target);
        }
        return history;
    }

    const Writes& writesOf(const Varnode& unit) const {
        const auto [known, added] = writes_.try_emplace(key(unit));
        Writes& writes = known->second;
        if (!added) return writes;
        const auto overlaps = [&](SsaId id) {
            if (id == kNoValue || id >= function_.values.size()) return false;
            const Varnode& at = function_.values[id].storage;
            return at.space == unit.space && at.offset < unit.offset + unit.size && unit.offset < at.offset + at.size;
        };
        for (u32 index = 0; index < function_.insns.size(); ++index) {
            const SsaInsn& insn = function_.insns[index];
            if (insn.op == MintOp::kIntrinsic || overlaps(insn.dest) || std::any_of(insn.clobbers.begin(), insn.clobbers.end(), overlaps)) writes.insns.push_back(index);
        }
        std::vector<std::vector<u32>> behind(function_.blocks.size());
        for (u32 block = 0; block < behind.size(); ++block)
            for (u32 previous : function_.blocks[block].predecessors) if (previous < behind.size()) behind[previous].push_back(block);
        writes.before.assign(behind.size(), false);
        std::vector<u32> pending;
        for (u32 index : writes.insns) if (pending.empty() || pending.back() != function_.insns[index].block) pending.push_back(function_.insns[index].block);
        while (!pending.empty()) {
            const u32 block = pending.back();
            pending.pop_back();
            for (u32 next : behind[block]) if (!writes.before[next]) {
                writes.before[next] = true;
                pending.push_back(next);
            }
        }
        return writes;
    }

    bool matches(SsaId id, const Varnode& unit) const {
        if (id == kNoValue || id >= function_.values.size()) return false;
        return function_.values[id].storage == unit;
    }

    const SsaFunction& function_;
    const std::vector<bool>& pinned_;
    mutable std::map<Unit, History> histories_;
    mutable std::map<Unit, Writes> writes_;
};

}  // namespace

/// What a call is shown with: its declaration, or the signature found for this call.
struct ShownCall {
    UserPrototype prototype;             // Not valid when nothing is known.
    const CallSignature* found = nullptr;
    size_t declared = 0;                 // Leading parameters that a declaration names.
    bool authoritative = false;
    bool exact = false;                  // A literal format names the unnamed ones, and each of them is known.
    std::map<size_t, std::string> texts; // Arguments that are texts whatever their length, by their position.
};
using ShownCalls = std::map<u32, ShownCall>;  // By the index of the call.
static ShownCall shownCall(const SsaFunction& function, const SsaInsn& insn, const CEmitterOptions& options) {
    ShownCall shown;
    const SsaId target = insn.use[0];
    if (options.prototypes && insn.op == MintOp::kCall && target < function.values.size() && function.values[target].storage.isConstant())
        shown.prototype = options.prototypes(function.values[target].storage.offset);
    shown.authoritative = shown.prototype.valid();
    shown.declared = shown.prototype.parameters.size();
    if (options.calls != nullptr) if (const auto found = options.calls->calls.find(insn.address); found != options.calls->calls.end()) {
        shown.found = &found->second;
        shown.prototype = found->second.prototype;
    }
    shown.prototype.byteOrder = function.byteOrder;
    return shown;
}

/// How many words they fill.
static int argumentWords(const std::vector<UserParameter>& arguments, u8 word) {
    int words = 0;
    for (const auto& argument : arguments) words += word == 4 && argument.type != "uint32_t" ? 2 : 1;
    return words;
}

static ArgumentLayout argumentStorageOf(const SsaFunction& function, const CEmitterOptions& options) {
    return options.calls != nullptr && options.calls->layout.word != 0 ? options.calls->layout : argumentLayout(function.arch, function.windowsAbi, {});
}

/// What the function returns when nobody declared it, and the register that holds it.
struct OwnResult {
    ResultKind kind = ResultKind::kUnknown;
    ResultEvidence evidence;
    Varnode storage;
};
static ResultKind calledResult(const CEmitterOptions& options, Address target) {
    if (options.calls == nullptr) return ResultKind::kUnknown;
    const auto known = options.calls->returned.find(target);
    return known == options.calls->returned.end() ? ResultKind::kUnknown : known->second;
}
static ResultKind calledResult(const SsaFunction& function, const SsaInsn& call, const CEmitterOptions& options) {
    const SsaId target = call.op == MintOp::kCall ? call.use[0] : kNoValue;
    const bool known = target < function.values.size() && function.values[target].def == SsaDef::kConstant;
    return known ? calledResult(options, function.values[target].storage.offset) : ResultKind::kUnknown;
}
static OwnResult ownResult(const SsaFunction& function, const CEmitterOptions& options) {
    const ArgumentLayout layout = argumentStorageOf(function, options);
    const Varnode floating = floatingResultRegister(layout);
    OwnResult own;
    own.evidence = resultEvidence(function, floating, layout.number.valid());
    if (options.calls != nullptr) own.evidence.second = options.calls->second;
    own.kind = resultKind(own.evidence, [&](Address target) { return calledResult(options, target); });
    own.storage = floatingBytes(own.kind) != 0 ? floating : x87Bytes(own.kind) != 0 ? x86::x87Top() : returnRegister(function.arch);
    return own;
}

/// What the caller gets, as far as that is known.
static std::vector<ReadValue> returnedBy(const SsaFunction& function, const OwnResult& own) {
    std::vector<ReadValue> found;
    const bool word = integerResult(own.kind);
    const Varnode second = own.kind == ResultKind::kWide ? secondResultRegister(function.arch, function.windowsAbi) : Varnode{};
    const u8 bytes = floatingBytes(own.kind);
    const auto bits = bytes == 4 || bytes == 8 ? ~u64{0} >> (64 - bytes * 8) : ReadValue{}.bits;
    if (word) for (const auto& entry : function.returnValues) found.push_back({entry.second});
    if (own.kind != ResultKind::kUnknown && !noResult(own.kind))
        for (const auto& entry : function.abiReturnValues) if (entry.storage == (word ? second : own.storage)) found.push_back({entry.value, bits});
    return found;
}

/// A number that comes back in a register of its own.
struct NumberResult {
    u8 bytes = 0;
    Varnode storage;
};
/// The calls without a declaration that return a number in the floating-point result register or on
/// the x87 stack, by their index. Somebody reads the register after such a call: otherwise it is only
/// destroyed. A return counts only when the function itself is known to return such a value.
static std::map<u32, NumberResult> floatingResults(const SsaFunction& function, const CEmitterOptions& options, const OwnResult& own, const std::vector<unsigned __int128>& wanted) {
    std::map<u32, NumberResult> found;
    const Varnode result = floatingResultRegister(argumentStorageOf(function, options)), integer = returnRegister(function.arch);
    const bool x87 = function.arch == Arch::kX86_32 || function.arch == Arch::kX86_64;
    if (!result.valid() && !x87) return found;
    std::vector<u8> read(function.values.size());
    const auto raise = [&](SsaId id, u8 bytes) {
        if (id >= read.size() || read[id] >= bytes) return false;
        read[id] = bytes;
        return true;
    };
    for (bool changed = true; changed;) {
        changed = false;
        for (const SsaPhi& phi : function.phis) if (!phi.dead) for (SsaId id : phi.args) changed |= raise(id, read[phi.dest]);
        for (size_t n = function.insns.size(); n--;) {
            const SsaInsn& insn = function.insns[n];
            if (insn.dead) continue;
            const bool single = (insn.op == MintOp::kTrunc || insn.op == MintOp::kFloatConvert) && insn.dest < function.values.size() && function.values[insn.dest].storage.size == 4;
            for (unsigned slot = 0; slot < 3; ++slot) {
                // Only a `long double` goes to memory as a whole register of the x87.
                const bool whole = insn.op == MintOp::kStore && slot == 1 && insn.use[1] < read.size() && function.values[insn.use[1]].storage.size == x86::kStSize;
                if (insn.op == MintOp::kCopy) changed |= raise(insn.use[slot], insn.dest < read.size() ? read[insn.dest] : u8(8));
                // A narrow write keeps the rest of the register, which nobody asked for.
                else if (insn.op != MintOp::kVectorInsert || slot != 0) changed |= raise(insn.use[slot], single ? 4 : whole ? x86::kStSize : 8);
            }
            for (SsaId id : insn.callInputs) changed |= raise(id, 8);
        }
    }
    for (u32 index = 0; index < function.insns.size(); ++index) {
        const SsaInsn& insn = function.insns[index];
        if (insn.dead || (insn.op != MintOp::kCall && insn.op != MintOp::kCallInd) || shownCall(function, insn, options).authoritative) continue;
        const ResultKind kind = calledResult(function, insn, options);
        // What the function only hands on to its caller is no number behind a callee that is known to return none.
        const bool possible = floatingBytes(kind) != 0 || kind == ResultKind::kUnknown;
        u8 bytes = 0, top = 0;
        bool words = false;
        for (SsaId id : insn.clobbers) {
            // What only fills up a register, or is joined and then replaced, asks for nothing.
            if (wanted[id] == 0) continue;
            if (function.values[id].storage == result && (possible || read[id] != 0)) bytes = wanted[id] >> 64 ? 16 : wanted[id] >> 32 ? 8 : 4;
            if (function.values[id].storage == integer) words = read[id] != 0;
            if (x87 && function.values[id].storage == x86::x87Top() && read[id] != 0) top = function.arch == Arch::kX86_64 ? x86::kStSize : read[id];
        }
        // The x87 stack is empty behind any other call.
        if (top != 0) found.emplace(index, NumberResult{x87Bytes(kind) != 0 ? x87Bytes(kind) : top, x86::x87Top()});
        if (bytes != 0 && !words) found.emplace(index, NumberResult{floatingBytes(kind) != 0 ? floatingBytes(kind) : bytes, result});
    }
    const bool top = x87Bytes(own.kind) != 0;
    if (top || floatingBytes(own.kind) != 0) for (const auto& exit : top ? own.evidence.x87Calls : own.evidence.floatingCalls) {
        const ResultKind callee = calledResult(options, exit.target);
        const u8 known = top ? x87Bytes(callee) : floatingBytes(callee), wanted = top ? x87Bytes(own.kind) : floatingBytes(own.kind);
        if ((known != 0 || callee == ResultKind::kUnknown) && !shownCall(function, function.insns[exit.instruction], options).authoritative)
            found.emplace(exit.instruction, NumberResult{known != 0 ? known : wanted, own.storage});
    }
    return found;
}

/// The calls without a declaration whose result fills both integer registers, by their index. The callee is
/// known to return such a value, or somebody reads the second register behind a call that can.
static std::set<u32> wideResults(const SsaFunction& function, const CEmitterOptions& options, const OwnResult& own, const std::vector<unsigned __int128>& wanted) {
    std::set<u32> found;
    const Varnode second = secondResultRegister(function.arch, function.windowsAbi);
    if (!second.valid()) return found;
    const bool conditional = function.arch == Arch::kArm32 || function.arch == Arch::kThumb;
    std::vector<bool> read(function.values.size());
    bool changed = true;
    const auto raise = [&](SsaId id) { if (id < read.size() && !read[id]) read[id] = changed = true; };
    if (own.kind == ResultKind::kWide) for (const auto& entry : function.abiReturnValues) if (entry.storage == second) raise(entry.value);
    // What an instruction keeps around a byte that it writes, or where its condition does not hold, nobody asked for.
    const auto kept = [&](const SsaInsn& insn, unsigned slot) {
        const SsaId id = insn.use[slot], mask = insn.use[1];
        if (insn.op == MintOp::kSelect && conditional && slot != 0)
            return id < read.size() && insn.dest < read.size() && function.values[id].storage == function.values[insn.dest].storage;
        return insn.op == MintOp::kAnd && slot == 0 && mask < read.size() && function.values[mask].def == SsaDef::kConstant && (function.values[mask].storage.offset & 0xff) == 0;
    };
    while (changed) {
        changed = false;
        for (const SsaPhi& phi : function.phis) if (!phi.dead && read[phi.dest]) for (SsaId id : phi.args) raise(id);
        for (size_t n = function.insns.size(); n--;) {
            const SsaInsn& insn = function.insns[n];
            if (insn.dead || (insn.op == MintOp::kCopy && insn.dest < read.size() && !read[insn.dest])) continue;
            for (unsigned slot = 0; slot < 3; ++slot) if (!kept(insn, slot)) raise(insn.use[slot]);
            for (SsaId id : insn.callInputs) raise(id);
        }
    }
    for (u32 index = 0; index < function.insns.size(); ++index) {
        const SsaInsn& insn = function.insns[index];
        if (insn.dead || (insn.op != MintOp::kCall && insn.op != MintOp::kCallInd) || shownCall(function, insn, options).authoritative) continue;
        const ResultKind kind = calledResult(function, insn, options);
        const bool possible = kind == ResultKind::kUnknown || kind == ResultKind::kInteger;
        if (kind == ResultKind::kWide || (possible && std::any_of(insn.clobbers.begin(), insn.clobbers.end(), [&](SsaId id) { return function.values[id].storage == second && read[id] && wanted[id] != 0; })))
            found.insert(index);
    }
    return found;
}

/// Registers that hold the result of the call `insn`; every other register it clobbers is unknown.
std::vector<Varnode> callResults(const SsaFunction& function, const SsaInsn& insn, const CEmitterOptions& options) {
    const Varnode result = returnRegister(function.arch);
    const ShownCall shown = shownCall(function, insn, options);
    if (!shown.authoritative) return {result};
    AbiModel model;
    if (!buildAbiModel(function.arch, shown.prototype, &model, options.typeLayouts).ok()) return {};
    carryVfpPieces(function.arch, &model);
    std::vector<Varnode> storages;
    for (const auto& piece : model.result.pieces) storages.push_back(piece.storage);
    return storages;
}

void bindCallInputs(IrFunction* function, const std::function<UserPrototype(Address)>& prototypes, const AbiTypeResolver& typeLayouts) {
    for (IrInsn& insn : function->insns) insn.callInputs.clear();
    function->declaredResult.clear();
    if (!prototypes) return;
    UserPrototype caller = prototypes(function->entry);
    caller.byteOrder = function->byteOrder;
    AbiModel own;
    if (caller.valid() && buildAbiModel(function->arch, caller, &own, typeLayouts).ok() && !own.result.indirect) {
        carryVfpPieces(function->arch, &own);
        for (const auto& piece : own.result.pieces) if (piece.storage.valid()) function->declaredResult.push_back(piece.storage);
    }
    std::map<Address, std::vector<Varnode>> known;
    for (IrInsn& insn : function->insns) {
        if (!insn.a.isConstant()) continue;
        if (insn.op == MintOp::kTailCall) {
            TailCallContract contract;
            if (!buildTailCallContract(function->arch, function->byteOrder, caller, prototypes(insn.a.offset), typeLayouts, &contract).ok()) continue;
            for (const auto& parameter : contract.calleeAbi.parameters) insn.callInputs.push_back(parameter.pieces[0].storage);
        } else if (insn.op == MintOp::kCall) {
            auto found = known.find(insn.a.offset);
            if (found == known.end()) {
                std::vector<Varnode> inputs;
                UserPrototype callee = prototypes(insn.a.offset);
                callee.byteOrder = function->byteOrder;
                AbiModel model;
                if (callee.valid() && buildAbiModel(function->arch, callee, &model, typeLayouts).ok()) {
                    carryVfpPieces(function->arch, &model);
                    const auto add = [&](const Varnode& storage) {
                        if (std::find(inputs.begin(), inputs.end(), storage) == inputs.end()) inputs.push_back(storage);
                    };
                    for (const auto& parameter : model.parameters) for (const auto& piece : parameter.pieces)
                        add(piece.storage.valid() ? piece.storage : stackPointer(function->arch, model.pointerWidth));
                }
                if (inputs.size() > kMaxCallInputs) inputs.clear();
                found = known.emplace(insn.a.offset, std::move(inputs)).first;
            }
            insn.callInputs = found->second;
        }
    }
}

/// Bytes on the stack that hold an expression. `low` counts from the stack pointer that the text means.
struct StackPart {
    i64 low = 0;
    u8 width = 0;
    std::string bits, type;
};
/// [low, low + width) lies in one of `parts`, or is made of all of them.
static bool partsCover(const std::vector<const StackPart*>& parts, i64 low, unsigned width) {
    unsigned bytes = 0;
    bool whole = true;
    for (const StackPart* part : parts) { bytes += part->width; whole &= low <= part->low && part->low + part->width <= low + width; }
    return parts.size() == 1 ? parts[0]->low <= low && low + width <= parts[0]->low + parts[0]->width : whole && bytes == width;
}
/// Those bytes as an expression, and the type it has.
static std::pair<std::string, std::string> joinedParts(const std::vector<const StackPart*>& parts, i64 low, unsigned width, bool big) {
    const std::string type = width > 8 ? "__uint128_t" : "uint" + std::to_string(width * 8) + "_t";
    if (parts.size() == 1 && parts[0]->width == width) return {parts[0]->bits, parts[0]->type};
    std::string text;
    for (auto n = parts.rbegin(); n != parts.rend(); ++n) {
        const StackPart& part = **n;
        const std::string own = part.width > 8 ? "__uint128_t" : "uint" + std::to_string(part.width * 8) + "_t", bits = part.type == own ? part.bits : "(" + own + ")" + part.bits;
        const i64 shift = 8 * (parts.size() == 1 ? (big ? part.low + part.width - low - width : low - part.low) : big ? low + width - part.low - part.width : part.low - low);
        if (parts.size() == 1) return {"(" + type + ")" + (shift ? "(" + bits + " >> " + std::to_string(shift) + ")" : bits), type};
        const std::string piece = "(" + type + ")" + bits;
        text += (text.empty() ? "" : " | ") + (shift ? "(" + piece + " << " + std::to_string(shift) + ")" : piece);
    }
    return {"(" + text + ")", type};
}

/// The values that make up the bytes [low, low + width) above the stack pointer at the call with this index.
/// None when somebody else can have written a part of them, or nobody knows what.
using HandedWords = std::function<std::vector<MemoryHandedWord>(u32 call, i64 low, unsigned width)>;
/// The same bytes as an expression of the parameters of this function. A jump to another one leaves them there.
using OwnWords = std::function<std::string(u32 block, u32 call, i64 low, unsigned width)>;
/// Where the stack pointer of the text stands: behind the return address that the call pushes.
static i64 returnAddressBytes(Arch arch) { return arch == Arch::kX86_64 ? 8 : arch == Arch::kX86_32 ? 4 : 0; }

/// Where a floating-point argument comes from: the value that was put into its part of the register, or the one the
/// register had before something else was put beside it. Nothing has to be known about the other parts.
SsaId numberSource(const SsaFunction& function, SsaId whole, const AbiStoragePiece& piece, const std::vector<bool>& pinned) {
    if (piece.nanBoxed) {
        const SsaId from = copySource(function, whole, pinned);
        const auto made = [&](SsaId id, MintOp op) -> const SsaInsn* {
            id = copySource(function, id, pinned);
            if (id >= function.values.size() || function.values[id].def != SsaDef::kInsn) return nullptr;
            const SsaInsn& insn = function.insns[function.values[id].defIndex];
            return insn.dest == id && insn.op == op ? &insn : nullptr;
        };
        const SsaInsn* boxed = made(from, MintOp::kOr);
        const SsaInsn* number = boxed != nullptr && boxed->use[1] < function.values.size() && function.values[boxed->use[1]].storage == Varnode::constant(~u64{0} << 32, 8) ? made(boxed->use[0], MintOp::kZeroExt) : nullptr;
        return number != nullptr && function.values[number->use[0]].storage.size == piece.width ? number->use[0] : whole;
    }
    if (!piece.floating || piece.storage.size != 16 || (piece.width != 4 && piece.width != 8)) return whole;
    const unsigned at = piece.registerShift / 8;
    SsaId id = whole;
    for (unsigned step = 0; step < 16; ++step) {
        const SsaId from = copySource(function, id, pinned);
        if (from >= function.values.size() || function.values[from].def != SsaDef::kInsn || function.values[from].storage.size != 16) break;
        const SsaInsn& insn = function.insns[function.values[from].defIndex];
        const bool insert = insn.op == MintOp::kVectorInsert;
        if (insn.dest != from || (!insert && insn.op != MintOp::kZeroExt)) break;
        const SsaId value = insn.use[insert ? 1 : 0], lane = insert ? copySource(function, insn.use[2], pinned) : kNoValue;
        if (value >= function.values.size() || (insert && (lane >= function.values.size() || function.values[lane].def != SsaDef::kConstant))) break;
        const unsigned width = function.values[value].storage.size, first = insert ? static_cast<unsigned>(function.values[lane].storage.offset) * width : 0;
        if (first == at && width == piece.width) return value;
        if (!insert || (first < at + piece.width && at < first + width)) break;
        id = insn.use[0];
    }
    return id;
}

/// The bits of `id` that such an argument is: all of it, or its part of the register.
unsigned __int128 numberBits(const SsaFunction& function, SsaId id, const AbiStoragePiece& piece) {
    const bool part = piece.floating && id < function.values.size() && piece.width < function.values[id].storage.size;
    return part ? ((static_cast<unsigned __int128>(1) << (piece.width * 8)) - 1) << piece.registerShift : ReadValue{}.bits;
}

/// What a call reads of the value `id` in the register of an argument.
ReadValue argumentRead(const SsaFunction& function, SsaId id, const AbiStoragePiece& piece, const std::vector<bool>& pinned) {
    const SsaId number = numberSource(function, id, piece, pinned);
    return {number, numberBits(function, number, piece)};
}
bool allOf(const ReadValue& read, SsaId id) { return read.value == id && read.bits == ReadValue{}.bits; }

/// The parts that the function has put into a register one by one, except for those in `shown`.
unsigned __int128 putBeside(const SsaFunction& function, SsaId id, unsigned __int128 shown, const std::vector<bool>& pinned) {
    unsigned __int128 found = 0;
    for (unsigned step = 0; step < 16; ++step) {
        id = copySource(function, id, pinned);
        if (id >= function.values.size() || function.values[id].def != SsaDef::kInsn || function.values[id].storage.size != 16) break;
        const SsaInsn& insn = function.insns[function.values[id].defIndex];
        const bool insert = insn.op == MintOp::kVectorInsert;
        if (insn.dest != id || (!insert && insn.op != MintOp::kZeroExt)) break;
        const SsaId value = insn.use[insert ? 1 : 0], lane = insert ? copySource(function, insn.use[2], pinned) : kNoValue;
        if (value >= function.values.size() || (insert && (lane >= function.values.size() || function.values[lane].def != SsaDef::kConstant))) break;
        const unsigned width = function.values[value].storage.size * 8;
        const u64 first = insert ? function.values[lane].storage.offset * width : 0;
        if (width >= 128 || first >= 128) break;
        const unsigned __int128 part = ((static_cast<unsigned __int128>(1) << width) - 1) << first;
        if ((part & shown) == 0) found |= part;
        if (!insert) break;
        id = insn.use[0];
    }
    return found;
}

/// What the calls read of the registers in which they are shown with a `float`. The other calls read eight bytes of a
/// number. `named` gets the inputs that this is said about.
std::vector<ReadValue> singleArguments(const SsaFunction& function, const ReachingDefs& reaching, const CEmitterOptions& options, const std::vector<bool>& pinned, CallInputs* named) {
    std::vector<ReadValue> read;
    for (const SsaBlock& block : function.blocks) for (u32 index = block.firstInsn; index < block.firstInsn + block.insnCount; ++index) {
        const SsaInsn& insn = function.insns[index];
        if (insn.dead || insn.callInputs.empty() || (insn.op != MintOp::kCall && insn.op != MintOp::kCallInd)) continue;
        const ShownCall shown = shownCall(function, insn, options);
        const auto& parameters = shown.prototype.parameters;
        AbiModel model;
        if (std::none_of(parameters.begin(), parameters.end(), [](const auto& parameter) { return parameter.type == "float"; }) ||
            !buildAbiModel(function.arch, shown.prototype, &model, options.typeLayouts).ok()) continue;
        carryVfpPieces(function.arch, &model);
        std::map<SsaId, bool> numbers;
        for (const auto& parameter : model.parameters) for (const auto& piece : parameter.pieces) if (piece.storage.valid()) {
            const SsaId id = reaching.at(block.id, index, piece.storage);
            const ReadValue part = argumentRead(function, id, piece, pinned);
            numbers[copySource(function, id, pinned)] |= allOf(part, id);
            if (!allOf(part, id)) read.push_back(part);
        }
        for (SsaId id : insn.callInputs)
            if (const auto number = numbers.find(copySource(function, id, pinned)); number != numbers.end() && !number->second) named->insert({index, id});
    }
    return read;
}

/// The registers of a RISC-V function that are known to hold a `float`: its parameters, and what a call returns.
std::vector<bool> floatRegisters(const SsaFunction& function, const CEmitterOptions& options) {
    std::vector<bool> found;
    if (function.arch != Arch::kRiscV64 && function.arch != Arch::kRiscV32) return found;
    found.resize(function.values.size());
    const auto modelOf = [&](Address at, const UserPrototype* inferred) {
        AbiModel model;
        const UserPrototype declared = options.prototypes ? options.prototypes(at) : UserPrototype{};
        const UserPrototype* prototype = declared.valid() ? &declared : inferred;
        return prototype != nullptr && buildAbiModel(function.arch, *prototype, &model, options.typeLayouts).ok() ? model : AbiModel{};
    };
    std::map<Address, bool> returned;
    const AbiModel own = modelOf(function.entry, options.calls != nullptr && options.calls->own ? &options.calls->own->prototype : nullptr);
    for (SsaId id = 0; id < function.values.size(); ++id) {
        const SsaValue& value = function.values[id];
        if (value.def == SsaDef::kEntry)
            for (const auto& parameter : own.parameters) for (const auto& piece : parameter.pieces) if (piece.nanBoxed && piece.storage == value.storage) found[id] = true;
        if (value.def != SsaDef::kInsn || function.insns[value.defIndex].op != MintOp::kCall || value.storage != Varnode::reg(riscv::kF0 + 10 * 8, 8)) continue;
        const SsaId target = function.insns[value.defIndex].use[0];
        if (target >= function.values.size() || function.values[target].def != SsaDef::kConstant) continue;
        const Address at = function.values[target].storage.offset;
        const auto [known, added] = returned.emplace(at, false);
        if (added) {
            const AbiModel callee = modelOf(at, nullptr);
            const auto kind = options.calls != nullptr ? options.calls->returned.find(at) : decltype(options.calls->returned.end()){};
            known->second = callee.result.pieces.size() == 1 ? callee.result.pieces[0].nanBoxed : options.calls != nullptr && kind != options.calls->returned.end() && floatingBytes(kind->second) == 4;
        }
        found[id] = known->second;
    }
    return found;
}

/// The values the calls read by contract, which no operand names. A call that finds all of its arguments
/// this way does not read the stack pointer any more. `beside` gets the numbers that can be an argument, too,
/// by the index of their call.
std::vector<ReadValue> callContractInputs(SsaFunction* target, const ReachingDefs& reaching, const CEmitterOptions& options, const std::vector<bool>& pinned, const HandedWords& handed, const OwnWords& ownWords, const ShownCalls& calls, CallInputs* beside) {
    const SsaFunction& function = *target;
    std::vector<ReadValue> read;
    const ArgumentLayout layout = argumentStorageOf(function, options);
    // A copy to a register that nobody reads is no reader of a number.
    std::vector<u32> idle(function.values.size());
    for (auto insn = function.insns.rbegin(); insn != function.insns.rend(); ++insn)
        if (insn->op == MintOp::kCopy && insn->dest < idle.size() && insn->use[0] < idle.size() && function.values[insn->dest].uses == idle[insn->dest]) ++idle[insn->use[0]];
    for (const SsaBlock& block : function.blocks) for (u32 n = 0; n < block.insnCount; ++n) {
        const u32 index = block.firstInsn + n;
        const SsaInsn& insn = function.insns[index];
        if (insn.dead || (insn.op != MintOp::kCall && insn.op != MintOp::kCallInd)) continue;
        const ShownCall& shown = calls.at(index);
        const auto first = static_cast<std::ptrdiff_t>(read.size());
        std::map<u64, unsigned __int128> shownBits;  // Of the registers for numbers.
        std::vector<SsaId> operands;
        for (SsaId id : insn.callInputs) operands.push_back(copySource(function, id, pinned));
        std::vector<SsaId> unread;
        const bool whole = shown.exact || shown.authoritative || (shown.found != nullptr && shown.found->complete);
        AbiModel model;
        if (shown.prototype.valid() && buildAbiModel(function.arch, shown.prototype, &model, options.typeLayouts).ok()) {
            carryVfpPieces(function.arch, &model);
            const Varnode stack = stackPointer(function.arch, model.pointerWidth);
            const auto reads = [&](SsaId id) {
                if (id == kNoValue) return;
                const auto operand = std::find(operands.begin(), operands.end(), copySource(function, id, pinned));
                if (operand == operands.end()) read.push_back({id});
                else operands.erase(operand);
            };
            // Registers that hold a number of this call, and whether the call needs all of the register.
            std::map<SsaId, bool> numbers;
            bool words = false, found = true;  // Arguments on the stack, and the text shows the value of each.
            for (const auto& parameter : model.parameters) for (const auto& piece : parameter.pieces) {
                if (piece.storage.valid()) {
                    const SsaId id = reaching.at(block.id, index, piece.storage);
                    const ReadValue part = argumentRead(function, id, piece, pinned);
                    if (piece.floating && piece.width < 16) shownBits[piece.storage.offset] |= ((static_cast<unsigned __int128>(1) << (piece.width * 8)) - 1) << piece.registerShift;
                    if (id != kNoValue) numbers[copySource(function, id, pinned)] |= allOf(part, id);
                    if (allOf(part, id)) reads(id);
                    else read.push_back(part);
                    continue;
                }
                const i64 low = piece.stackOffset - returnAddressBytes(function.arch);
                words = true;
                if (!ownWords(block.id, index, low, piece.width).empty()) continue;
                const auto parts = handed(index, low, piece.width);
                for (const MemoryHandedWord& part : parts) reads(part.value());
                if (parts.empty()) reads(reaching.at(block.id, index, stack));
                found &= !parts.empty();
            }
            // The text needs nothing else of what the signature bound to this call.
            if (shown.exact) unread = operands;
            else if (words && found) {
                const auto pointer = std::find(operands.begin(), operands.end(), copySource(function, reaching.at(block.id, index, stack), pinned));
                if (pointer != operands.end()) unread.push_back(*pointer);
            }
            auto& inputs = target->insns[index].callInputs;
            inputs.erase(std::remove_if(inputs.begin(), inputs.end(), [&](SsaId id) {
                if (const auto number = numbers.find(copySource(function, id, pinned)); number != numbers.end() && !number->second) return true;
                const auto left = std::find(unread.begin(), unread.end(), copySource(function, id, pinned));
                if (left == unread.end()) return false;
                unread.erase(left);
                return true;
            }), inputs.end());
        }
        if (whole) continue;
        // There can be more arguments. A load for them stays visible when nobody else reads it, and so does a number.
        for (const Varnode& unit : layout.units) {
            const SsaId id = reaching.at(block.id, index, unit);
            const auto same = [&](const ReadValue& entry) { return entry.value == id; };
            if (id == kNoValue || function.values[id].def != SsaDef::kInsn || std::any_of(read.begin() + first, read.end(), same)) continue;
            const auto shownHere = shownBits.find(unit.offset);
            const unsigned __int128 put = unit.size == 16 ? putBeside(function, id, shownHere == shownBits.end() ? 0 : shownHere->second, pinned) : 0;
            if (shownHere != shownBits.end() && put == 0) continue;
            // An input that is left here is one that the call is not shown with.
            if (function.values[id].uses > (put != 0 ? idle[id] : 0) && std::find(operands.begin(), operands.end(), copySource(function, id, pinned)) == operands.end()) continue;
            read.push_back({id, put != 0 ? put : ReadValue{}.bits});
            if (put != 0) beside->insert({index, copySource(function, id, pinned)});
        }
    }
    return read;
}

/// `source` is what every analysis reads. `needed` holds the values an earlier attempt read
/// although no use of them was counted; `missing` returns the ones this attempt found.
// Counts of the memory facts. Those of the convention model are not called proven, and the
// note says how many of them would not hold for code that breaks the calling convention.
static std::string memorySummary(const MemoryAnalysis& memory) {
    const auto count = [](size_t number, const char* what) { return std::to_string(number) + what; };
    std::string out = count(memory.exactDependencies, " exact store/load dependencies; ") + count(memory.callBarriers, " alias barriers; ") +
                      count(memory.unresolvedAccesses, " unresolved accesses; ") + count(memory.readOnlyCalls, memory.convention ? " read-only calls; " : " proven read-only calls; ") +
                      count(memory.selectiveCalls, " selective write calls");
    if (!memory.convention) return out + ".";
    const auto assumed = std::count_if(memory.calls.begin(), memory.calls.end(), [](const auto& call) { return call.assumed && call.state != MemorySummaryState::kUnknown; });
    return out + "; " + count(memory.reachableCalls, " calls that write only what they can reach. ") +
           count(memory.assumedDependencies, " dependencies and ") + count(static_cast<size_t>(assumed), " calls assume the calling convention.");
}
static std::string contractSummary(const MemoryAnalysis& memory) {
    std::map<std::string, std::set<std::string>> sets;
    for (const auto& call : memory.calls)
        if (call.contract) sets[call.contract->set + " r" + std::to_string(call.contract->revision)].insert(call.contract->symbol);
    std::string out;
    for (const auto& [set, symbols] : sets) {
        out += (out.empty() ? "" : "; ") + set + ":";
        for (const auto& symbol : symbols) out += " " + symbol;
    }
    return out;
}

/// True when nobody but the instructions in `stack.accesses` can read or change the words that the caller
/// put on the stack. By the convention they belong to this function, and it gives no address there away.
static bool ownsStackArguments(const SsaFunction& function, const StackAnalysis& stack, const MemoryAnalysis& memory) {
    if (stack.values.size() != function.values.size() || memory.values.size() != function.values.size()) return false;
    const auto pointer = [&](SsaId id) { return id < stack.values.size() && stack.values[id].mayBeStack; };
    // The frame of this function, or an object in it.
    const auto frame = [&](SsaId id) {
        if (stack.values[id].exact()) return stack.values[id].offset < 0;
        return memory.roundedStack != kNoValue && memory.values[id].exact() && memory.values[id].base == memory.roundedStack;
    };
    const std::set<u32> restoring = storesOfOldStack(function);
    for (const SsaInsn& insn : function.insns) {
        // What a pure operation makes of an address is one that may be a stack address too.
        if (insn.dead || isPure(insn.op) || insn.op == MintOp::kCondBranch || restoring.count(static_cast<u32>(&insn - function.insns.data())) != 0) continue;
        if (insn.op == MintOp::kIntrinsic) return false;
        const bool access = insn.op == MintOp::kLoad || insn.op == MintOp::kVectorLoad || insn.op == MintOp::kStore || insn.op == MintOp::kVectorStore;
        for (unsigned slot = 0; slot < opInfo(insn.op).sources; ++slot) {
            const SsaId use = insn.use[slot];
            if (!pointer(use) || (access && slot == 0 && stack.values[use].exact())) continue;
            if (!frame(use)) return false;
        }
        for (SsaId use : insn.callInputs) {
            if (!pointer(use) || frame(use)) continue;
            // A jump to another function hands these words over. Nothing here looks at them again.
            const bool last = insn.block < function.blocks.size() && function.blocks[insn.block].successors.empty();
            if (!last || !stack.values[use].exact() || function.values[use].storage != stackPointer(function.arch, memory::pointerWidth(function.arch))) return false;
        }
    }
    return std::none_of(function.returnValues.begin(), function.returnValues.end(), [&](const auto& entry) { return pointer(entry.second) && !frame(entry.second); });
}

static std::string emitAttempt(const SsaFunction& source, const ControlFlowStructure& structure,
                               const CEmitterOptions& options, const OwnResult& own, DecompileReport* report,
                               const std::set<SsaId>& needed, std::set<SsaId>* missing) {
    IndentedStream out;
    const auto note = [&](DecompileStatus status, std::string reason, Address address,
                          std::string analysis = {}, DecompileAction action = DecompileAction::kNone) {
        if (report) report->note(status, std::move(reason), address, std::move(analysis), action);
    };
    const auto noteLimit = [&](const Status& status, const char* description, const char* analysis) {
        if (report && status.code() == ErrorCode::kTooLarge)
            report->noteFailure(status, description, source.entry, analysis);
    };
    StackAnalysis stack;
    MemoryAnalysis memory;std::map<Address,MemoryBody> bodies;
    auto memoryOptions=options.memoryModel;memoryOptions.bodies=&bodies;
    const auto memoryStatus=memoryOptions.convention?analyzeMemory(source,&memory,memoryOptions):analyzeMemory(source,&memory,options.memoryFunctions);
    // What a tail call has to prove must not rest on assumptions about other code.
    MemoryAnalysis strictMemory;const MemoryAnalysis* provenMemory=memoryStatus.ok()&&!memory.convention?&memory:nullptr;
    if(!provenMemory&&std::any_of(source.insns.begin(),source.insns.end(),[](const SsaInsn& insn){return !insn.dead&&insn.op==MintOp::kTailCall;})&&
        analyzeMemory(source,&strictMemory,options.memoryFunctions).ok())provenMemory=&strictMemory;
    const Status stackStatus = options.recoverStackVariables
        ? analyzeStackMemory(source, &stack) : Status::success();
    if (options.recoverStackVariables && stackStatus.ok() && options.debugLocals) nameDebugSlots(source, options.debugLocals(source.entry), &stack);
    // A value the user named or typed keeps its own statement.
    std::map<std::string,LocalVariable> identities;
    std::vector<LocalVariableEdit> localEdits;
    if (options.locals) localEdits = options.locals(source.entry);
    if (!localEdits.empty())
        for (const auto& candidate : localVariables(source)) identities.emplace(candidate.identity, candidate);
    std::vector<bool> pinned(source.values.size());
    for (const auto& edit : localEdits) {
        const auto found = identities.find(edit.identity);
        if (found != identities.end() && !found->second.stack) pinned[found->second.value] = true;
    }
    SsaFunction function = source;
    // Bytes of a text say more than the number they make.
    const FixedWord fixed = !options.memoryModel.fixedWord ? FixedWord{} : [&](u64 address, u8 size, u64* value) {
        return (!options.strings || options.strings(address).empty()) && options.memoryModel.fixedWord(address, size, value);
    };
    const StoredValue stored = [&](u32 index) {
        const u32 at = memoryStatus.ok() && index < memory.accessByInstruction.size() ? memory.accessByInstruction[index] : kNoValue;
        return at < memory.accesses.size() && !memory.accesses[at].store ? memory.accesses[at].reachingValue : kNoValue;
    };
    if (const Address rounded = reduceForDisplay(&function, pinned, fixed, stored, floatRegisters(source, options)); rounded != kNoAddress)
        note(DecompileStatus::kPartial, "The function sets another rounding of the x87 here, and calculations are shown with the usual one", rounded, "ir", DecompileAction::kInspectListing);
    ExprBuilder expr(function, &pinned);
    {
        const auto generated = valueNames(source);
        for (SsaId id = 0; id < source.values.size(); ++id)
            if (source.values[id].def == SsaDef::kInsn || source.values[id].def == SsaDef::kPhi) expr.setName(id, generated[id]);
    }
    noteLimit(memoryStatus, "Memory analysis", "memory");
    noteLimit(stackStatus, "Stack analysis", "stack");

    // Exception edges are counted and their targets remembered so a pad block can
    // say which blocks can reach it. A pad is not a structured successor.
    size_t exceptionEdges = 0;
    std::vector<u32> exceptionPredecessors(function.blocks.size(), 0);
    for (const auto& block : function.blocks) {
        exceptionEdges += block.exceptionSuccessors.size();
        for (const ExceptionCfgEdge& edge : block.exceptionSuccessors)
            if (edge.target < exceptionPredecessors.size()) ++exceptionPredecessors[edge.target];
    }
    const auto exceptionActions = [](const ExceptionActions& actions) {
        std::string text;
        const auto append = [&](bool set, const char* name) {
            if (!set) return;
            if (!text.empty()) text += '+';
            text += name;
        };
        append(actions.cleanup, "cleanup");
        append(actions.catchType, "catch-type");
        append(actions.catchAll, "catch-all");
        append(actions.exceptionSpecification, "spec");
        return text.empty() ? std::string("action?") : text;
    };
    if (exceptionEdges != 0) {
        Address firstPad = kNoAddress;
        for (const auto& block : function.blocks) {
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) {
                if (edge.target < function.blocks.size()) {
                    firstPad = function.blocks[edge.target].start;
                    break;
                }
            }
            if (firstPad != kNoAddress) break;
        }
        note(DecompileStatus::kPartial,
             "Exception unwind control flow is kept as a low-level landing-pad edge; try/catch is not reconstructed",
             firstPad, "exception");
    }
    // A pad starts with what the unwinder writes: the exception and the selector.
    std::set<SsaId> handedExceptions;
    // A handler that can throw back into its own pad still needs what the pad joined when
    // nothing is thrown, so copies to such a pad go to variables of their own.
    std::set<u32> rethrowing;
    const auto handlerCopy = [&](SsaId id) { return "unwind_" + expr.name(id); };
    if (exceptionEdges != 0) {
        std::vector<std::vector<u32>> graph(function.blocks.size());
        for (const auto& block : function.blocks) {
            graph[block.id] = block.successors;
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors) graph[block.id].push_back(edge.target);
        }
        const Dominance dominance = computeDominance(graph);
        for (const auto& block : function.blocks)
            for (const ExceptionCfgEdge& edge : block.exceptionSuccessors)
                if (edge.target < function.blocks.size() && dominance.reachable(block.id) && dominance.dominates(edge.target, block.id))
                    rethrowing.insert(edge.target);
        const std::vector<Varnode> results = abiResultRegisters(function.arch);
        for (const auto& block : function.blocks) {
            if (exceptionPredecessors[block.id] == 0) continue;
            for (u32 i = block.firstInsn; i < block.firstInsn + block.insnCount && function.insns[i].op == MintOp::kUndefined; ++i) {
                const SsaId id = function.insns[i].dest;
                if (id >= function.values.size() || function.insns[i].address != block.start) break;
                const bool object = !results.empty() && function.values[id].storage == results[0];
                if (!object && (results.size() < 2 || function.values[id].storage != results[1])) break;
                expr.setUnwinderValue(id, object ? "op_exception_object()" : "op_exception_selector()");
                if (object) handedExceptions.insert(id);
            }
        }
    }
    const ReachingDefs reaching(function, pinned);
    std::vector<ReadValue> readElsewhere = returnedBy(function, own);  // What no operand names. The calls follow.
    const size_t returnedCount = readElsewhere.size();
    CallInputs singles;
    std::vector<ReadValue> readThere = singleArguments(function, reaching, options, pinned, &singles);
    readThere.insert(readThere.end(), readElsewhere.begin(), readElsewhere.end());
    const auto wantedBits = readBits(function, readThere, singles);
    const std::map<u32, NumberResult> floatingCalls = floatingResults(function, options, own, wantedBits);
    const std::set<u32> wideCalls = wideResults(function, options, own, wantedBits);
    // The callee is known to return a float or a double there. The variable has that type then, and not the
    // one of the register.
    if (function.arch == Arch::kX86_32 || function.arch == Arch::kX86_64) for (u32 index = 0; index < function.insns.size(); ++index) {
        const SsaInsn& insn = function.insns[index];
        if (insn.dead || (insn.op != MintOp::kCall && insn.op != MintOp::kCallInd)) continue;
        const auto top = std::find_if(insn.clobbers.begin(), insn.clobbers.end(), [&](SsaId id) { return function.values[id].storage == x86::x87Top(); });
        if (top == insn.clobbers.end() || function.values[*top].uses == 0) continue;
        const auto number = floatingCalls.find(index);
        u8 bytes = number != floatingCalls.end() && number->second.storage == x86::x87Top() ? number->second.bytes : u8(0);
        AbiModel model;
        if (const ShownCall shown = shownCall(function, insn, options); shown.authoritative && buildAbiModel(function.arch, shown.prototype, &model, options.typeLayouts).ok() &&
            model.result.pieces.size() == 1 && model.result.pieces[0].storage == x86::x87Top()) bytes = model.result.pieces[0].width;
        if (bytes == 4 || bytes == 8) expr.setNarrow(*top, bytes);
    }
    const Varnode secondResult = secondResultRegister(function.arch, function.windowsAbi);
    const ArgumentLayout argumentStorage = argumentStorageOf(function, options);
    std::map<u32, std::vector<Varnode>> resultsOfCalls;
    const auto opaqueDefinition = [&](SsaId id) {
        if (id >= function.values.size() || handedExceptions.count(id) != 0) return false;
        const auto& value = function.values[id];
        if (value.def != SsaDef::kInsn || value.defIndex >= function.insns.size()) return false;
        const SsaInsn& insn = function.insns[value.defIndex];
        const auto op = insn.op;
        if (op == MintOp::kCall || op == MintOp::kCallInd) {
            // Neither an instruction nor an argument reads it, and the callee is known to return nothing there.
            if (const ResultKind kind = calledResult(function, insn, options); value.storage == returnRegister(function.arch) &&
                source.values[id].uses == 0 && kind != ResultKind::kUnknown && !integerResult(kind)) return true;
            auto known = resultsOfCalls.find(value.defIndex);
            if (known == resultsOfCalls.end()) {
                const auto number = floatingCalls.find(value.defIndex);
                known = resultsOfCalls.emplace(value.defIndex, number != floatingCalls.end() ? std::vector<Varnode>{number->second.storage}
                                                                                             : callResults(function, insn, options)).first;
                if (wideCalls.count(value.defIndex)) known->second.push_back(secondResult);
            }
            return std::find(known->second.begin(), known->second.end(), value.storage) == known->second.end();
        }
        return op == MintOp::kIntrinsic || op == MintOp::kUndefined;
    };
    const auto usableHiddenValue = [&](SsaId id) {
        // The reduction for display adds constants only.
        if (id >= source.values.size()) return id < function.values.size();
        return (source.values[id].uses != 0 ||
            (function.values[id].def != SsaDef::kPhi && !opaqueDefinition(id)));
    };

    TypeRecovery types;
    InterproceduralTypeOptions typeOptions;
    typeOptions.prototypes=options.prototypes;typeOptions.typeLayouts=options.typeLayouts;
    typeOptions.bodies=&bodies;typeOptions.model=options.memoryModel;typeOptions.callers=options.callers;
    const Status typeStatus = recoverInterproceduralTypes(source, &types,
        memoryStatus.ok() ? &memory : nullptr, options.memoryFunctions, typeOptions);
    noteLimit(typeStatus, "Type recovery", "types");
    if (types.interproceduralLimited)
        // Only hints about callee layouts are missing, the statements do not depend on them.
        note(DecompileStatus::kPartial, "Interprocedural type evidence did not finish within its bounds",
             function.entry, "types", DecompileAction::kUseListingOrIr);
    if (!types.conflictingLayouts.empty()) {
        const std::unordered_set<SsaId> conflicted(types.conflictingLayouts.begin(), types.conflictingLayouts.end());
        Address firstObservation = kNoAddress;
        for (const auto& call : types.callEvidence)
            if (conflicted.count(call.base) != 0) firstObservation = std::min(firstObservation, call.site);
        note(DecompileStatus::kPartial, "Conflicting inferred type layouts were suppressed",
             firstObservation == kNoAddress ? function.entry : firstObservation,
             "types", DecompileAction::kReviewType);
    }
    auto kindOf = [&](SsaId id) {
        return id < types.values.size() ? types.values[id].kind : RecoveredTypeKind::kUnknown;
    };
    auto widthOf = [&](SsaId id) {
        return id < function.values.size() ? function.values[id].storage.size : u8(8);
    };

    // A constant that points at printable text in the image is almost always a
    // string literal, and `0x4a1c8` says nothing that `"invalid argument"` does.
    //
    // Done by overriding the printed name rather than by teaching ExprBuilder about
    // the image: the override already exists for parameters, and a constant has no
    // defining instruction to intercept. A constant narrower than an address is a number.
    const u8 addressBytes = memory::pointerWidth(function.arch);
    std::map<SsaId, std::string> texts;
    if (options.strings) {
        for (SsaId id = 0; id < function.values.size(); ++id) {
            const SsaValue& value = function.values[id];
            if (value.def != SsaDef::kConstant) continue;
            if (value.storage.space != Space::kConstant || value.storage.size < addressBytes) continue;
            const std::string literal = options.strings(value.storage.offset);
            if (!literal.empty()) expr.setName(id, texts[id] = literal);
        }
    }

    std::unordered_set<SsaId> parameters;
    UserPrototype userPrototype = options.prototypes ? options.prototypes(function.entry) : UserPrototype{};
    // Without a declaration the callers show a signature for this function. The header is the same one.
    const CallSignature* inferred = !userPrototype.valid() && options.calls != nullptr && options.calls->own ? &*options.calls->own : nullptr;
    UserPrototype header = inferred != nullptr ? inferred->prototype : userPrototype;
    userPrototype.byteOrder=header.byteOrder=function.byteOrder;
    AbiModel functionAbi;
    const Status abiStatus=header.valid() ? buildAbiModel(function.arch,header,&functionAbi,options.typeLayouts) : Status::error(ErrorCode::kNotFound,"no authoritative ABI");
    if (inferred != nullptr && !abiStatus.ok()) { inferred = nullptr; header = {}; }
    carryVfpPieces(function.arch,&functionAbi);
    const bool stackArgumentsOwned=header.valid() && options.recoverStackVariables && stackStatus.ok() && memoryStatus.ok() && options.memoryModel.convention && ownsStackArguments(source,stack,memory);
    std::map<u64,std::string> vfpParameters; // Q register offset -> the parameters it carries
    std::map<std::pair<u64,u8>,std::string> vfpPieces; // S, D or Q register -> the one that fills it
    if (userPrototype.valid() && !abiStatus.ok())
        note(DecompileStatus::kPartial, "Declared calling convention could not be mapped", function.entry,
             "abi", DecompileAction::kReviewPrototype);
    DataTypeManager builtinLayouts(function.arch==Arch::kArm32||function.arch==Arch::kThumb||function.arch==Arch::kX86_32||function.arch==Arch::kRiscV32?4:8);
    const auto declaredLayout=[&](const std::string& type,DataTypeLayout* layout){return options.typeLayouts?options.typeLayouts(localTypeExpression(type),layout):builtinLayouts.resolve(localTypeExpression(type),layout);};
    const auto compositeLayout=[](const DataTypeLayout& layout){return layout.kind==DataTypeKind::kStruct||layout.kind==DataTypeKind::kUnion||layout.kind==DataTypeKind::kArray;};
    DataTypeLayout functionResultLayout;
    const bool functionFloatingResult=userPrototype.valid()&&declaredLayout(userPrototype.returnType,&functionResultLayout).ok()&&functionResultLayout.isFloating;
    // The words the caller left on the stack. The text names the parameter as long as every access to them is known.
    struct StackArgument : StackPart {
        enum class Use : u8 {
            kValue,     // Nobody writes it: every read is an expression of the parameter.
            kVariable,  // This function writes all of it: the parameter is the variable.
            kMemory,    // The body has to find it in memory, so it is written there before the first statement.
        };
        StackArgument(i64 at, u8 bytes, std::string text, std::string own) : StackPart{at, bytes, std::move(text), std::move(own)} {}
        std::string name;  // Of a parameter that is an integer of this width.
        Use use = Use::kValue;
    };
    std::vector<StackArgument> stackArguments;
    std::map<std::pair<u64,u8>,std::string> incomingRegisters;
    std::unordered_map<SsaId,Address> destroyed;
    std::map<SsaId,std::string> editedTypes;
    std::map<std::pair<i64,u8>,LocalVariableEdit> editedStack;
    size_t staleLocalEdits=0;
    if (inferred != nullptr) {
        // Parameters are named after the place they arrive in, unless the user named what is there.
        const u8 word = functionAbi.pointerWidth;
        const i64 firstWord = function.arch == Arch::kX86_32 ? 4 : function.arch != Arch::kX86_64 ? 0 : functionAbi.shadowBytes != 0 ? 40 : 8;
        // AArch64 and ARM name a register by the part that is used.
        const bool arm = function.arch == Arch::kArm32 || function.arch == Arch::kThumb;
        const auto registerPart = [&](const AbiStoragePiece& piece) { return (function.arch == Arch::kAArch64 || arm) && piece.floating ? piece.width : piece.storage.size; };
        std::set<std::string> taken;
        for (SsaId id = 0; id < function.values.size(); ++id) taken.insert(expr.name(id));
        for (size_t i = 0; i < functionAbi.parameters.size(); ++i) {
            const auto& pieces = functionAbi.parameters[i].pieces;
            std::string name = "a";
            for (const auto& piece : pieces) {
                if (piece.storage.valid()) name += "_" + registerName(function.arch, piece.storage.offset + (arm && piece.floating ? piece.registerShift / 8 : 0), registerPart(piece));
                else if (&piece == &pieces.front()) name += "_stack" + std::to_string((piece.stackOffset - firstWord) / word);
            }
            for (const auto& edit : localEdits) {
                const auto found = identities.find(edit.identity);
                if (pieces.size() != 1 || found == identities.end()) continue;
                const LocalVariable& local = found->second;
                const bool same = local.stack ? !pieces[0].storage.valid() && local.stackOffset == pieces[0].stackOffset && local.width <= pieces[0].width :
                                  function.values[local.value].def == SsaDef::kEntry && function.values[local.value].storage == pieces[0].storage;
                if (!same) continue;
                if (!edit.name.empty() && userIdentifier(edit.name) && !taken.count(edit.name)) name = edit.name;
                // The type of a register belongs to its value below. A word on the stack has no value.
                DataTypeLayout layout;
                if (local.stack && !edit.type.empty() && declaredLayout(edit.type, &layout).ok() && layout.size == pieces[0].width &&
                    (layout.kind == DataTypeKind::kEnum || (layout.kind == DataTypeKind::kPrimitive && !layout.isFloating)))
                    header.parameters[i].type = localStorageCType(edit.type);
            }
            while (!taken.insert(name).second) name += "_";
            header.parameters[i].name = name;
        }
    }
    for (size_t i = 0; i < types.parameters.size() && inferred == nullptr; ++i) {
        const SsaId id = types.parameters[i].value;
        parameters.insert(id);
        expr.setName(id, userPrototype.valid() ? "op_undefined() /* outside user prototype */"
                : "a_" + registerName(function.arch, function.values[id].storage.offset,
                                     function.values[id].storage.size));
    }
    // The entry values that are a parameter as a whole, by its position.
    std::map<SsaId, size_t> wholeParameters;
    if (header.valid() && abiStatus.ok()) {
        for (size_t i=0;i<functionAbi.parameters.size();++i) {
            const auto& parameter=header.parameters[i];const auto& abiValue=functionAbi.parameters[i];
            DataTypeLayout parameterLayout;const bool knownLayout=declaredLayout(parameter.type,&parameterLayout).ok();
            const bool semanticFloat=knownLayout&&parameterLayout.isFloating,semanticAggregate=knownLayout&&compositeLayout(parameterLayout);
            const bool integer=knownLayout && parameterLayout.kind==DataTypeKind::kPrimitive && !parameterLayout.isFloating && !abiValue.indirect;
            for(const auto& piece:abiValue.pieces) {
                const std::string word="uint"+std::to_string(piece.width*8)+"_t";
                const bool simple=abiValue.pieces.size()==1 && !abiValue.indirect && !piece.floating && !semanticFloat && !semanticAggregate && abiValue.size<=piece.storage.size && !(knownLayout&&riscvNarrowInteger(function.arch,piece,parameterLayout));
                const bool half=integer && abiValue.pieces.size()>1 && function.byteOrder==ByteOrder::kLittle && (piece.width==4 || piece.width==8);
                const std::string rawComponent=abiValue.indirect ? "op_abi_indirect_copy_address("+parameter.name+")" : semanticFloat&&abiValue.pieces.size()==1 ? "op_abi_fp_bits("+parameter.name+", "+std::to_string(piece.width)+")" : !semanticFloat&&!semanticAggregate&&abiValue.pieces.size()==1 ? parameter.name : half ? "("+word+")"+(piece.valueOffset==0 ? parameter.name : "("+parameter.name+" >> "+std::to_string(piece.valueOffset*8)+")") : std::string(function.byteOrder==ByteOrder::kBig?"op_abi_piece_be(":"op_abi_piece(")+parameter.name+", "+std::to_string(piece.valueOffset)+", "+std::to_string(piece.width)+")";
                const std::string component=knownLayout?abiScalarBits(function.arch,piece,parameterLayout,rawComponent):abiStorageBits(piece,rawComponent);
                if(!piece.storage.valid()) {
                    if(piece.kind!=AbiStorageKind::kStack && piece.kind!=AbiStorageKind::kIndirect)continue;
                    StackArgument argument{piece.stackOffset,piece.width,abiContentBits(piece,component),word};
                    const bool pointer=parameter.type.find('*')!=std::string::npos;
                    if(piece.kind==AbiStorageKind::kIndirect || (piece.width&(piece.width-1)))argument.use=StackArgument::Use::kMemory;
                    else if(integer && abiValue.pieces.size()==1){argument.type=localCType(parameter.type);if(argument.type!="bool")argument.name=parameter.name;}
                    else if(!half)argument.bits="("+word+")"+(pointer ? "(uintptr_t)" : "")+argument.bits;
                    stackArguments.push_back(std::move(argument));
                    continue;
                }
                if(piece.floating && (function.arch==Arch::kArm32||function.arch==Arch::kThumb)) {
                    auto& carried=vfpParameters[piece.storage.offset];
                    if(!carried.empty())carried+=" | ";
                    carried+="((__uint128_t)"+rawComponent+" << "+std::to_string(piece.registerShift)+")";
                    const Varnode part=Varnode::reg(piece.storage.offset+piece.registerShift/8,piece.width);
                    vfpPieces.emplace(std::make_pair(part.offset,part.size),rawComponent);
                    for(SsaId id=0;id<function.values.size();++id)if(function.values[id].def==SsaDef::kEntry && function.values[id].storage==part){parameters.insert(id);expr.setName(id,rawComponent);}
                    continue;
                }
                incomingRegisters[{piece.storage.offset,piece.storage.size}]=simple?parameter.name:component;
                if(piece.nanBoxed || (semanticFloat && piece.width<piece.storage.size))vfpPieces[{piece.storage.offset,piece.width}]=rawComponent;
                for (SsaId id=0;id<function.values.size();++id) {
                    const auto& value=function.values[id];
                    if (value.def==SsaDef::kEntry && value.storage==piece.storage) {
                        parameters.insert(id);
                        if(simple){expr.setName(id,parameter.name);expr.setDeclared(id,localCType(parameter.type));wholeParameters.emplace(id,i);}
                        else if(half && piece.width==piece.storage.size)expr.setKnown(id,component,word);
                        else expr.setName(id,component);
                        if(parameter.type.find('*')!=std::string::npos)expr.setNumericPointer(id);
                    }
                }
            }
        }
        for(const auto& [offset,carried]:vfpParameters) {
            const Varnode whole=Varnode::reg(offset,16);const std::string bits="("+carried+")";
            incomingRegisters[{whole.offset,whole.size}]=bits;
            for(SsaId id=0;id<function.values.size();++id)if(function.values[id].def==SsaDef::kEntry && function.values[id].storage==whole){parameters.insert(id);expr.setName(id,bits);}
        }
        // Where the body reads just one of them, the text does not name the others.
        const auto definition=[&](SsaId id)->const SsaInsn* {
            for(unsigned step=0;step<8 && id<function.values.size() && function.values[id].def==SsaDef::kInsn;++step) {
                const SsaInsn& insn=function.insns[function.values[id].defIndex];
                if(insn.op!=MintOp::kCopy || insn.dest!=id)return insn.dest==id ? &insn : nullptr;
                id=insn.use[0];
            }
            return nullptr;
        };
        const auto number=[&](SsaId id,u64* value){if(id>=function.values.size() || function.values[id].def!=SsaDef::kConstant)return false;*value=function.values[id].storage.offset;return true;};
        if(!vfpPieces.empty())for(const SsaInsn& insn:function.insns) {
            if(insn.dead || (insn.op!=MintOp::kTrunc && insn.op!=MintOp::kVectorExtract) || insn.dest>=function.values.size())continue;
            SsaId from=insn.use[0];u64 shift=0;
            if(insn.op==MintOp::kVectorExtract){if(!number(insn.use[1],&shift))continue;shift*=insn.laneWidth*8u;}
            else if(const SsaInsn* near=definition(from);near!=nullptr && near->op==MintOp::kShrU && number(near->use[1],&shift))from=near->use[0];
            while(from<function.values.size() && function.values[from].def==SsaDef::kInsn && function.insns[function.values[from].defIndex].op==MintOp::kCopy)from=function.insns[function.values[from].defIndex].use[0];
            if(from>=function.values.size() || function.values[from].def!=SsaDef::kEntry || !function.values[from].storage.isRegister())continue;
            const u8 bytes=function.values[insn.dest].storage.size;
            const auto piece=vfpPieces.find({function.values[from].storage.offset+shift/8,bytes});if(piece==vfpPieces.end())continue;
            const std::string type="uint"+std::to_string(bytes*8)+"_t";
            // The bits of a number have that type already.
            expr.setKnown(insn.dest,piece->second.compare(0,15,"op_abi_fp_bits(")==0 ? piece->second : "(("+type+")"+piece->second+")",type);
        }
        // A user may legitimately call a parameter v42, which must not collide
        // with a generated SSA local of the same name.
        for (SsaId id=0;id<function.values.size();++id) {
            if (parameters.count(id) || function.values[id].storage.isConstant()) continue;
            for (const auto& parameter : header.parameters) if (expr.name(id)==parameter.name) {
                std::string name="mint_value_"+std::to_string(id);
                bool collision;
                do { collision=false; for (const auto& p:header.parameters) if (p.name==name) {name+="_";collision=true;} } while (collision);
                expr.setName(id,name);break;
            }
        }
    }
    const auto stackHolders=[&](i64 low,unsigned width) {
        std::vector<size_t> found;
        for(size_t n=0;n<stackArguments.size();++n)if(stackArguments[n].low<low+width && low<stackArguments[n].low+stackArguments[n].width)found.push_back(n);
        return found;
    };
    const bool bigEndian=function.byteOrder==ByteOrder::kBig;
    const auto partsOf=[&](const std::vector<size_t>& held) {std::vector<const StackPart*> parts;for(size_t n:held)parts.push_back(&stackArguments[n]);return parts;};
    const auto stackCovered=[&](const std::vector<size_t>& held,i64 low,unsigned width) {return partsCover(partsOf(held),low,width);};
    const auto stackBits=[&](const std::vector<size_t>& held,i64 low,unsigned width) {return joinedParts(partsOf(held),low,width,bigEndian);};
    // What the calls find on the stack. The memory model only knows it for code that follows its convention.
    std::unordered_map<u32,const MemoryCallEffect*> callEffects;
    if(memoryStatus.ok())for(const auto& effect:memory.calls)callEffects.emplace(effect.instruction,&effect);
    const auto writtenWords=[&](u32 call,i64 low,unsigned width) -> std::vector<MemoryHandedWord> {
        const auto found=callEffects.find(call);
        if(found==callEffects.end())return {};
        std::vector<MemoryHandedWord> words;std::vector<StackPart> parts;
        for(const auto& word:found->second->handed)if(word.offset<low+width && low<word.offset+word.width)words.push_back(word);
        std::vector<const StackPart*> covering;
        for(const auto& word:words)parts.push_back({word.offset,word.width,{},{}});
        for(const auto& part:parts)covering.push_back(&part);
        if(words.empty() || !partsCover(covering,low,width) ||
           std::any_of(words.begin(),words.end(),[&](const auto& word){return word.value()!=kNoValue && (!usableHiddenValue(word.value()) || opaqueDefinition(word.value()));}))return {};
        return words;
    };
    // Where the ways to the call store different values there is no value to show, and the text reads the stack.
    const HandedWords handedWords=[&](u32 call,i64 low,unsigned width) {
        auto words=writtenWords(call,low,width);
        if(std::any_of(words.begin(),words.end(),[](const auto& word){return word.value()==kNoValue;}))words.clear();
        return words;
    };
    if(!stackArgumentsOwned && (!stackStatus.ok() || !options.recoverStackVariables || stack.barriers!=0 || stack.unknownWrites!=0 || stack.escapedStackAddress || stack.unknownStackAccesses!=0))
        for(StackArgument& argument:stackArguments)argument.use=StackArgument::Use::kMemory;
    for(bool changed=!stackArguments.empty();changed;) {
        changed=false;
        for(const StackAccess& access:stack.accesses) {
            const StackSlot& slot=stack.slots[access.slot];
            const auto held=stackHolders(slot.offset,slot.width);
            const SsaInsn& insn=function.insns[access.instruction];
            if(held.empty() || insn.dead)continue;
            using Use=StackArgument::Use;
            const auto& first=stackArguments[held[0]];
            const bool whole=held.size()==1 && first.low==slot.offset && first.width==slot.width && !first.name.empty();
            Use use=access.store ? Use::kVariable : Use::kValue;
            for(size_t n:held)use=std::max(use,stackArguments[n].use);
            if(use==Use::kVariable ? !whole : !stackCovered(held,slot.offset,slot.width))use=Use::kMemory;
            if(!access.store && (insn.dest>=function.values.size() || function.values[insn.dest].storage.size!=slot.width))use=Use::kMemory;
            for(size_t n:held)if(stackArguments[n].use<use){stackArguments[n].use=use;changed=true;}
        }
    }
    // Loads that are an expression of a parameter, and slots that are only another name for one.
    std::vector<bool> argumentAccesses(function.insns.size()),argumentSlots(stack.slots.size());
    for(size_t n=0;n<stack.slots.size() && !stackArguments.empty();++n) {
        const auto held=stackHolders(stack.slots[n].offset,stack.slots[n].width);
        argumentSlots[n]=!held.empty() && std::none_of(held.begin(),held.end(),[&](size_t at){return stackArguments[at].use==StackArgument::Use::kMemory;});
    }
    for(const StackAccess& access:stack.accesses) {
        const SsaInsn& insn=function.insns[access.instruction];
        if(!argumentSlots[access.slot] || insn.dead)continue;
        const StackSlot& slot=stack.slots[access.slot];
        const auto held=stackHolders(slot.offset,slot.width);
        argumentAccesses[access.instruction]=true;
        if(stackArguments[held[0]].use==StackArgument::Use::kVariable){expr.setFieldAccess(insn.use[0],stackArguments[held[0]].name);continue;}
        const auto [bits,type]=stackBits(held,slot.offset,slot.width);
        expr.setKnown(insn.dest,bits,type);
        if(held.size()>1)expr.materialize(insn.dest);
    }

    if(!localEdits.empty()) {
        std::set<std::string> reserved;
        for(SsaId id=0;id<function.values.size();++id)reserved.insert(expr.name(id));
        for(const auto& edit:localEdits) {
            const auto found=identities.find(edit.identity);if(found==identities.end()){++staleLocalEdits;continue;}
            const auto& local=found->second;
            // A prototype remains authoritative for its parameters. Local edits
            // never silently replace declarations or add new function arguments.
            // Without a prototype, a type accepted for an incoming pointer applies to the inferred one.
            const bool parameter=!local.stack && parameters.count(local.value);
            if(parameter && (userPrototype.valid() || (inferred!=nullptr && !wholeParameters.count(local.value))))continue;
            if(!edit.name.empty() && (!userIdentifier(edit.name) || (reserved.count(edit.name) && (!local.stack && expr.name(local.value)!=edit.name))))continue;
            if(local.stack) {editedStack[{local.stackOffset,local.width}]=edit;continue;}
            if(!edit.name.empty()){expr.setName(local.value,edit.name);reserved.insert(edit.name);}
            if(!parameter)expr.materialize(local.value);
            if(!edit.type.empty() && options.typeLayouts) {
                DataTypeLayout layout;
                if(options.typeLayouts(localTypeExpression(edit.type),&layout).ok() && layout.size==local.width &&
                   (layout.kind==DataTypeKind::kPointer || layout.kind==DataTypeKind::kEnum || layout.kind==DataTypeKind::kPrimitive)) {
                    // Float interpretation is never applied to integer/bitwise
                    // operations merely because the user changed a display type.
                    const bool floating=layout.isFloating;
                    if(!floating || kindOf(local.value)==RecoveredTypeKind::kFloat) {
                        editedTypes[local.value]=localStorageCType(edit.type);
                        if(layout.kind==DataTypeKind::kPointer)expr.setNumericPointer(local.value);
                        else if(!floating && editedTypes[local.value]!="uint"+std::to_string(unsigned(local.width)*8)+"_t")
                            expr.setReinterpreted(local.value);
                    }
                }
            }
        }
    }

    // Does the function produce a value? Without a declaration the last writers of the
    // result registers say so.
    const Varnode result = returnRegister(function.arch);
    const bool returnsValue = userPrototype.valid() ? userPrototype.returnType != "void" : !noResult(own.kind);
    const u8 ownFloating = userPrototype.valid() ? u8(0) : std::max(floatingBytes(own.kind), x87Bytes(own.kind));
    const bool ownWide = !userPrototype.valid() && own.kind == ResultKind::kWide;
    // The type of a value in both integer registers.
    const std::string wideType = result.valid() && result.size == 4 ? "uint64_t" : "__uint128_t";

    // Recorded by the builder, which knew the reaching definition without having to
    // search for it. An authoritative nonvoid prototype can establish an identity return
    // of the caller's incoming register; rejecting it would invent a return zero. Without
    // one that register has to be a parameter: on x86-64 `rax` never is.
    // The caller gets only a part of a floating-point register.
    const u8 returnedBytes = !userPrototype.valid() ? floatingBytes(own.kind) : abiStatus.ok() && functionFloatingResult && functionAbi.result.pieces.size() == 1 ? functionAbi.result.pieces[0].width : u8(0);
    const auto returnedNumber = [&](SsaId id) {
        if (returnedBytes == 0 || id >= function.values.size()) return id;
        AbiStoragePiece piece;
        piece.storage = function.values[id].storage;
        piece.width = returnedBytes;
        piece.floating = true;
        piece.nanBoxed = returnedBytes == 4 && (function.arch == Arch::kRiscV64 || function.arch == Arch::kRiscV32);
        return numberSource(function, id, piece, pinned);
    };
    auto returnValueAt = [&](u32 index, bool second = false) {
        // A declaration this target cannot map names no result storage. Reading
        // the default register instead would apply another convention silently.
        if(userPrototype.valid() && !abiStatus.ok()) return kNoValue;
        const Varnode storage=second ? secondResult : !userPrototype.valid() ? own.storage : functionAbi.result.pieces.size()==1 ? functionAbi.result.pieces[0].storage : result;
        SsaId id=kNoValue;
        if(storage!=result){for(const auto& entry:function.abiReturnValues)if(entry.instruction==index && entry.storage==storage){id=entry.value;break;}}
        else for(const auto& entry:function.returnValues)if(entry.first==index){id=entry.second;break;}
        if(id==kNoValue || id>=function.values.size()) return kNoValue;
        const auto& value=function.values[id];
        const bool callers=value.def==SsaDef::kEntry && value.storage==storage;
        if(storage==result && userPrototype.valid() ? value.def==SsaDef::kEntry && !returnsValue : !userPrototype.valid() && callers && !parameters.count(id)) return kNoValue;
        return returnedNumber(id);
    };

    // sscanf and its relatives get addresses where printf gets values.
    const auto scans=[&](const SsaInsn& insn,u32 index) {
        const auto effect=callEffects.find(index);
        if(effect!=callEffects.end() && effect->second->contract)return scansText(effect->second->contract->symbol);
        const SsaId target=insn.use[0];
        return options.names && insn.op==MintOp::kCall && target<function.values.size() && function.values[target].storage.isConstant() &&
               scansText(options.names(function.values[target].storage.offset));
    };
    const auto atHand=[&](u32 block,u32 index,const AbiStoragePiece& piece) {
        if(!piece.storage.valid())return !writtenWords(index,piece.stackOffset-returnAddressBytes(function.arch),piece.width).empty();
        const SsaId id=reaching.at(block,index,piece.storage);
        if(id==kNoValue)return incomingRegisters.count({piece.storage.offset,piece.storage.size})!=0 && reaching.untouched(block,index,piece.storage);
        return usableHiddenValue(id) && !opaqueDefinition(id) && expr.name(id).compare(0,14,"op_undefined()")!=0;
    };
    // The text at an address, also one that is too short for the list of strings.
    const auto textAt=[&](Address address) -> std::string {
        if(const std::string text=options.strings ? options.strings(address) : std::string();!text.empty())return text;
        return options.calls!=nullptr && options.calls->texts ? options.calls->texts(address) : std::string();
    };
    const StoredValues storedValues=[&](u32 index)->std::vector<SsaId> {
        if(const SsaId value=stored(index);value!=kNoValue)return {value};
        const u32 at=memoryStatus.ok() && index<memory.accessByInstruction.size() ? memory.accessByInstruction[index] : kNoValue;
        if(at>=memory.accesses.size() || memory.accesses[at].store || memory.accesses[at].reachingPhi>=memory.phis.size())return {};
        std::vector<SsaId> values;
        for(const u32 store:memory.phis[memory.accesses[at].reachingPhi].stores)values.push_back(function.insns[store].use[1]);
        return values;
    };
    const auto numbersOf=[&](SsaId id){return possibleNumbers(function,id,options.memoryModel.fixedWord,storedValues,8);};
    // Where a place above the stack pointer of a call lies above the one that this function got. Below that is its own frame.
    const auto fromEntry=[&](u32 block,u32 call,i64 low) {
        const SsaId sp=reaching.at(block,call,stackPointer(function.arch,memory::pointerWidth(function.arch)));
        return sp<stack.values.size() && stack.values[sp].exact() ? stack.values[sp].offset+low : i64{-1};
    };
    const OwnWords ownWords=[&](u32 block,u32 call,i64 low,unsigned width) -> std::string {
        low=fromEntry(block,call,low);
        const auto held=low<0 ? std::vector<size_t>{} : stackHolders(low,width);
        if(!stackCovered(held,low,width) || std::any_of(held.begin(),held.end(),[&](size_t n){return stackArguments[n].use==StackArgument::Use::kMemory;}))return {};
        return stackBits(held,low,width).first;
    };
    // Whether this function has written to a place above the stack pointer of a call since that pointer was above the
    // place. Otherwise nothing that lies there is meant for the call.
    const Varnode stackRegister=stackPointer(function.arch,memory::pointerWidth(function.arch));
    const auto changed=abiCallerSavedRegisters(function.arch,function.windowsAbi);
    // What a register that callees keep held on entry. Storing it saves it, and no call gets it.
    const auto savedOnly=[&](SsaId id) {
        id=copySource(function,id,pinned);
        if(id>=function.values.size() || function.values[id].def!=SsaDef::kEntry || !function.values[id].storage.isRegister())return false;
        const Varnode& held=function.values[id].storage;
        return std::none_of(changed.begin(),changed.end(),[&](const Varnode& other){return held.offset<other.offset+other.size && other.offset<held.offset+held.size;});
    };
    const auto writtenFor=[&](u32 block,u32 call,i64 low,unsigned width) {
        const SsaId pointer=reaching.at(block,call,stackRegister);
        if(!memoryStatus.ok() || pointer>=memory.values.size() || memory.values[pointer].kind!=MemoryBaseKind::kEntryStack)return true;
        const i64 bottom=memory.values[pointer].offset,first=bottom+low,last=first+width;
        const auto frame=[&](SsaId id){return id<memory.values.size() && memory.values[id].kind==MemoryBaseKind::kEntryStack;};
        std::vector<std::pair<u32,u32>> pending{{block,call}};std::set<u32> seen;
        while(!pending.empty()) {
            const auto [at,end]=pending.back();pending.pop_back();
            bool above=false;
            for(u32 n=end;!above && n-->function.blocks[at].firstInsn;) {
                const SsaInsn& insn=function.insns[n];
                std::vector<SsaId> moved(insn.clobbers.begin(),insn.clobbers.end());
                // A simplified copy lost its name, not the register that it wrote.
                moved.push_back(insn.dest);
                for(const SsaId id:moved)if(id<function.values.size() && function.values[id].storage==stackRegister) {
                    const SsaId now=insn.dead && insn.op==MintOp::kCopy ? insn.use[0] : id;
                    if(!frame(now))return true;
                    above|=memory.values[now].offset>=last;
                }
                if(above || insn.dead)continue;
                if(insn.op==MintOp::kIntrinsic || isAtomicMemory(insn.op))return true;
                const u32 access=n<memory.accessByInstruction.size() ? memory.accessByInstruction[n] : kNoValue;
                const bool stores=access<memory.accesses.size() && memory.accesses[access].store;
                if(stores && memory.accesses[access].address.kind==MemoryBaseKind::kEntryStack && memory.accesses[access].address.offset<last &&
                   first<memory.accesses[access].address.offset+memory.accesses[access].width) {
                    if(!savedOnly(insn.use[1]))return true;
                    above=memory.accesses[access].address.offset<=first && last<=memory.accesses[access].address.offset+memory.accesses[access].width;
                    continue;
                }
                // Somebody else can fill the place through an address.
                const auto given=[&](SsaId id){return id!=pointer && frame(id) && memory.values[id].offset>=bottom && memory.values[id].offset<last;};
                if((stores && given(insn.use[1])) || std::any_of(insn.callInputs.begin(),insn.callInputs.end(),given))return true;
            }
            if(above)continue;
            if(at==0 && last>0)return true;
            for(const u32 from:function.blocks[at].predecessors)if(seen.insert(from).second)pending.push_back({from,function.blocks[from].firstInsn+function.blocks[from].insnCount});
        }
        return false;
    };
    // The user named it, so the text keeps the name.
    const auto named=[&](SsaId id){id=copySource(function,id,pinned);return id<pinned.size() && pinned[id];};
    // The calls as the text shows them. A literal format also names the arguments behind it. They take the place of
    // what the registers suggest when each of them is at hand.
    ShownCalls shownCalls;
    for(const SsaBlock& block:function.blocks)for(u32 index=block.firstInsn;index<block.firstInsn+block.insnCount;++index) {
        const SsaInsn& insn=function.insns[index];
        if(insn.dead || (insn.op!=MintOp::kCall && insn.op!=MintOp::kCallInd))continue;
        ShownCall& shown=shownCalls.emplace(index,shownCall(function,insn,options)).first->second;
        const size_t count=shown.found!=nullptr ? shown.found->named : 0;
        AbiModel model;
        if(!(shown.prototype.variadic || (shown.found!=nullptr && shown.found->list)) || count==0 || count>shown.prototype.parameters.size() || !buildAbiModel(function.arch,shown.prototype,&model,options.typeLayouts).ok())continue;
        carryVfpPieces(function.arch,&model);
        const auto& pieces=model.parameters[count-1].pieces;
        if(pieces.size()!=1)continue;
        // The values that are all of an argument, and the numbers that they can be. No number stands for an unknown one.
        const auto passed=[&](const AbiStoragePiece& piece) {
            if(piece.storage.valid())return std::vector<SsaId>{reaching.at(block.id,index,piece.storage)};
            const auto words=writtenWords(index,piece.stackOffset-returnAddressBytes(function.arch),piece.width);
            return words.size()==1 && words[0].width==piece.width ? words[0].values : std::vector<SsaId>{};
        };
        const auto numbersIn=[&](const std::vector<SsaId>& values) {
            std::set<u64> numbers;
            for(const SsaId value:values) {
                const auto some=numbersOf(value);
                if(some.empty())return some;
                numbers.insert(some.begin(),some.end());
            }
            return numbers;
        };
        const bool library=shown.found->source==CallSignature::Source::kContract;
        const auto formatValues=passed(pieces[0]);
        const auto formats=numbersIn(formatValues);
        // One of several formats is as good as a single one when they all ask for the same.
        std::optional<FormatArguments> asked;
        std::string literal;
        for(const u64 address:formats) {
            literal=textAt(address);
            const auto next=formatArguments(literal,model.pointerWidth,function.windowsAbi,scans(insn,index));
            if(address==*formats.begin())asked=next;
            else if(asked && !(next && *next==*asked))asked.reset();
        }
        const bool single=formats.size()==1 && !literal.empty() && std::none_of(formatValues.begin(),formatValues.end(),named);
        if(library && single)shown.texts[count-1]=literal;
        UserPrototype whole=shown.prototype;whole.parameters.resize(count);whole.variadic=true;
        whole.unnamedOnStack=options.calls!=nullptr && options.calls->layout.unnamedOnStack;
        // Only the library says that a text without a conversion is a format, too.
        if(!asked || (asked->parameters.empty() && !library)) {
            if(function.arch!=Arch::kX86_32 && !whole.unnamedOnStack)continue;
            whole.parameters.push_back({model.pointerWidth==4 ? "uint32_t" : "uint64_t",{},false,true});
            if(!buildAbiModel(function.arch,whole,&model,options.typeLayouts).ok() || model.parameters[count].pieces.size()!=1)continue;
            const auto& next=model.parameters[count].pieces[0];
            shown.exact=!next.storage.valid() && !writtenFor(block.id,index,next.stackOffset-returnAddressBytes(function.arch),next.width);
            continue;
        }
        whole.parameters.insert(whole.parameters.end(),asked->parameters.begin(),asked->parameters.end());
        if(!buildAbiModel(function.arch,whole,&model,options.typeLayouts).ok())continue;
        carryVfpPieces(function.arch,&model);
        bool known=true;
        for(size_t n=count;known && n<model.parameters.size();++n)for(const auto& piece:model.parameters[n].pieces)known&=atHand(block.id,index,piece);
        if(!known)continue;
        shown.prototype=std::move(whole);shown.exact=true;
        if(single)shown.texts[count-1]=literal;
        for(size_t n:asked->texts)if(const auto& all=model.parameters[count+n].pieces;all.size()==1) {
            const auto values=passed(all[0]);const auto address=numbersIn(values);
            if(address.size()!=1 || std::any_of(values.begin(),values.end(),named))continue;
            if(const std::string text=textAt(*address.begin());!text.empty())shown.texts[count+n]=text;
        }
    }

    std::vector<bool> usedSlots(stack.slots.size());  // The text loads or stores them.
    bool needsStack = std::any_of(stackArguments.begin(),stackArguments.end(),[](const auto& argument){return argument.use==StackArgument::Use::kMemory;});
    CallInputs numbersBeside;
    // Count what the text will read. Bookkeeping that only the machine code needs has no use.
    {
        UseRoots roots;
        for (const ReadValue& entry : callContractInputs(&function, reaching, options, pinned, handedWords, ownWords, shownCalls, &numbersBeside))
            if (usableHiddenValue(entry.value) && !opaqueDefinition(entry.value)) readElsewhere.push_back(entry);
        for (const auto& [call, id] : numbersBeside) expr.materialize(id);
        for (SsaId id : needed) readElsewhere.push_back({id});
        for (size_t n = returnedCount; n < readElsewhere.size(); ++n) roots.values.push_back(readElsewhere[n].value);
        const bool oneResult = userPrototype.valid() && abiStatus.ok() && functionAbi.result.pieces.size() <= 1 && !functionAbi.result.indirect && !compositeLayout(functionResultLayout);
        if (oneResult) {
            for (u32 index = 0; returnsValue && index < function.insns.size(); ++index)
                if (function.insns[index].op == MintOp::kReturn) roots.values.push_back(returnValueAt(index));
        } else {
            if (userPrototype.valid() || (returnsValue && ownFloating == 0)) for (const auto& entry : function.returnValues) roots.values.push_back(entry.second);
            // Without a prototype any of these may be the result, so what computes them stays visible.
            // A number that the function left in its register for itself is none.
            const bool numbers = own.evidence.floating != 0 || own.evidence.floatingMoved != 0 || own.evidence.floatingCounted ||
                                 !floatingResultRegister(argumentStorageOf(function, options)).valid();
            for (const auto& entry : function.abiReturnValues) {
                const SsaId id = copySource(function, entry.value, pinned);
                const bool computed = function.values[id].def == SsaDef::kInsn && !opaqueDefinition(id);
                if (!userPrototype.valid() && entry.storage == secondResult) {
                    // The second integer register is one only where the code says so, and scratch data is not worth a line.
                    if (ownWide) roots.values.push_back(entry.value);
                    if (ownWide || !computed || (own.kind != ResultKind::kInteger && own.kind != ResultKind::kUnknown)) continue;
                }
                if (!userPrototype.valid() && entry.storage == x86::x87Top() && (function.arch == Arch::kX86_32 || function.arch == Arch::kX86_64)) {
                    // Whatever lies there at a return is the result, and nothing else is a value.
                    if (own.storage == entry.storage) roots.values.push_back(entry.value);
                    continue;
                }
                if (!userPrototype.valid() && ownFloating != 0 && entry.storage == own.storage) {
                    roots.values.push_back(returnedNumber(entry.value));
                    continue;
                }
                if (!userPrototype.valid() && entry.storage != result && ownFloating == 0 && !numbers) continue;
                roots.values.push_back(entry.value);
                if (!userPrototype.valid() && function.values[id].def == SsaDef::kInsn && function.values[id].storage != result && !expr.isKnown(id)) expr.materialize(id);
            }
        }
        roots.ignored.resize(function.insns.size());
        roots.keptLoads.resize(function.insns.size());
        roots.namedAddress.resize(function.insns.size());
        const Varnode link = returnAddressRegister(function.arch);
        const auto entryLink = [&](SsaId id) {
            return id < function.values.size() && link.valid() && function.values[id].def == SsaDef::kEntry && function.values[id].storage == link;
        };
        const auto slotOf = [&](u32 index) -> const StackSlot* {
            if (index >= stack.accessByInstruction.size() || stack.accessByInstruction[index] >= stack.accesses.size()) return nullptr;
            return &stack.slots[stack.accesses[stack.accessByInstruction[index]].slot];
        };
        // The slot holds the caller's return address: it was there on entry, or only that is stored in it.
        const auto holdsReturnAddress = [&](const StackSlot& slot) {
            bool stored = false;
            for (const StackAccess& access : stack.accesses) {
                const StackSlot& other = stack.slots[access.slot];
                if (!access.store || other.offset >= slot.offset + slot.width || slot.offset >= other.offset + other.width) continue;
                if (other.offset != slot.offset || other.width != slot.width || !entryLink(copySource(function, function.insns[access.instruction].use[1], pinned))) return false;
                stored = true;
            }
            return stored || (!link.valid() && slot.offset == 0);
        };
        // The target of a call that already carries the name of the import.
        const auto importPointer = [&](const SsaInsn& insn) {
            const SsaId address = copySource(function, insn.use[0], pinned);
            return options.memoryModel.importSlot && address < function.values.size() && function.values[address].def == SsaDef::kConstant &&
                   options.memoryModel.importSlot(function.values[address].storage.offset);
        };
        for (u32 index = 0; index < function.insns.size(); ++index) {
            const SsaInsn& insn = function.insns[index];
            const StackSlot* slot = slotOf(index);
            roots.namedAddress[index] = argumentAccesses[index] || (slot && !slot->overlaps && (slot->width <= 8 || slot->promoted));
            if ((insn.op == MintOp::kLoad || insn.op == MintOp::kVectorLoad) && insn.dest < source.values.size())
                roots.keptLoads[index] = !insn.dead && source.values[insn.dest].uses != 0 && !slot && !importPointer(insn);
            if (insn.op == MintOp::kCondBranch) roots.ignored[index] = decidesNothing(function, function.blocks[insn.block], insn);
            if (insn.op != MintOp::kReturn) continue;
            const SsaId target = copySource(function, insn.use[0], pinned);
            const bool loaded = target < function.values.size() && function.values[target].def == SsaDef::kInsn &&
                                function.insns[function.values[target].defIndex].op == MintOp::kLoad;
            const StackSlot* saved = loaded ? slotOf(function.values[target].defIndex) : nullptr;
            roots.ignored[index] = entryLink(target) || (saved && holdsReturnAddress(*saved));
        }
        countUses(&function, pinned, roots);
        expr.limitDepth();
        std::set<u64> places;
        for (const SsaValue& value : function.values)
            if (value.def == SsaDef::kConstant && value.uses != 0 && value.storage.size >= addressBytes) places.insert(value.storage.offset);
        for (const SsaInsn& insn : function.insns)  // A long text is read in several parts.
            if (insn.op == MintOp::kLoad || insn.op == MintOp::kVectorLoad)
                if (const SsaId from = copySource(function, insn.use[0], pinned); from < function.values.size() && function.values[from].def == SsaDef::kConstant)
                    places.erase(function.values[from].storage.offset);
        for (const auto& [id, literal] : texts) {
            const u64 start = function.values[id].storage.offset;
            const auto next = places.upper_bound(start);
            const bool inside = next != places.end() && *next < start + 2 * charactersOf(literal);
            // Texts of one letter that stand in a row read like one of 16-bit characters. Then the others are used here, too.
            if (literal[0] == 'u' && (places.count(start + 2) != 0 || places.count(start - 2) != 0 ||
                                      (inside && options.strings(*next).compare(0, 1, "u") != 0))) expr.clearName(id);
            else if (literal.back() != '"' && function.values[id].uses != 0)
                note(DecompileStatus::kPartial, "A text is longer than what is shown", function.entry, "ir", DecompileAction::kInspectListing);
        }
        for (const StackAccess& access : stack.accesses) {
            const SsaInsn& insn = function.insns[access.instruction];
            if (!argumentSlots[access.slot] && (access.store || (insn.dest < function.values.size() && function.values[insn.dest].uses != 0))) usedSlots[access.slot] = true;
        }
        for (size_t n = 0; n < stack.slots.size(); ++n) needsStack |= usedSlots[n] && !stack.slots[n].overlaps && !stack.slots[n].promoted;
        if (needsStack && stack.entryStackValue != kNoValue) ++function.values[stack.entryStackValue].uses;
    }

    out << "/* Mint pseudo-C; irreducible edges remain explicit labels. */\n";
    if (options.includeComments) {
        if(userPrototype.valid()) {
            if(abiStatus.ok())out<<"/* Authoritative ABI: "<<functionAbi.convention<<"; stack extent "<<functionAbi.stackBytes<<"; hidden return pieces "<<functionAbi.hiddenResult.size()<<". Composite/FP storage conversions remain explicit op_abi helpers. */\n";
            else out<<"/* Authoritative ABI cannot be mapped: "<<abiStatus.message()<<". Storage kept explicit, no positional register guess. */\n";
        }
        if(inferred!=nullptr ? inferred->more : !userPrototype.valid() && options.calls!=nullptr && options.calls->unknown)
            out<<"/* This function can have more parameters than are shown. */\n";
        if(staleLocalEdits)out<<"/* "<<staleLocalEdits<<" saved local edits do not match the current analysis; retained in project, not applied. */\n";
        if(memoryStatus.ok())out<<"/* General memory: "<<memorySummary(memory)<<" */\n";
        else out<<"/* General memory evidence unavailable; explicit loads/stores retained. */\n";
        if(const auto contracts=memoryStatus.ok()?contractSummary(memory):std::string{};!contracts.empty())out<<"/* Library memory contracts: "<<contracts<<" */\n";
        if(options.calls!=nullptr) {
            std::map<CallSignature::Source,size_t> sources;bool mixed=false;
            for(const SsaInsn& insn:function.insns) {
                if(insn.dead || (insn.op!=MintOp::kCall && insn.op!=MintOp::kCallInd))continue;
                const auto found=options.calls->calls.find(insn.address);if(found==options.calls->calls.end())continue;
                ++sources[found->second.source];
                const auto& parameters=found->second.prototype.parameters;
                const auto floating=std::count_if(parameters.begin(),parameters.end(),[](const auto& parameter){return parameter.type=="float" || parameter.type=="double";});
                mixed|=floating!=0 && floating!=static_cast<std::ptrdiff_t>(parameters.size());
            }
            if(!sources.empty())
                out<<"/* Inferred call signatures: "<<sources[CallSignature::Source::kCallee]<<" from the code of the callee, "
                   <<sources[CallSignature::Source::kContract]<<" from library contracts, "
                   <<(sources[CallSignature::Source::kStack]!=0 ? std::to_string(sources[CallSignature::Source::kStack])+" from the bytes that the callee takes off the stack, " : "")
                   <<sources[CallSignature::Source::kSite]+sources[CallSignature::Source::kDeclared]<<" from what is written for the call. Types are only the storage"
                   <<(mixed ? "; the order of integer and floating-point arguments is not known" : "")<<". */\n";
        }
        if(!types.callEvidence.empty()||!types.conflictingLayouts.empty()||types.interproceduralLimited) {
            const auto count=[&](TypeCallEvidence::Kind kind){return std::count_if(types.callEvidence.begin(),types.callEvidence.end(),[&](const auto& item){return item.kind==kind;});};
            out<<"/* Interprocedural type evidence: "<<count(TypeCallEvidence::Kind::kArgument)<<" bound argument observations, "
               <<count(TypeCallEvidence::Kind::kResult)<<" returned objects, "<<count(TypeCallEvidence::Kind::kCaller)<<" arguments at call sites of this function; "
               <<types.conflictingLayouts.size()<<" conflicting layouts suppressed"
               <<(types.interproceduralLimited?"; bounded analysis incomplete":"")<<". Layouts are hypotheses. */\n";
        }
        out << "/* loops: " << structure.loops << ", switch-like blocks: "
            << structure.switches << " */\n";
        if (!stackStatus.ok()) {
            out << "/* Stack analysis unavailable: " << stackStatus.message() << "; raw addresses retained. */\n";
        } else if (options.recoverStackVariables) {
            out << "/* stack slots: " << stack.slots.size()
                << "; exact store/load dependencies: " << stack.storeLoadDependencies
                << "; alias/call barriers: " << stack.barriers + stack.unknownWrites
                << "; unresolved stack accesses: " << stack.unknownStackAccesses << " */\n";
        }
        if (exceptionEdges != 0) {
            // A low-level exception edge is not a branch: it is kept, marked on
            // both ends below, and never turned into an unproven try/catch.
            out << "/* Exception flow: " << exceptionEdges
                << " landing-pad edge(s) from validated LSDA call sites. Entry points are"
                   " marked; the target is reached by the unwinder, not by a branch, and"
                   " no try/catch nesting is claimed. */\n";
        }
        if (!function.exceptionDiagnostic.empty()) {
            std::string reason = function.exceptionDiagnostic;
            for (char& ch : reason) if (ch == '\r' || ch == '\n') ch = ' ';
            out << "/* Exception support boundary: " << reason
                << ". The protected calls stay visible, their dispatch is unproven. */\n";
        } else if (function.exceptionSupport == ExceptionSupport::kAbsent) {
            out << "/* No LSDA for this body: no exception edge claimed; that does not prove it cannot throw. */\n";
        }
    }

    const std::string returnType =
        userPrototype.valid() ? localCType(userPrototype.returnType) : !returnsValue ? "void" : ownWide ? wideType : ownFloating != 0 ? (ownFloating == 16 ? "__uint128_t" : numberType(ownFloating)) :
                                typeName(RecoveredTypeKind::kUnknown, result.valid() ? result.size : u8(8));
    // What the caller had in the result register is no parameter when nothing but the return names it.
    if (!header.valid() && (!returnsValue || ownFloating != 0))
        types.parameters.erase(std::remove_if(types.parameters.begin(), types.parameters.end(), [&](const auto& parameter) {
            const SsaValue& value = function.values[parameter.value];
            return value.storage == result && value.uses == 0;
        }), types.parameters.end());
    out << returnType << " "
        << (function.name.empty() ? "sub_" + std::to_string(function.entry)
                                  : identifier(function.name))
        << "(";
    if (header.valid()) {
        std::vector<SsaId> held(header.parameters.size(), kNoValue);
        if (inferred != nullptr) for (const auto& [id, position] : wholeParameters) held[position] = id;
        if (header.parameters.empty() && !header.variadic) out << "void";
        for (size_t i=0;i<header.parameters.size();++i) {
            if (i) out << ", ";
            std::string type = localCType(header.parameters[i].type);
            if (const SsaId id = held[i]; id != kNoValue) {
                // What the code does with the whole register says more than its width.
                const auto accepted = editedTypes.find(id);
                if (accepted != editedTypes.end()) type = accepted->second;
                else {
                    type = typeName(kindOf(id) == RecoveredTypeKind::kFloat ? RecoveredTypeKind::kUnknown : kindOf(id), widthOf(id));
                    expr.setDeclared(id, type);
                }
            }
            out << type << " " << header.parameters[i].name;
        }
        if(header.variadic)out<<(header.parameters.empty() ? "..." : ", ...");
    } else if (types.parameters.empty()) {
        out << "void";
    } else {
        for (size_t i = 0; i < types.parameters.size(); ++i) {
            const SsaId id = types.parameters[i].value;
            if (i != 0) out << ", ";
            const auto accepted = editedTypes.find(id);
            const std::string type = accepted == editedTypes.end() ? typeName(kindOf(id), widthOf(id)) : accepted->second;
            if (accepted == editedTypes.end()) expr.setDeclared(id, type);
            out << type << " " << expr.name(id);
        }
    }
    out << ") {\n";

    // Enum-shaped values: a discriminant compared against a set of constants.
    //
    // A value tested against several literals has a known domain, and that domain is
    // the useful half of "this is an enum". The other half — member names — cannot
    // be invented: nothing in a stripped binary says a 2 is called ARCHIVE.
    //
    // What can be offered is a candidate pairing, and only when the layout justifies
    // it: if the function also references exactly as many string literals, and those
    // literals sit in memory in ascending order, a compiler laying out one string per
    // case is by far the likeliest explanation. It is printed as a guess, in that
    // order, and never as fact — pairing them properly needs to follow which string
    // each case actually reaches, which is control flow this pass does not walk.
    {
        std::map<SsaId, std::set<u64>> domains;
        for (const SsaInsn& insn : function.insns) {
            if ((insn.op != MintOp::kEqual && insn.op != MintOp::kNotEqual) || insn.dest >= function.values.size() || function.values[insn.dest].uses == 0) continue;
            SsaId value = copySource(function, insn.use[0], pinned);
            SsaId literal = copySource(function, insn.use[1], pinned);
            if (value >= function.values.size() || literal >= function.values.size()) {
                continue;
            }
            if (function.values[value].storage.space == Space::kConstant) {
                std::swap(value, literal);
            }
            if (function.values[literal].storage.space != Space::kConstant) continue;
            if (function.values[value].storage.space == Space::kConstant) continue;
            domains[value].insert(function.values[literal].storage.offset);
        }

        // Strings the function mentions, in address order — the candidate names.
        std::set<Address> literals;
        if (options.strings) {
            for (SsaId id = 0; id < function.values.size(); ++id) {
                const SsaValue& value = function.values[id];
                if (value.def != SsaDef::kConstant || value.uses == 0) continue;
                if (value.storage.space != Space::kConstant || value.storage.size < addressBytes) continue;
                if (!options.strings(value.storage.offset).empty()) {
                    literals.insert(value.storage.offset);
                }
            }
        }

        // The offset-table form, which is what compilers actually emit for a
        // switch that returns one of several strings: a 4-byte load from a constant
        // base, then that base added back to the loaded value. The table's own
        // contents say where it ends, so no bound needs recovering from the compare.
        if (options.offsetTable) {
            // A table base does not arrive as a constant varnode. On AArch64 it is
            // built by adrp+add into a register, so in SSA it is a value whose
            // defining chain is constant — which the plain space check missed, and
            // which is why this found nothing at first. Two levels of folding is
            // enough for every address-materialising sequence the lifters emit.
            const std::function<u64(SsaId, unsigned)> constantOf =
                [&](SsaId id, unsigned depth) -> u64 {
                    if (id == kNoValue || id >= function.values.size()) return 0;
                    const SsaValue& value = function.values[id];
                    if (value.storage.space == Space::kConstant) return value.storage.offset;
                    if (depth == 0) return 0;
                    if (value.def != SsaDef::kInsn ||
                        value.defIndex >= function.insns.size()) {
                        return 0;
                    }
                    const SsaInsn& def = function.insns[value.defIndex];
                    if (def.op == MintOp::kCopy || def.op == MintOp::kZeroExt ||
                        def.op == MintOp::kSignExt) {
                        return constantOf(def.use[0], depth - 1);
                    }
                    if (def.op == MintOp::kAdd) {
                        const u64 left = constantOf(def.use[0], depth - 1);
                        const u64 right = constantOf(def.use[1], depth - 1);
                        return (left != 0 && right != 0) ? left + right : 0;
                    }
                    return 0;
                };

            std::set<Address> bases;
            for (const SsaInsn& insn : function.insns) {
                if (insn.op != MintOp::kLoad) continue;
                const SsaId address = insn.use[0];
                if (address == kNoValue || address >= function.values.size()) continue;
                if (insn.dest == kNoValue || insn.dest >= function.values.size()) continue;
                if (function.values[insn.dest].storage.size != 4) continue;
                const SsaValue& value = function.values[address];
                if (value.def != SsaDef::kInsn || value.defIndex >= function.insns.size()) {
                    continue;
                }
                const SsaInsn& compute = function.insns[value.defIndex];
                if (compute.op != MintOp::kAdd) continue;
                for (unsigned slot = 0; slot < 2; ++slot) {
                    const u64 folded = constantOf(compute.use[slot], 3);
                    if (folded != 0) bases.insert(folded);
                }
            }
            for (const Address base : bases) {
                const std::string table = options.offsetTable(base);
                if (table.empty()) continue;
                out << "    /* string table at 0x" << std::hex << base << std::dec
                    << ", indexed by a discriminant:\n" << table
                    << "     * extent is inferred from the contents, so the last"
                       " entry or two may be\n"
                       "     * past the end — the real bound is in the range check"
                       " above.\n     */\n";
            }
        }

        for (const auto& entry : domains) {
            if (entry.second.size() < 2) continue;
            out << "    /* " << expr.describe(entry.first) << " is tested against {";
            bool first = true;
            for (const u64 member : entry.second) {
                if (!first) out << ", ";
                out << member;
                first = false;
            }
            out << "} */\n";

            if (literals.size() != entry.second.size()) continue;
            out << "    /* possibly an enum — as many string literals as cases,"
                   " paired by address order:";
            auto member = entry.second.begin();
            for (const Address at : literals) {
                out << "\n     *   " << *member << " -> " << insideComment(options.strings(at));
                ++member;
            }
            out << "\n     */\n";
        }
    }

    // Pattern-derived heap layouts are comments until a declared type proves
    // the field binding. Exact stack bindings below have independent evidence.
    // Overlapping widths deliberately keep raw memory expressions: independent
    // locals for overlapping bytes would silently break aliasing.
    std::set<std::string> localNames;
    for (SsaId id = 0; id < function.values.size(); ++id) localNames.insert(expr.name(id));
    for (const auto& parameter : header.parameters) localNames.insert(parameter.name);
    for (StackSlot& slot : stack.slots) {
        const auto edited=editedStack.find({slot.offset,slot.width});
        if(edited!=editedStack.end() && !edited->second.name.empty())slot.name=edited->second.name;
        while (localNames.count(slot.name)) slot.name += "_";
        localNames.insert(slot.name);
    }
    for (const StackAccess& access : stack.accesses) {
        const StackSlot& slot = stack.slots[access.slot];
        const SsaId address = function.insns[access.instruction].use[0];
        if (slot.overlaps || argumentSlots[access.slot]) continue;
        // Nothing proves 16-byte alignment for a memory-backed slot, and C has no type for ten bytes.
        if (slot.width > 8 && !slot.promoted) continue;
        expr.setFieldAccess(address,slot.promoted ? slot.name : "*"+slot.name);
    }

    // Bind declared integer fields only to an exact original parameter SSA
    // value or a local that the user typed, or their plain copies (plus one
    // constant add). A phi/derived pointer is not assumed
    // to preserve that authoritative pointee type. One address SSA value may
    // have many accesses: all their widths must agree before ExprBuilder gets
    // a global binding. Loads remain materialized in their original order.
    struct Pointee { std::string name; DataTypeLayout layout; };
    std::map<SsaId, Pointee> pointees;
    if (options.typeLayouts && (userPrototype.valid() || !editedTypes.empty())) {
        // The structure behind "Name*", when its fields can be used by name.
        const auto structure = [&](std::string name, u64 width, Pointee* found) {
            if (name.compare(0, 6, "const ") == 0) name.erase(0, 6);
            name.erase(std::remove_if(name.begin(), name.end(), [](char c) { return c == ' ' || c == '\t'; }), name.end());
            if (name.empty() || name.back() != '*') return false;
            name.pop_back();
            DataTypeLayout pointer;
            if (!DataTypeManager::validName(name) || !userIdentifier(name) || !options.typeLayouts(name, &found->layout).ok() ||
                found->layout.kind != DataTypeKind::kStruct || found->layout.packed || !options.typeLayouts(name + "*", &pointer).ok() ||
                pointer.kind != DataTypeKind::kPointer || pointer.size != width) return false;
            found->name = std::move(name); return true;
        };
        for (const auto& edited : editedTypes) {
            Pointee pointee;
            if (structure(edited.second, function.values[edited.first].storage.size, &pointee)) pointees.emplace(edited.first, std::move(pointee));
        }
        for (size_t i = 0; userPrototype.valid() && i < userPrototype.parameters.size() && abiStatus.ok() && i<functionAbi.parameters.size(); ++i) {
            if(functionAbi.parameters[i].pieces.size()!=1 || !functionAbi.parameters[i].pieces[0].storage.valid() || functionAbi.parameters[i].pieces[0].floating)continue;
            const auto parameterRegister=functionAbi.parameters[i].pieces[0].storage;
            Pointee declared;
            if (!structure(userPrototype.parameters[i].type, parameterRegister.size, &declared)) continue;
            for (SsaId id = 0; id < function.values.size(); ++id) {
                const auto& value = function.values[id];
                if (value.def == SsaDef::kEntry && value.storage == parameterRegister) pointees.emplace(id, declared);
            }
        }
        std::map<SsaId, std::set<u8>> accessWidths;
        for (const auto& insn : function.insns) {
            if (insn.op != MintOp::kLoad && insn.op != MintOp::kStore) continue;
            const SsaId address = insn.use[0];
            const SsaId value = insn.op == MintOp::kLoad ? insn.dest : insn.use[1];
            if (address >= function.values.size() || value >= function.values.size()) continue;
            accessWidths[address].insert(function.values[value].storage.size);
        }
        static const std::set<std::string> integerTypes = {"u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "char", "bool"};
        for (const auto& access : accessWidths) {
            const SsaId address = access.first;
            if (access.second.size() != 1 || !expr.fieldAccess(address).empty() ||
                (address < stack.values.size() && stack.values[address].mayBeStack)) continue;
            // A plain copy is the same pointer, so the field is read through the typed original.
            const auto original = [&](SsaId id) { return pointees.count(id) ? id : copySource(function, id, pinned); };
            SsaId base = original(address); u64 offset = 0;
            auto pointee = pointees.find(base);
            if (pointee == pointees.end()) {
                const auto& addressValue = function.values[address];
                if (addressValue.def != SsaDef::kInsn || addressValue.defIndex >= function.insns.size()) continue;
                const auto& add = function.insns[addressValue.defIndex];
                if (add.op != MintOp::kAdd) continue;
                for (unsigned side = 0; side < 2; ++side) {
                    const auto candidate = pointees.find(original(add.use[side]));
                    const SsaId constant = add.use[1 - side];
                    if (candidate == pointees.end() || constant >= function.values.size() ||
                        !function.values[constant].storage.isConstant()) continue;
                    pointee = candidate; base = candidate->first; offset = function.values[constant].storage.offset; break;
                }
                if (pointee == pointees.end() || addressValue.storage.size != function.values[base].storage.size) continue;
            }
            for (const auto& field : pointee->second.layout.fields) {
                if (field.offset != offset || field.size != *access.second.begin() || !userIdentifier(field.name)) continue;
                DataTypeLayout fieldLayout;
                if (!options.typeLayouts(field.type, &fieldLayout).ok() || fieldLayout.size != field.size ||
                    !(fieldLayout.kind == DataTypeKind::kEnum ||
                      (fieldLayout.kind == DataTypeKind::kPrimitive && integerTypes.count(field.type)))) continue;
                expr.setFieldAccess(address, "((" + pointee->second.name + "*)(uintptr_t)" + expr.name(base) + ")->" + field.name);
                break;
            }
        }
    }

    // The recovered layouts, as a comment ahead of the body.
    //
    // A comment and not a struct type with p->field accesses in the code: the field
    // expression would have to be re-materialised at each use, and a load is not
    // pure — an intervening store to the same object makes the second rendering a
    // different value than the first. Getting that wrong changes what the C says
    // the program does, silently. Stated as a layout, it is a hypothesis the reader
    // applies; woven into the expressions, it would be an assertion.
    // The text shows a word that cannot change as its value, so no local holds this pointer.
    const auto fixedAddress = [&](SsaId id) {
        id = copySource(function, id, pinned);
        return id < function.values.size() && function.values[id].def == SsaDef::kConstant;
    };
    std::map<SsaId, std::string> holders;  // Pointer value -> identity of the local that holds it.
    if (report && options.typeLayouts && (!types.structs.empty() || !types.conflictingLayouts.empty()))
        for (const auto& candidate : localVariables(source)) if (!candidate.stack) holders.emplace(candidate.value, candidate.identity);
    const auto suggest = [&](SsaId base, const std::vector<RecoveredField>& fields, bool conflict, u64 size = 0) {
        const auto holder = holders.find(base);
        if (holder == holders.end() || report->layouts.size() >= 256 || pointees.count(base) || fixedAddress(base)) return;
        std::ostringstream name; name << "Layout_" << std::hex << function.entry << '_' << std::dec << report->layouts.size() + 1;
        report->layouts.push_back(suggestLayout(fields, conflict, function.values[base].storage.size, size));
        report->layouts.back().identity = holder->second; report->layouts.back().pointer = expr.name(base); report->layouts.back().name = name.str();
    };
    for (const SsaId base : types.conflictingLayouts) if (base < function.values.size()) suggest(base, {}, true);
    for (const RecoveredStruct& layout : types.structs) {
        if (layout.fields.size() < 2 || pointees.count(layout.base) || editedTypes.count(layout.base)) continue;
        if (layout.base < stack.values.size() && stack.values[layout.base].mayBeStack) continue;
        const bool contradicted = std::binary_search(types.conflictingLayouts.begin(), types.conflictingLayouts.end(), layout.base);
        if (!contradicted) suggest(layout.base, layout.fields, false, layout.size);
        if (fixedAddress(layout.base)) continue;
        out << "    /* layout via " << expr.describe(layout.base);
        if (layout.size) out << ", " << layout.size << " bytes allocated";
        if (contradicted) out << ", in this function only";
        out << ":";
        if (layout.fields.front().offset < 0) out << "\n     *   the pointer lies inside the object";
        for (const RecoveredField& field : layout.fields) {
            out << "\n     *   " << (field.offset < 0 ? '-' : '+') << hexText(static_cast<u64>(field.offset < 0 ? -field.offset : field.offset)) << "  "
                << typeName(field.type.kind, field.width == 0 ? u8(8) : field.width)
                << "  " << fieldName(field.offset);
            if(!field.origins.empty()) {
                out<<"  [from ";size_t count=0;
                for(const auto& origin:field.origins) {
                    if(count++)out<<", ";
                    out<<"0x"<<std::hex<<origin.function<<"@0x"<<origin.instruction<<std::dec;
                    if(count==4&&field.origins.size()>count){out<<", ...";break;}
                }
                out<<"]";
            }
        }
        out << "\n     */\n";
    }

    // Locals: everything that gets a statement, every phi result, and every incoming
    // value that is not a parameter — the last of those are reads of caller state the
    // convention does not define, so they are declared and left uninitialised on
    // purpose rather than quietly turned into zero.
    for (SsaId id = 0; id < function.values.size(); ++id) {
        const SsaValue& value = function.values[id];
        if (parameters.count(id) != 0) continue;
        const bool wanted = (value.def == SsaDef::kEntry && value.uses != 0) ||
                            (value.def == SsaDef::kPhi && value.uses != 0) ||
                            expr.needsStatement(id);
        if (!wanted) continue;
        const auto edited=editedTypes.find(id);
        const u8 width = expr.variableWidth(id);
        const std::string type = edited != editedTypes.end() ? edited->second : width != widthOf(id) ? numberType(width) : typeName(kindOf(id), width);
        if (edited == editedTypes.end()) expr.setDeclared(id, type);
        out << "    " << localDeclaration(type, width, expr.name(id)) << "\n";
    }
    const auto handlerJoins = [&](u32 pad) {
        std::vector<SsaId> joined;
        for (u32 index : function.blocks[pad].phis) {
            const SsaPhi& phi = function.phis[index];
            if (!phi.dead && phi.dest != kNoValue && function.values[phi.dest].uses != 0) joined.push_back(phi.dest);
        }
        return joined;
    };
    for (const u32 pad : rethrowing)
        for (const SsaId id : handlerJoins(pad))
            out << "    " << (widthOf(id) > 8 ? "__uint128_t " : "uint64_t ") << handlerCopy(id) << ";\n";
    for (const StackSlot& slot : stack.slots) {
        if (slot.overlaps || stack.entryStackValue == kNoValue || !usedSlots[static_cast<size_t>(&slot - stack.slots.data())]) continue;
        if (slot.width > 8 && !slot.promoted) continue;
        std::string type = slot.width > 8 ? "__uint128_t"
            : "uint" + std::to_string(unsigned(slot.width) * 8) + "_t";
        const auto edited=editedStack.find({slot.offset,slot.width});
        if(edited!=editedStack.end() && !edited->second.type.empty() && options.typeLayouts) {
            DataTypeLayout layout;
            if(options.typeLayouts(localTypeExpression(edited->second.type),&layout).ok() && layout.size==slot.width &&
               (layout.kind==DataTypeKind::kEnum || (layout.kind==DataTypeKind::kPrimitive && !layout.isFloating)))
                type=localStorageCType(edited->second.type);
        }
        out << "    " << type << " ";
        if (slot.promoted) out << slot.name << ";";
        else {
            out << "*const " << slot.name << " = (" << type << "*)((uintptr_t)"
                << expr.name(stack.entryStackValue);
            const u64 magnitude = slot.offset < 0 ? static_cast<u64>(-(slot.offset + 1)) + 1 : static_cast<u64>(slot.offset);
            if (magnitude) out << (slot.offset < 0 ? " - " : " + ") << "0x" << std::hex << magnitude << std::dec;
            out << ");";
        }
        if (options.includeComments) {
            out << " /* entry SP " << (slot.offset < 0 ? "-" : "+") << " "
                << (slot.offset < 0 ? -slot.offset : slot.offset)
                << (slot.promoted ? "; nonescaping leaf local" : "; memory-backed alias") << " */";
        }
        out << "\n";
    }

    if (stack.entryStackValue != kNoValue) for (const StackArgument& argument : stackArguments) {
        if (argument.use != StackArgument::Use::kMemory) continue;
        const std::string at = "((uintptr_t)" + expr.name(stack.entryStackValue) + " + " + std::to_string(argument.low) + ")";
        if (argument.width == 16) out << "    op_vstore(" << at << ", " << argument.bits << ");\n";
        else if (argument.width == 1 || argument.width == 2 || argument.width == 4 || argument.width == 8)
            out << "    *(uint" << unsigned(argument.width) * 8 << "_t*)" << at << " = " << argument.bits << ";\n";
        else for (unsigned byte = 0; byte < argument.width; ++byte)  // The end of a structure.
            out << "    *(uint8_t*)(" << at << " + " << byte << ") = (uint8_t)(" << argument.bits << " >> "
                << (function.byteOrder == ByteOrder::kBig ? argument.width - 1 - byte : byte) * 8 << ");\n";
    }

    // Phi arguments are copied on the edge that carries them. Both halves run before
    // any destination is written, because phis at one join take effect together: a
    // pair that swaps two values would otherwise see the first copy clobber the input
    // the second one still needs.
    // Every value is an integer in the text, so a variable typed as a pointer needs an explicit conversion.
    const auto assign = [&](SsaId id, const std::string& value) {
        const auto type = editedTypes.find(id);
        return expr.name(id) + " = " + (type != editedTypes.end() && type->second.find('*') != std::string::npos
            ? "(" + type->second + ")(uintptr_t)(" + value + ")" : value) + ";";
    };
    // `occurrence` tells apart several edges between the same two blocks.
    const auto copiesOnEdge = [&](u32 from, u32 successor, size_t occurrence) {
        std::vector<std::pair<SsaId, SsaId>> copies;  // Phi result and the value this edge gives it.
        if (successor >= function.blocks.size()) return copies;
        const SsaBlock& target = function.blocks[successor];
        size_t slot = 0;
        for (; slot < target.predecessors.size(); ++slot)
            if (target.predecessors[slot] == from && occurrence-- == 0) break;
        if (slot == target.predecessors.size()) return copies;
        for (u32 phiIndex : target.phis) {
            const SsaPhi& phi = function.phis[phiIndex];
            if (phi.dead || phi.dest == kNoValue || slot >= phi.args.size()) continue;
            if (function.values[phi.dest].uses == 0) continue;
            copies.emplace_back(phi.dest, phi.args[slot]);
        }
        return copies;
    };
    const auto edgeCopies = [&](u32 from, u32 successor) { return copiesOnEdge(from, successor, 0); };
    const auto emitCopies = [&](const std::vector<std::pair<SsaId, SsaId>>& copies, u32 from, u32 successor) {
        const bool later = rethrowing.count(successor) != 0;
        // A source that reads an earlier destination of the same edge is captured first.
        std::vector<std::string> captured(copies.size());
        std::set<SsaId> written;
        for (size_t i = 0; i < copies.size(); ++i) {
            if (expr.reads(copies[i].second, written)) {
                captured[i] = "phi" + std::to_string(i) + "_" + std::to_string(from) + "_" + std::to_string(successor);
                out << "    " << (widthOf(copies[i].first) > 8 ? "__uint128_t " : "uint64_t ") << captured[i] << " = " << expr.assigned(copies[i].second) << ";\n";
            }
            if (!later) written.insert(copies[i].first);
        }
        for (size_t i = 0; i < copies.size(); ++i) {
            const std::string value = captured[i].empty() ? expr.assigned(copies[i].second) : captured[i];
            if (later) out << "    " << handlerCopy(copies[i].first) << " = " << value << ";\n";
            else if (value != expr.name(copies[i].first)) out << "    " << assign(copies[i].first, value) << "\n";
        }
    };
    auto emitEdgeCopies = [&](const SsaBlock& from, u32 successor) { emitCopies(edgeCopies(from.id, successor), from.id, successor); };
    // The edges the unwinder takes out of instruction `position` of the block. C has no
    // statement for them, so what the pad joins is written ahead of the call: the call
    // changes none of it, and nothing reads it where the call returns.
    const auto emitUnwindEdges = [&](const SsaBlock& block, u32 position) {
        const auto& edges = block.exceptionSuccessors;
        for (size_t k = 0; k < edges.size(); ++k) {
            if (unwindPosition(function.insns.data() + block.firstInsn, block.insnCount, edges[k]) != position) continue;
            const u32 target = edges[k].target;
            if (options.includeComments)
                out << "    /* may unwind to " << blockLabel(target) << " [" << exceptionActions(edges[k].actions)
                    << "]: low-level exception edge, try/catch not reconstructed */\n";
            size_t occurrence = static_cast<size_t>(std::count(block.successors.begin(), block.successors.end(), target));
            for (size_t prior = 0; prior < k; ++prior) occurrence += edges[prior].target == target ? 1 : 0;
            auto copies = copiesOnEdge(block.id, target, occurrence);
            // What the call itself leaves behind is not known when it unwinds.
            for (auto& copy : copies) {
                if (copy.second >= function.values.size() || position >= block.insnCount) continue;
                const SsaValue& value = function.values[copy.second];
                if (value.def != SsaDef::kInsn || value.defIndex != block.firstInsn + position) continue;
                out << "    " << (rethrowing.count(target) ? handlerCopy(copy.first) + " = op_undefined();" : assign(copy.first, "op_undefined()")) << "\n";
                copy.first = kNoValue;
            }
            copies.erase(std::remove_if(copies.begin(), copies.end(), [](const auto& copy) { return copy.first == kNoValue; }), copies.end());
            emitCopies(copies, block.id, target);
        }
    };

    const auto emitUnresolved = [&](u32 id, const std::string& indent, bool switchDefault) {
        const auto& block = function.blocks[id];
        const auto* term = block.insnCount ? &function.insns[block.firstInsn + block.insnCount - 1] : nullptr;
        // An indexed table or a finite target set has a proved domain. Its
        // defensive default is not a real path of the original program.
        if (switchDefault && term && ((!term->switchCases.empty() && !term->openEnded) || term->targetsProven)) {
            out << indent << "__builtin_unreachable(); /* outside proven "
                << (term->switchCases.empty() ? "target set" : "switch domain") << " */\n";
            return;
        }
        // `bxeq r1`: the skipped side is known, the taken side is computed.
        const bool computed = term && term->op == MintOp::kCondBranch && term->use[1] < function.values.size() &&
            function.values[term->use[1]].def != SsaDef::kConstant && block.successors.size() == 1;
        const char* reason = computed || (term && term->op == MintOp::kBranchInd) ? "Unresolved indirect transfer"
            : term && term->op == MintOp::kBranch ? "Branch leaves the recovered function"
            : term && term->op == MintOp::kCondBranch ? "Missing conditional successor"
            : "Missing continuation after recovered block";
        note(DecompileStatus::kPartial, reason, term ? term->address : block.start,
             "cfg", DecompileAction::kInspectCfg);
        out << indent << "/* " << reason << (switchDefault ? ": nothing proves that the jump has no other target" : "") << " */\n";
        if (term && !switchDefault && (term->op == MintOp::kBranchInd || term->op == MintOp::kBranch))
            out << indent << "(void)(" << expr.value(term->use[0]) << "); /* transfer target */\n";
        if (computed) out << indent << "(void)(" << expr.value(term->use[1]) << "); /* transfer target */\n";
        out << indent << "__builtin_trap(); /* stop at the edge of the recovered code */\n";
    };

    const auto addSourceRange = [&](size_t first, size_t end, const SsaBlock& block) {
        if (report && report->sourceRanges.size() < 32768 && block.start < block.end)
            report->sourceRanges.push_back({first, end, block.start, block.end, false});
    };
    const u8 fixedLength = function.arch == Arch::kAArch64 || function.arch == Arch::kArm32 ? 4 : 0;
    // `own` is the instruction the statement stands for; the others are folded into its expressions.
    const auto addStatement = [&](size_t first, size_t end, Address own) {
        std::set<Address> parts = expr.takeRendered();
        if (!report) return;
        parts.insert(own);
        std::vector<std::pair<Address, Address>> ranges;
        for (Address at : parts) {
            // An instruction is named by its first byte; its length is known only for some targets.
            const Address next = at + (fixedLength ? fixedLength : 1);
            if (!ranges.empty() && ranges.back().second == at && fixedLength) ranges.back().second = next;
            else ranges.push_back({at, next});
        }
        std::stable_partition(ranges.begin(), ranges.end(), [&](const auto& range) { return range.first <= own && own < range.second; });
        for (const auto& range : ranges)
            if (report->sourceRanges.size() < 32768) report->sourceRanges.push_back({first, end, range.first, range.second, true});
    };
    auto emitBlockStatements = [&](const SsaBlock& block, bool controlFlow) {
        const auto first = static_cast<size_t>(out.tellp());
        if (controlFlow) out << "\n" << blockLabel(block.id) << ":;\n";
        // Both ends of the relation are marked, at the call that can unwind and in the
        // pad that is only reachable through it. The pad keeps its own labelled block,
        // so it is never folded into the normal flow.
        if (options.includeComments && block.id < exceptionPredecessors.size() && exceptionPredecessors[block.id] != 0) {
            out << "    /* landing pad: entered only by " << exceptionPredecessors[block.id]
                << " exception edge(s), never by a branch; dispatch is not decoded */\n";
        }
        if (rethrowing.count(block.id)) for (const SsaId id : handlerJoins(block.id)) out << "    " << assign(id, handlerCopy(id)) << "\n";
        size_t written = static_cast<size_t>(out.tellp());
        const SsaInsn* previous = nullptr;
        const auto close = [&] {
            const auto now = static_cast<size_t>(out.tellp());
            if (previous && now > written) addStatement(written, now, previous->address);
            else expr.takeRendered();
            written = now;
        };
        for (u32 i = 0; i < block.insnCount; ++i) {
            const u32 index = block.firstInsn + i;
            const SsaInsn& insn = function.insns[index];
            close();
            previous = &insn;
            const bool ending = i + 1 == block.insnCount && isTerminator(insn.op);
            if (!block.exceptionSuccessors.empty() && (ending || insn.op == MintOp::kCall || insn.op == MintOp::kCallInd))
                emitUnwindEdges(block, ending ? block.insnCount : i);
            if (!controlFlow && (insn.op == MintOp::kBranch || insn.op == MintOp::kCondBranch || insn.op == MintOp::kBranchInd)) continue;
            // Skipping a dead instruction is only safe when nothing reads its
            // result. The builder marks propagated copies dead after rewriting their
            // uses, but an instruction marked dead with live uses would leave those
            // uses pointing at a variable no statement ever assigns.
            if (insn.dead && (insn.dest == kNoValue ||
                              insn.dest >= function.values.size() ||
                              function.values[insn.dest].uses == 0)) {
                continue;
            }

            switch (insn.op) {
                case MintOp::kTailCall: {
                    UserPrototype calleePrototype;
                    const bool direct=insn.use[0]<function.values.size()&&function.values[insn.use[0]].def==SsaDef::kConstant;
                    if(direct&&options.prototypes)calleePrototype=options.prototypes(function.values[insn.use[0]].storage.offset);
                    TailCallContract contract;
                    const bool typed=direct&&buildTailCallContract(function.arch,function.byteOrder,userPrototype,calleePrototype,options.typeLayouts,&contract).ok()&&validateTailCallInputs(source,source.insns[index],contract,provenMemory);
                    if(!typed){
                        note(DecompileStatus::kPartial, "Tail transfer ABI or argument values could not be proven",
                             insn.address, "abi", DecompileAction::kReviewPrototype);
                        out<<"    op_tail_transfer("<<expr.value(insn.use[0])<<");\n    __builtin_unreachable();\n";
                        continue;
                    }
                    const auto name=options.names?options.names(function.values[insn.use[0]].storage.offset):std::string{};
                    std::string callee=name.empty()?std::string{}:identifier(name);
                    if(callee.empty())callee="(uintptr_t)"+expr.value(insn.use[0]);
                    std::string typesText,arguments;
                    for(size_t n=0;n<contract.callee.parameters.size();++n){
                        if(n){typesText+=", ";arguments+=", ";}
                        const auto type=localCType(contract.callee.parameters[n].type);typesText+=type;
                        arguments+="("+type+")("+expr.value(insn.callInputs[n])+")";
                    }
                    if(typesText.empty())typesText="void";
                    const auto site="(("+localCType(contract.callee.returnType)+"(*)("+typesText+"))"+callee+")("+arguments+")";
                    if(localTypeExpression(contract.caller.returnType)=="void")out<<"    "<<site<<";\n    return;\n";
                    else out<<"    return "<<site<<";\n";
                    continue;
                }
                case MintOp::kReturn: {
                    if(userPrototype.valid() && abiStatus.ok() && (functionAbi.result.indirect || functionAbi.result.pieces.size()>1 || compositeLayout(functionResultLayout))) {
                        out<<"    return "<<(functionFloatingResult?"op_abi_unpack_":"op_abi_aggregate_result_")<<(function.byteOrder==ByteOrder::kBig?"be_":"")<<identifier(userPrototype.returnType)<<"(";
                        bool first=true;
                        for(const auto& piece:functionAbi.result.pieces) {
                            SsaId id=kNoValue;
                            if(piece.storage==result)for(const auto& returned:function.returnValues)if(returned.first==index)id=returned.second;
                            for(const auto& returned:function.abiReturnValues)if(returned.instruction==index && returned.storage==piece.storage)id=returned.value;
                            if(!first)out<<", ";first=false;out<<abiContentBits(piece,id==kNoValue ? "op_undefined()" : expr.value(id));
                        }
                        if(functionAbi.result.indirect)out<<"op_abi_hidden_result_pointer()";
                        out<<");\n";continue;
                    }
                    const SsaId value = returnValueAt(index);
                    if (const SsaId other = ownWide ? returnValueAt(index, true) : kNoValue; other != kNoValue && value != kNoValue) {
                        const bool big = function.byteOrder == ByteOrder::kBig;
                        out << "    return " << expr.joined(big ? value : other, big ? other : value) << ";\n";
                        continue;
                    }
                    if (value != kNoValue && returnsValue && !ownWide) {
                        const u8 floating=userPrototype.valid() && abiStatus.ok() && functionAbi.result.pieces.size()==1 && functionFloatingResult ? functionAbi.result.pieces[0].width : ownFloating == 16 ? u8(0) : ownFloating;
                        const bool x87 = widthOf(value) == x86::kStSize;
                        // Of a constant that RISC-V returns under 32 ones.
                        if (const auto& constant = function.values[copySource(function, value, pinned)]; floating == 4 && constant.def == SsaDef::kConstant) {
                            out << "    return op_abi_float_result(" << hexText(constant.storage.offset & 0xffffffff) << ", 4);\n";
                            continue;
                        }
                        out << "    return " << (floating ? "op_abi_float_result("+(x87 ? expr.narrowed(value, floating) : expr.value(value))+", "+std::to_string(floating)+")" : userPrototype.valid() ? "("+returnType+")("+expr.assigned(value)+")" : expr.assigned(value)) << ";\n";
                    } else {
                        if (returnsValue)
                            note(DecompileStatus::kPartial, "Return value could not be proven for the ABI",
                                 insn.address, "abi", DecompileAction::kReviewPrototype);
                        out << (returnsValue ? "    return op_undefined(); /* no proven ABI return value */\n" : "    return;\n");
                    }
                    continue;
                }
                case MintOp::kBranch: {
                    const u32 target =
                        block.successors.empty() ? kNoBlock : block.successors.front();
                    if (target == kNoBlock) emitUnresolved(block.id, "    ", false);
                    else {
                        emitEdgeCopies(block, target);
                        out << "    goto " << blockLabel(target) << ";\n";
                    }
                    continue;
                }
                case MintOp::kCondBranch: {
                    const u32 taken = conditionalSuccessor(function, block, insn, true);
                    const u32 fall = conditionalSuccessor(function, block, insn, false);
                    if (decidesNothing(function, block, insn)) {
                        emitEdgeCopies(block, taken);
                        out << "    goto " << blockLabel(taken) << ";\n";
                        continue;
                    }
                    // Edge copies have to sit inside each arm: a copy emitted before
                    // the test would run on both paths.
                    out << "    if (" << expr.condition(insn.use[0], false) << ") {\n";
                    if (taken == kNoBlock) emitUnresolved(block.id, "        ", false);
                    else {
                        emitEdgeCopies(block, taken);
                        out << "        goto " << blockLabel(taken) << ";\n";
                    }
                    out << "    } else {\n";
                    if (fall == kNoBlock) emitUnresolved(block.id, "        ", false);
                    else {
                        emitEdgeCopies(block, fall);
                        out << "        goto " << blockLabel(fall) << ";\n";
                    }
                    out << "    }\n";
                    continue;
                }
                case MintOp::kBranchInd: {
                    if (block.successors.empty()) {
                        emitUnresolved(block.id, "    ", false);
                        continue;
                    }
                    // The labelled form keeps the same known targets as the AST.
                    if (const u32 only = onlySuccessor(function, block, insn); only != kNoBlock) {
                        emitEdgeCopies(block, only);
                        out << "    goto " << blockLabel(only) << ";\n";
                        continue;
                    }
                    const bool indexed = !insn.switchCases.empty();
                    out << "    switch ((" << (indexed ? "uint64_t" : "uintptr_t") << ")("
                        << expr.value(insn.use[indexed ? 1 : 0]) << ")) {\n";
                    for (u32 successor : block.successors) {
                        const Address target = function.blocks[successor].start;
                        if (indexed) {
                            for (const auto& arm : insn.switchCases)
                                if (arm.target == target) out << "    case " << arm.value << "ULL:\n";
                        } else out << "    case 0x" << std::hex << target << std::dec << "ULL:\n";
                        out << "    {\n";
                        emitEdgeCopies(block, successor);
                        out << "        goto " << blockLabel(successor) << ";\n    }\n";
                    }
                    out << "    default:\n";
                    emitUnresolved(block.id, "        ", true);
                    out << "    }\n";
                    continue;
                }
                case MintOp::kAtomicStore:
                    out << "    __atomic_store_n((uint" << unsigned(widthOf(insn.use[1]))*8 << "_t*)(uintptr_t)(" << expr.value(insn.use[0]) << "), " << expr.value(insn.use[1]) << ", __ATOMIC_RELEASE);\n";
                    continue;
                case MintOp::kMemoryFence:
                    out << "    __atomic_thread_fence(__ATOMIC_SEQ_CST);\n";
                    continue;
                case MintOp::kAtomicCompareExchange: {
                    // GNU compare-exchange updates expected with the previous
                    // value on failure and leaves it unchanged on success.
                    const auto type="uint"+std::to_string(unsigned(widthOf(insn.dest))*8)+"_t";
                    out << "    { " << type << " atomic_expected_" << index << " = " << expr.value(insn.use[1]) << ";\n";
                    out << "      __atomic_compare_exchange_n((" << type << "*)(uintptr_t)(" << expr.value(insn.use[0]) << "), &atomic_expected_" << index << ", " << expr.value(insn.use[2]) << ", 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);\n";
                    if(insn.dest!=kNoValue && function.values[insn.dest].uses)out << "      " << assign(insn.dest, "atomic_expected_" + std::to_string(index)) << "\n";
                    out << "    }\n";continue;
                }
                case MintOp::kAtomicMinS:case MintOp::kAtomicMaxS:
                case MintOp::kAtomicMinU:case MintOp::kAtomicMaxU: {
                    const auto width=unsigned(widthOf(insn.dest))*8;
                    const auto type="uint"+std::to_string(width)+"_t";
                    const bool signedValue=insn.op==MintOp::kAtomicMinS || insn.op==MintOp::kAtomicMaxS;
                    const bool maximum=insn.op==MintOp::kAtomicMaxS || insn.op==MintOp::kAtomicMaxU;
                    const auto compareType=(signedValue?"int":"uint")+std::to_string(width)+"_t";
                    const auto suffix=std::to_string(index);
                    const auto pointer="atomic_pointer_"+suffix, old="atomic_old_"+suffix, operand="atomic_operand_"+suffix, next="atomic_next_"+suffix;
                    out << "    { " << type << " *" << pointer << " = (" << type << "*)(uintptr_t)(" << expr.value(insn.use[0]) << ");\n";
                    out << "      " << type << " " << operand << " = " << expr.value(insn.use[1]) << ";\n";
                    out << "      " << type << " " << old << " = __atomic_load_n(" << pointer << ", __ATOMIC_SEQ_CST), " << next << ";\n";
                    out << "      do { " << next << " = ((" << compareType << ")" << old << (maximum?" > ":" < ") << "(" << compareType << ")" << operand << ") ? " << old << " : " << operand << ";\n";
                    out << "      } while (!__atomic_compare_exchange_n(" << pointer << ", &" << old << ", " << next << ", 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));\n";
                    if(insn.dest!=kNoValue && function.values[insn.dest].uses)out << "      " << assign(insn.dest, old) << "\n";
                    out << "    }\n";continue;
                }
                case MintOp::kAtomicAnd:case MintOp::kAtomicOr:case MintOp::kAtomicXor:
                case MintOp::kAtomicLoad:case MintOp::kAtomicExchange:case MintOp::kAtomicAdd:
                    if(insn.dest==kNoValue || !function.values[insn.dest].uses){out<<"    "<<expr.instruction(insn)<<";\n";continue;}
                    break;
                case MintOp::kVectorStore:
                case MintOp::kStore: {
                    const std::string field = expr.fieldAccess(insn.use[0]);
                    if (!field.empty()) {
                        out << "    " << field << " = " << expr.assigned(insn.use[1])
                            << ";\n";
                        continue;
                    }
                    if (widthOf(insn.use[1]) > 8) {
                        // The machine access needs no alignment; a C object of this width does.
                        out << (widthOf(insn.use[1]) == 16 ? "    op_vstore(" : "    op_fstore80(") << expr.value(insn.use[0]) << ", " << expr.value(insn.use[1]) << ");\n";
                        continue;
                    }
                    out << "    *(uint" << unsigned(widthOf(insn.use[1])) * 8 << "_t*)"
                        << expr.value(insn.use[0]) << " = " << expr.assigned(insn.use[1])
                        << ";\n";
                    continue;
                }
                case MintOp::kCall:
                case MintOp::kCallInd: {
                    // How many arguments there are follows from the declaration of the
                    // callee, or from what its code reads and what is written for this
                    // call. What a register happens to hold is no evidence.
                    std::string arguments;
                    const ShownCall& shown=shownCalls.at(index);
                    UserPrototype calleePrototype=shown.prototype;
                    const auto floatingCall=floatingCalls.find(index);
                    const u8 floatingResult=calleePrototype.valid() && floatingCall!=floatingCalls.end() ? floatingCall->second.bytes : u8(0);
                    // C has no type with the bits of such a register that every convention knows.
                    const bool vectorResult=floatingResult>8;
                    const bool wideResult=wideCalls.count(index)!=0;
                    if(floatingResult!=0 && !vectorResult)calleePrototype.returnType=numberType(floatingResult);
                    std::vector<std::string> shownTypes;
                    for(const auto& parameter:calleePrototype.parameters)shownTypes.push_back(localCType(parameter.type));
                    AbiModel calleeAbi;
                    const auto calleeStatus=calleePrototype.valid() ? buildAbiModel(function.arch,calleePrototype,&calleeAbi,options.typeLayouts) : Status::error(ErrorCode::kNotFound,"unknown callee ABI");
                    carryVfpPieces(function.arch,&calleeAbi);
                    if (!shown.authoritative || !calleeStatus.ok()) {
                        const auto source=shown.found==nullptr || shown.authoritative ? CallSignature::Source::kSite : shown.found->source;
                        note(DecompileStatus::kPartial,
                             source == CallSignature::Source::kStack ? "Call signature is inferred from the bytes that the callee takes off the stack" :
                             insn.op == MintOp::kCallInd ? "Indirect call signature is unknown" :
                             source == CallSignature::Source::kCallee ? "Call signature is inferred from the code of the callee" :
                             source == CallSignature::Source::kContract ? "Call signature comes from a library contract, which has no types" :
                                                                          "Call signature is unverified",
                             insn.address, "abi", DecompileAction::kReviewPrototype);
                    }
                    int wanted=-1;
                    const size_t named=calleePrototype.variadic && shown.found!=nullptr ? shown.found->named : shownTypes.size();
                    if(calleeStatus.ok()) {
                        for(size_t i=0;i<calleeAbi.parameters.size();++i) {
                            if(!arguments.empty())arguments+=", ";const auto& argument=calleeAbi.parameters[i];
                            const std::string type=shownTypes[i];
                            DataTypeLayout argumentLayout;const bool known=declaredLayout(calleePrototype.parameters[i].type,&argumentLayout).ok();
                            // C converts an integer to the type of a named parameter, as in an assignment.
                            const bool converted=i<named && known && !argumentLayout.isFloating && (argumentLayout.kind==DataTypeKind::kPrimitive || argumentLayout.kind==DataTypeKind::kEnum) &&
                                                 !argument.indirect && argument.pieces.size()==1 && argument.pieces[0].registerShift==0;
                            std::vector<std::string> pieces;
                            std::set<std::pair<u64,u8>> seenComponents;
                            bool unproven = false;
                            if(const auto text=shown.texts.find(i);text!=shown.texts.end())pieces.push_back(text->second);
                            else for(const auto& piece:argument.pieces) {
                                // Windows variadic scalar FP duplicates the same
                                // bytes in GP and SSE; this is one C argument.
                                if(!seenComponents.insert({piece.valueOffset,piece.width}).second)continue;
                                std::string value="op_undefined()";
                                // A format asks for fewer bytes than the register or the slot has.
                                const bool narrow=shown.exact && i>=named && !piece.floating && piece.width<calleeAbi.pointerWidth;
                                const std::string cast=narrow ? "(uint"+std::to_string(unsigned(piece.width)*8)+"_t)" : "";
                                if(piece.storage.valid()) {
                                    const auto id=numberSource(function,reaching.at(block.id,index,piece.storage),piece,pinned);
                                    const auto incoming=incomingRegisters.find({piece.storage.offset,piece.storage.size});
                                    const auto from=copySource(function,id,pinned);
                                    if(piece.floating && from<function.values.size() && usableHiddenValue(id) && !opaqueDefinition(id)) {
                                        const auto& number=function.values[from];
                                        const auto mine=number.def==SsaDef::kEntry ? vfpPieces.find({number.storage.offset+piece.registerShift/8,piece.width}) : vfpPieces.end();
                                        if(mine!=vfpPieces.end()){pieces.push_back(mine->second);continue;}
                                        if(function.values[id].storage.size==piece.width && piece.width<piece.storage.size){pieces.push_back(expr.value(id));continue;}
                                        if(piece.nanBoxed && number.def==SsaDef::kConstant){pieces.push_back(hexText(number.storage.offset&0xffffffff));continue;}
                                    }
                                    if (usableHiddenValue(id) && !opaqueDefinition(id)) {
                                        value = narrow ? expr.low(id,piece.width) : converted ? expr.assigned(id) : expr.value(id);
                                        // A register the declared prototype does not pass was never given a value.
                                        if (function.values[id].def == SsaDef::kEntry && value.compare(0, 14, "op_undefined()") == 0) unproven = true;
                                    }
                                    else if (id==kNoValue && incoming!=incomingRegisters.end() && reaching.untouched(block.id,index,piece.storage))
                                        value = cast + incoming->second;
                                    else unproven = true;
                                }
                                else {
                                    const auto sp=reaching.at(block.id,index,stackPointer(function.arch,calleeAbi.pointerWidth));
                                    const auto displacement=piece.stackOffset-returnAddressBytes(function.arch);
                                    // A call that takes the place of this function gets the words this one got.
                                    if(const std::string own=ownWords(block.id,index,displacement,piece.width);!own.empty())value=own;
                                    else if(const auto words=handedWords(index,displacement,piece.width);!words.empty()) {
                                        std::vector<StackPart> parts;std::vector<const StackPart*> all;
                                        const bool whole=words.size()==1 && words[0].width==piece.width;
                                        for(const auto& word:words)parts.push_back({word.offset,word.width,whole && converted ? expr.assigned(word.value()) : expr.value(word.value()),
                                                                                    word.width>8 ? "__uint128_t" : "uint"+std::to_string(word.width*8)+"_t"});
                                        for(const auto& part:parts)all.push_back(&part);
                                        value=narrow && words.size()==1 && words[0].offset==displacement && !bigEndian ? expr.low(words[0].value(),piece.width) :
                                              joinedParts(all,displacement,piece.width,bigEndian).first;
                                    }
                                    else if(usableHiddenValue(sp) && !opaqueDefinition(sp)) {
                                        const auto address="((uintptr_t)"+expr.value(sp)+(displacement<0 ? " - " : " + ")+std::to_string(displacement<0 ? -displacement : displacement)+")";
                                        if(function.byteOrder==ByteOrder::kBig || (piece.width!=1&&piece.width!=2&&piece.width!=4&&piece.width!=8))
                                            value=std::string(function.byteOrder==ByteOrder::kBig?"op_abi_stack_load_be(":"op_abi_stack_load(")+address+", "+std::to_string(piece.width)+")";
                                        else value="*(uint"+std::to_string(unsigned(piece.width)*8)+"_t*)"+address;
                                    }
                                    else {
                                        value = "op_abi_stack_argument(" + std::to_string(displacement) + ", " +
                                                std::to_string(piece.width) + ")";
                                        unproven = true;
                                    }
                                }
                                pieces.push_back(abiContentBits(piece,value));
                            }
                            if(calleePrototype.variadic && shown.found!=nullptr && i+1==shown.found->named && pieces.size()==1)
                                if(const auto asked=formatArguments(pieces[0],calleeAbi.pointerWidth,function.windowsAbi,scans(insn,index)))wanted=argumentWords(asked->parameters,calleeAbi.pointerWidth);
                            const bool inferred=i>=shown.declared;
                            if (unproven && !inferred)
                                note(DecompileStatus::kPartial,
                                     "Call argument " + std::to_string(i + 1) + " could not be bound to a value at its ABI storage",
                                     insn.address, "abi", DecompileAction::kReviewPrototype);
                            if(argument.indirect && pieces.size()==1)arguments+="*("+type+"*)(uintptr_t)("+pieces[0]+")";
                            else if(pieces.size()==1 && known && argumentLayout.isFloating)arguments+="op_abi_float_argument("+pieces[0]+", "+std::to_string(argumentLayout.size)+")";
                            else if(inferred && pieces.size()==1) {
                                // A word needs no conversion. A literal is an address, and C wants to see one.
                                if(pieces[0][0]=='"')shownTypes[i]="const char*";
                                else if(pieces[0].compare(0,2,"u\"")==0)shownTypes[i]="const uint16_t*";
                                arguments+=pieces[0];
                            }
                            else if(pieces.size()==1 && !(known&&compositeLayout(argumentLayout)))arguments+="("+type+")("+pieces[0]+")";
                            else {arguments+="op_abi_unpack_"+std::string(function.byteOrder==ByteOrder::kBig?"be_":"")+identifier(type)+"(";for(size_t p=0;p<pieces.size();++p){if(p)arguments+=", ";arguments+=pieces[p];}arguments+=")";}
                        }
                    }
                    if (shown.found != nullptr) {
                        if (shown.found->ambiguousPair && !shown.exact) {
                            constexpr const char* reason = "r1 may be an argument. r2 and r3 may hold one 64-bit argument or two 32-bit arguments";
                            note(DecompileStatus::kPartial, reason, insn.address, "abi", DecompileAction::kReviewPrototype);
                            // The report names just the first site. Keep each ambiguous call identifiable in the body.
                            if (options.includeComments) out << "    /* " << reason << ". */\n";
                        }
                        // Conversions in a literal format say how many unnamed arguments there are.
                        const size_t first=std::min(shown.found->named,calleePrototype.parameters.size());
                        const int words=argumentWords({calleePrototype.parameters.begin()+static_cast<std::ptrdiff_t>(first),calleePrototype.parameters.end()},calleeAbi.pointerWidth);
                        const auto storage=argumentStorageOf(function,options);
                        // The word behind the shown ones. It was written for this call, or this function got it and leaves it to its callee.
                        const i64 next=std::max<i64>(storage.stack,calleeStatus.ok() ? static_cast<i64>(calleeAbi.stackBytes) : 0)-returnAddressBytes(function.arch);
                        const i64 own=fromEntry(block.id,index,next);
                        const bool left=own>=i64(storage.stack) && ((inferred!=nullptr && inferred->goesOn) ||
                            std::any_of(stackArguments.begin(),stackArguments.end(),[&](const auto& argument){return argument.low+argument.width>own;}));
                        // An `int` leaves the rest of its place alone.
                        bool behind=shown.found->goesOn && left;
                        for(u8 n=0;shown.found->goesOn && !behind && n<storage.word;++n)behind=!writtenWords(index,next+n,1).empty();
                        const auto number=numbersBeside.lower_bound({index,0});
                        const bool beside=number!=numbersBeside.end() && number->first==index;
                        if (shown.exact) {}
                        else if (wanted>0 ? wanted>words : behind || beside || (shown.found->more && !(wanted==0 && shown.found->passing)))
                            note(DecompileStatus::kPartial, "A call can have more arguments than are shown", insn.address, "abi", DecompileAction::kReviewPrototype);
                    }
                    // The call's result is the definition it makes of the result
                    // register, so that clobber is what receives it. The other
                    // clobbers are registers the callee is free to destroy: where
                    // something still reads one, it reads an unknown value, and
                    // saying so is better than leaving a variable that is declared
                    // and never assigned.
                    SsaId produced = kNoValue;
                    const auto calleeResult=floatingResult!=0 ? floatingCall->second.storage : calleeStatus.ok() && calleeAbi.result.pieces.size()==1 ? calleeAbi.result.pieces[0].storage : result;
                    for (SsaId clobber : insn.clobbers) {
                        if (clobber < function.values.size() &&
                            function.values[clobber].storage == calleeResult) {
                            produced = clobber;
                            break;
                        }
                    }
                    std::string callee;
                    const SsaId targetValue = insn.use[0];
                    if (options.names && insn.op == MintOp::kCall
                            && targetValue != kNoValue
                            && targetValue < function.values.size()
                            && function.values[targetValue].storage.space
                                    == Space::kConstant) {
                        callee = identifier(options.names(
                                function.values[targetValue].storage.offset));
                    }
                    if (callee.empty()) {
                        // No symbol: keep the address, and keep it callable, rather
                        // than inventing a name that would collide across functions.
                        callee = "call";
                        arguments = arguments.empty()
                                ? expr.value(targetValue)
                                : expr.value(targetValue) + ", " + arguments;
                    }
                    const bool wantsResult =
                            produced != kNoValue && produced < function.values.size()
                            && function.values[produced].uses != 0;
                    // Always through a cast, which is the signature this call is shown
                    // with. The callee's own text can still name fewer parameters, and a
                    // callee recovered as returning nothing could not be assigned from.
                    // The address-callee form passes the target as the first
                    // argument, so it is the first cast parameter too. Without this
                    // the cast claims an arity the argument list does not match and
                    // the emitted call is a hard C error.
                    std::string parameterTypes;
                    if (callee == "call") parameterTypes = "uintptr_t";
                    for(size_t i=0;i<named;++i){if(!parameterTypes.empty())parameterTypes+=", ";parameterTypes+=shownTypes[i];}
                    if(calleePrototype.variadic && !parameterTypes.empty())parameterTypes+=", ...";
                    if (parameterTypes.empty()) parameterTypes = "void";
                    // A declared convention that cannot be mapped places neither
                    // the arguments nor the result. Falling back to the target's
                    // default registers would replace the user's ABI unseen.
                    const bool unmappedAbi=calleePrototype.valid() && !calleeStatus.ok();
                    // The callee returns nothing, or a number, and nobody here looks at what its registers hold then.
                    if(!shown.authoritative && calleePrototype.valid() && floatingResult==0 && !wideResult && !wantsResult) {
                        const ResultKind kind=calledResult(function,insn,options);
                        if(noResult(kind))calleePrototype.returnType="void";
                        else if(floatingBytes(kind)>8)calleePrototype.returnType="__uint128_t";
                        else if(const u8 bytes=floatingBytes(kind);bytes!=0)calleePrototype.returnType=numberType(bytes);
                    }
                    const std::string site = unmappedAbi ? "op_unmapped_abi_call("+(callee=="call"?expr.value(targetValue):callee)+")" :
                            "((" + (floatingResult == 16 ? "__uint128_t" : vectorResult ? numberType(floatingResult) : wideResult ? wideType : calleePrototype.valid() ? localCType(calleePrototype.returnType) : typeName(RecoveredTypeKind::kUnknown,result.valid() ? result.size : u8(8))) + "(*)("+parameterTypes+"))" + callee + ")(" + arguments + ")";
                    DataTypeLayout calleeReturnLayout;
                    const bool knownReturnLayout=calleePrototype.valid()&&declaredLayout(calleePrototype.returnType,&calleeReturnLayout).ok();
                    const bool compositeReturn=calleeStatus.ok() && (calleeAbi.result.indirect || calleeAbi.result.pieces.size()>1 || (knownReturnLayout&&compositeLayout(calleeReturnLayout)));
                    std::set<SsaId> assignedResults;
                    // Both registers of an integer twice as wide. The first one holds its lower half, unless words are stored big-endian.
                    const auto assignHalves=[&](const std::string& type,const Varnode& first,const Varnode& second) {
                        SsaId halves[2]={kNoValue,kNoValue};
                        for(SsaId clobber:insn.clobbers)for(unsigned n=0;n<2;++n)
                            if(clobber<function.values.size() && function.values[clobber].storage==(n==0 ? first : second) && function.values[clobber].uses!=0)halves[n]=clobber;
                        std::string whole=site;
                        if(halves[0]!=kNoValue && halves[1]!=kNoValue) {
                            whole="abi_call_result_"+std::to_string(index);
                            out<<"    "<<type<<" "<<whole<<" = "<<site<<";\n";
                        } else if(halves[0]==kNoValue && halves[1]==kNoValue)out<<"    "<<site<<";\n";
                        for(unsigned n=0;n<2;++n)if(halves[n]!=kNoValue) {
                            const std::string word="(uint"+std::to_string(unsigned(first.size)*8)+"_t)";
                            const bool lower=(n==0)==(function.byteOrder==ByteOrder::kLittle);
                            out<<"    "<<assign(halves[n],lower ? word+whole : word+"("+whole+" >> "+std::to_string(unsigned(first.size)*8)+")")<<"\n";
                            assignedResults.insert(halves[n]);
                        }
                    };
                    const auto& resultPieces=calleeAbi.result.pieces;
                    const bool wideDeclared=shown.authoritative && calleeStatus.ok() && !calleeAbi.result.indirect && resultPieces.size()==2 && knownReturnLayout && !calleeReturnLayout.isFloating &&
                                            calleeReturnLayout.kind==DataTypeKind::kPrimitive && resultPieces[0].storage==result && resultPieces[1].storage==secondResult;
                    if(wideResult || wideDeclared) {
                        assignHalves(localCType(wideResult ? wideType : calleePrototype.returnType),result,secondResult);
                    } else if(compositeReturn) {
                        // Evaluate the call once. A returned C struct is not a
                        // scalar raw register; preserve each ABI storage piece
                        // through an explicit bit-extraction helper.
                        const std::string captured="abi_call_result_"+std::to_string(index);
                        out<<"    "<<localCType(calleePrototype.returnType)<<" "<<captured<<" = "<<site<<";\n";
                        std::map<SsaId,std::string> carried;
                        for(const auto& piece:calleeAbi.result.pieces)for(SsaId clobber:insn.clobbers) {
                            if(clobber>=function.values.size() || function.values[clobber].storage!=piece.storage || !function.values[clobber].uses)continue;
                            if(piece.floating&&(function.arch==Arch::kArm32||function.arch==Arch::kThumb)) {
                                auto& bits=carried[clobber];if(!bits.empty())bits+=" | ";
                                bits+="((__uint128_t)op_abi_extract("+captured+", "+std::to_string(piece.valueOffset)+", "+std::to_string(piece.width)+") << "+std::to_string(piece.registerShift)+")";
                                assignedResults.insert(clobber);continue;
                            }
                            out<<"    "<<assign(clobber,abiStorageBits(piece,std::string(function.byteOrder==ByteOrder::kBig?"op_abi_extract_be(":"op_abi_extract(")+captured+", "+std::to_string(piece.valueOffset)+", "+std::to_string(piece.width)+")"))<<"\n";
                            assignedResults.insert(clobber);
                        }
                        for(const auto& [clobber,bits]:carried)out<<"    "<<expr.name(clobber)<<" = "<<bits<<";\n";
                        // Indirect result writes are represented by the typed
                        // call. No hidden-pointer register return is fabricated.
                    } else if (unmappedAbi) {
                        out << "    " << site << ";\n";
                        if (wantsResult) out << "    " << assign(produced, "op_undefined()") << " /* declared ABI cannot be mapped */\n";
                    } else if (wantsResult && !(calleePrototype.valid() && calleePrototype.returnType=="void")) {
                        const bool floating=calleeStatus.ok() && calleeAbi.result.pieces.size()==1 && knownReturnLayout && calleeReturnLayout.isFloating;
                        const std::string rawResult=floatingResult==x86::kStSize ? "op_abi_result_bits("+site+", 10)" : floating ? "op_abi_result_bits("+site+", "+std::to_string(calleeAbi.result.pieces[0].width)+")" : site;
                        out << "    " << assign(produced, !vectorResult&&calleeStatus.ok()&&calleeAbi.result.pieces.size()==1&&knownReturnLayout ? abiScalarBits(function.arch,calleeAbi.result.pieces[0],calleeReturnLayout,rawResult) : rawResult) << "\n";
                        assignedResults.insert(produced);
                    } else {
                        out << "    " << site << ";\n";
                        if (wantsResult) out << "    " << assign(produced, "op_undefined()") << " /* user prototype returns void */\n";
                    }
                    for (SsaId clobber : insn.clobbers) {
                        if (assignedResults.count(clobber) || (!compositeReturn && !wideResult && clobber==produced) || clobber >= function.values.size()) continue;
                        if (function.values[clobber].uses == 0) continue;
                        out << "    " << assign(clobber, "op_undefined()") << "\n";
                        destroyed.emplace(clobber, insn.address);
                    }
                    continue;
                }
                case MintOp::kBreakpoint:
                    note(DecompileStatus::kPartial, "Code after this breakpoint assumes the debugger resumes execution without edits",
                         insn.address, "ir", DecompileAction::kInspectListing);
                    out << "    op_breakpoint(); /* continues if the debugger resumes execution */\n";
                    continue;
                case MintOp::kTrap:
                    // Reaching here ends the program, so nothing after it in this
                    // block can run — but the label stays, because another edge may
                    // still target the block.
                    if (i > 0 && function.insns[index - 1].op == MintOp::kCall)
                        out << "    __builtin_unreachable(); /* the callee does not return */\n";
                    else
                        out << "    op_trap();\n    __builtin_unreachable();\n";
                    continue;
                case MintOp::kIntrinsic: {
                    const auto mnemonic = function.intrinsicNames.find(insn.intrinsicId);
                    const std::string operation = mnemonic == function.intrinsicNames.end()
                        ? "opcode #" + std::to_string(insn.intrinsicId) : mnemonic->second;
                    note(DecompileStatus::kPartial, insn.intrinsicId
                        ? "Instruction semantics are unmodeled: " + operation
                        : "Instruction could not be lifted", insn.address, "ir", DecompileAction::kInspectListing);
                    out << "    /* unmodelled instruction #" << insn.intrinsicId;
                    if (mnemonic != function.intrinsicNames.end()) out << " (" << mnemonic->second << ')';
                    out << "; register, memory and control effects may be unknown */\n";
                    for (SsaId clobber : insn.clobbers) {
                        if (clobber >= function.values.size() || function.values[clobber].uses == 0) continue;
                        out << "    " << assign(clobber, "op_undefined()") << "\n";
                    }
                    continue;
                }
                default:
                    break;
            }
            if (insn.dest != kNoValue && expr.needsStatement(insn.dest)) {
                out << "    " << assign(insn.dest, expr.instruction(insn)) << "\n";
            }
        }
        close();
        if (!block.exceptionSuccessors.empty() && (block.insnCount == 0 || !isTerminator(function.insns[block.firstInsn + block.insnCount - 1].op)))
            emitUnwindEdges(block, block.insnCount);
        // A block whose last instruction is not a terminator falls through. C has no
        // fallthrough between labels once the phi copies have to run on the edge, so
        // the edge is made explicit here.
        const bool ends =
            block.insnCount != 0 &&
            isTerminator(function.insns[block.firstInsn + block.insnCount - 1].op);
        if (controlFlow && !ends && block.successors.size() == 1) {
            emitEdgeCopies(block, block.successors.front());
            out << "    goto " << blockLabel(block.successors.front()) << ";\n";
        }
        // Several edges without a terminator cannot be a fall-through.
        if (controlFlow && !ends && block.successors.size() != 1) emitUnresolved(block.id, "    ", false);
        const auto end = static_cast<size_t>(out.tellp());
        if (end > first) addSourceRange(first, end, block);
    };

    // Nothing but the branch would be written: every value it computes is inlined into
    // the condition, and no comment hangs on the block.
    const auto statementFree = [&](u32 id) {
        const auto& block = function.blocks[id];
        if (!block.exceptionSuccessors.empty() ||
            (id < exceptionPredecessors.size() && exceptionPredecessors[id] != 0)) return false;
        for (u32 at = block.firstInsn; at < block.firstInsn + block.insnCount; ++at) {
            const auto& insn = function.insns[at];
            if (at + 1 == block.firstInsn + block.insnCount && opInfo(insn.op).terminator) break;
            if (insn.op == MintOp::kUndefined ? insn.dest != kNoValue && function.values[insn.dest].uses != 0
                                              : !isPure(insn.op) && !insn.dead) return false;
            if (insn.dest != kNoValue && (expr.needsStatement(insn.dest) || (insn.dead && function.values[insn.dest].uses))) return false;
        }
        return true;
    };
    ControlFlowAstFacts facts;
    facts.statementFree = statementFree;
    facts.copyFree = [&](u32 from, u32 target) { return edgeCopies(from, target).empty(); };
    facts.sameCopies = [&](u32 a, u32 b, u32 target) { return edgeCopies(a, target) == edgeCopies(b, target); };
    ControlFlowAst ast;
    const Status astStatus = options.useAST ? buildControlFlowAst(function, &ast, facts)
        : Status::error(ErrorCode::kUnsupported, "AST structuring disabled");
    noteLimit(astStatus, "Control-flow structuring", "ast");
    if (ast.budgetExhausted && astStatus.code() != ErrorCode::kTooLarge)
        note(DecompileStatus::kBudgetExhausted, "Control-flow structuring reached a depth or size limit",
             function.entry, "ast", DecompileAction::kUseListingOrIr);

    bool emittedAst = false;
    if (astStatus.ok()) {
        // The renderer streams, and its intermediate calls can still fail (a
        // missing ladder for an indexed switch, an ownership break). Emitting into
        // `out` with nothing to roll back would leave half a structure in front of
        // the labelled-CFG fallback and publish it as if it were the real shape.
        const size_t astStart = static_cast<size_t>(out.tellp());
        const size_t rangesBefore = report ? report->sourceRanges.size() : 0;
        ControlFlowAstCallbacks callbacks;
        callbacks.block = [&](u32 id) { emitBlockStatements(function.blocks[id], false); };
        callbacks.edge = [&](u32 from, u32 target) {
            const auto first = static_cast<size_t>(out.tellp());
            const SsaBlock& block = function.blocks[from];
            expr.takeRendered();
            emitEdgeCopies(block, target);
            const auto end = static_cast<size_t>(out.tellp());
            if (end == first) return;
            const std::set<Address> parts = expr.takeRendered();
            for (Address at : parts) if (report && report->sourceRanges.size() < 32768)
                report->sourceRanges.push_back({first, end, at, at + (fixedLength ? fixedLength : 1), true});
            addSourceRange(first, end, block);
        };
        const auto test = [&](u32 id, const std::function<std::string(SsaId)>& render) {
            const auto& block = function.blocks[id];
            const auto position = static_cast<size_t>(out.tellp());
            expr.takeRendered();
            const SsaInsn& terminator = function.insns[block.firstInsn + block.insnCount - 1];
            std::string text = render(terminator.use[0]);
            addStatement(position, position, terminator.address);
            addSourceRange(position, position, block);
            return text;
        };
        callbacks.condition = [&](u32 id) { return test(id, [&](SsaId value) { return expr.condition(value, false); }); };
        callbacks.inverseCondition = [&](u32 id) { return test(id, [&](SsaId value) { return expr.condition(value, true); }); };
        callbacks.indirectTarget = [&](u32 id) { return test(id, [&](SsaId value) { return expr.value(value); }); };
        callbacks.value = [&](SsaId value) { return expr.value(value); };
        callbacks.label = blockLabel;
        callbacks.unresolved = emitUnresolved;
        callbacks.indent = [&](unsigned depth) { out.indent((depth - 1) * 4); };
        // Exception comments name these blocks.
        callbacks.keepLabel = [&](u32 id) {
            return id < exceptionPredecessors.size() && exceptionPredecessors[id] != 0;
        };
        if (options.includeComments) for (const auto& diagnostic : ast.diagnostics) out << "    /* " << diagnostic << " */\n";
        emittedAst = emitControlFlowAst(ast, out, callbacks).ok();
        if (!emittedAst) {
            out.indent(0);
            std::string kept = out.str();
            kept.resize(astStart);
            out.str(std::move(kept));
            out.clear();
            if (report && report->sourceRanges.size() > rangesBefore)
                report->sourceRanges.resize(rangesBefore);
        }
    }
    if (!emittedAst) {
        // A budget rejection already has its own row from noteLimit; repeat only
        // the ownership failures, which were previously visible from the C
        // comment alone.
        if (astStatus.code() != ErrorCode::kTooLarge)
            note(DecompileStatus::kPartial,
                 std::string("control-flow AST rejected: ") + astStatus.message() +
                     "; exact labelled CFG emitted instead",
                 function.entry, "ast");
        if (options.includeComments) out << "    /* " << astStatus.message() << "; original labelled CFG retained. */\n";
        for (const auto& block : function.blocks) emitBlockStatements(block, true);
    }

    // A value a call destroyed is set to unknown. A statement or the declared result
    // that depends on one goes beyond what the callee's contract gives. Joins only
    // pass it on, and many join registers nothing reads.
    if (!destroyed.empty()) {
        std::unordered_map<SsaId, std::vector<SsaId>> joins;
        for (const SsaPhi& phi : function.phis)
            if (!phi.dead) for (SsaId argument : phi.args) if (argument != phi.dest) joins[argument].push_back(phi.dest);
        std::vector<SsaId> pending;
        for (const auto& entry : destroyed) pending.push_back(entry.first);
        while (!pending.empty()) {
            const SsaId id = pending.back();
            pending.pop_back();
            for (SsaId joined : joins[id]) if (destroyed.emplace(joined, destroyed.at(id)).second) pending.push_back(joined);
        }
        std::set<Address> reported;
        const auto read = [&](SsaId id) {
            const auto found = destroyed.find(id);
            if (found != destroyed.end() && reported.insert(found->second).second)
                note(DecompileStatus::kPartial, "A register the call may overwrite is read afterwards", found->second,
                     "abi", DecompileAction::kReviewPrototype);
        };
        // A number in one half of a register does not read the other half.
        const OperandBits operands(function);
        const auto wanted = readBits(function, readElsewhere);
        for (const SsaInsn& insn : function.insns) {
            // The address a return jumps to is the link register, not a result.
            if (insn.dead || insn.op == MintOp::kReturn) continue;
            if (hasSideEffect(insn.op)) for (unsigned slot = 0; slot < opInfo(insn.op).sources; ++slot) read(insn.use[slot]);
            else if (insn.dest < wanted.size()) operands.read(insn, wanted[insn.dest], [&](SsaId id, OperandBits::Bits bits) { if (bits != 0) read(id); });
        }
        for (u32 index = 0; returnsValue && index < function.insns.size(); ++index)
            if (function.insns[index].op == MintOp::kReturn) {
                read(returnValueAt(index));
                if (ownWide) read(returnValueAt(index, true));
            }
    }
    for (Address address : expr.renderedUndefinedValues())
        note(DecompileStatus::kPartial, "Machine value is undefined or unmodeled", address,
             "ir", DecompileAction::kInspectListing);
    out << "}\n";
    *missing = expr.uncounted();
    return out.str();
}

std::string emitC(const SsaFunction& function, const ControlFlowStructure& structure,
                  const CEmitterOptions& options, DecompileReport* report) try {
    std::set<SsaId> needed;
    const OwnResult own = ownResult(function, options);
    for (unsigned attempt = 0;; ++attempt) {
        DecompileReport current = report ? *report : DecompileReport{};
        std::set<SsaId> missing;
        std::string text = emitAttempt(function, structure, options, own, report ? &current : nullptr, needed, &missing);
        const size_t before = needed.size();
        needed.insert(missing.begin(), missing.end());
        // Each attempt can only add values, so this ends; the bound limits the time.
        if (needed.size() == before || attempt == 4) {
            if (report) {
                *report = std::move(current);
                if (needed.size() != before)
                    report->note(DecompileStatus::kPartial, "Some values have no statement that computes them", function.entry, "ast");
            }
            return text;
        }
    }
} catch (const budget::Exceeded& excess) {
    if (report) report->noteFailure(excess.status(), "C emission", function.entry, "output");
    return {};
}

}  // namespace mint
