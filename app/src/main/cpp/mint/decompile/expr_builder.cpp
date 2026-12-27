#include "mint/decompile/expr_builder.h"

#include <algorithm>
#include <cstdio>

#include "mint/ir/ir_op.h"
#include "mint/ir/registers.h"
#include "mint/ssa/ssa_reduce.h"

namespace {
/// C has no `uint128_t`; the compiler builtin is the only spelling for the width a
/// vector register occupies. The ten bytes of an x87 register travel in it as well.
std::string unsignedType(unsigned bytes) {
    return bytes > 8 ? "__uint128_t" : "uint" + std::to_string(bytes * 8) + "_t";
}

std::string signedType(unsigned bytes) {
    return bytes > 8 ? "__int128_t" : "int" + std::to_string(bytes * 8) + "_t";
}

std::string unsignedCast(unsigned bytes, const std::string& expression) {
    return "((" + unsignedType(bytes) + ")" + expression + ")";
}
}  // namespace

namespace mint {
namespace {

const char* symbol(MintOp op) {
    switch (op) {
        case MintOp::kAdd: return "+"; case MintOp::kSub: return "-"; case MintOp::kMul: return "*";
        case MintOp::kAnd: return "&"; case MintOp::kOr: return "|"; case MintOp::kXor: return "^";
        case MintOp::kShl: return "<<"; case MintOp::kShrU: return ">>";
        case MintOp::kEqual: return "=="; case MintOp::kNotEqual: return "!=";
        case MintOp::kLessU: case MintOp::kLessS: return "<";
        case MintOp::kLessEqU: case MintOp::kLessEqS: return "<=";
        default: return nullptr;
    }
}

bool isComparison(MintOp op) {
    return op == MintOp::kEqual || op == MintOp::kNotEqual ||
           op == MintOp::kLessU || op == MintOp::kLessS ||
           op == MintOp::kLessEqU || op == MintOp::kLessEqS;
}

/// So many operations may stand inside each other. Each one needs stack here and in a compiler. The application analyzes
/// on a thread with 1 MB of it, and Clang takes 256 brackets inside each other.
constexpr unsigned kMostNested = 32;

}  // namespace

bool isPure(MintOp op) {
    if (isAtomicMemory(op)) return false;
    switch (op) {
        case MintOp::kLoad:
        case MintOp::kStore:
        case MintOp::kCall:
        case MintOp::kCallInd:
        case MintOp::kIntrinsic:
        case MintOp::kUndefined:
        case MintOp::kAtomicLoad:case MintOp::kAtomicStore:case MintOp::kAtomicExchange:case MintOp::kAtomicAdd:case MintOp::kAtomicCompareExchange:
        case MintOp::kVectorLoad:case MintOp::kVectorStore:
            return false;
        default:
            return !isTerminator(op);
    }
}

ExprBuilder::ExprBuilder(const SsaFunction& function, const std::vector<bool>* pinned)
    : function_(function), pinned_(pinned) {
    // These have no C spelling that names the operand once. A statement of its own
    // keeps nested ones linear in size and evaluates the operand once.
    for (const SsaInsn& insn : function.insns) {
        const bool rotate = insn.op == MintOp::kRotL || insn.op == MintOp::kRotR;
        if (insn.dead || (!rotate && insn.op != MintOp::kClz && insn.op != MintOp::kCtz)) continue;
        for (unsigned slot = 0; slot < (rotate ? 2u : 1u); ++slot) {
            const SsaId id = source(insn.use[slot]);
            if (id < function.values.size() && function.values[id].def == SsaDef::kInsn) materialize(id);
        }
    }
}

SsaId ExprBuilder::source(SsaId id) const {
    static const std::vector<bool> none;
    return copySource(function_, id, pinned_ ? *pinned_ : none);
}

ExprBuilder::Text ExprBuilder::typed(const std::string& code, const std::string& type, u8 width) {
    static const std::unordered_map<std::string, std::pair<CType, u8>> known = {
        {"uint8_t", {CType::kUnsigned, 1}}, {"uint16_t", {CType::kUnsigned, 2}}, {"uint32_t", {CType::kUnsigned, 4}},
        {"uint64_t", {CType::kUnsigned, 8}}, {"__uint128_t", {CType::kUnsigned, 16}}, {"int8_t", {CType::kSigned, 1}},
        {"int16_t", {CType::kSigned, 2}}, {"int32_t", {CType::kSigned, 4}}, {"int64_t", {CType::kSigned, 8}},
        {"bool", {CType::kSmall, 1}}};
    Text text{code};
    text.width = width;
    // A declared float holds its bits, and uintptr_t has the width of the host's pointer.
    if (type == "float" || type == "double" || type == "long double") text.type = CType::kUnsigned;
    else if (type == "uintptr_t") text.type = width == sizeof(u64) ? CType::kUnsigned : CType::kUnknown;
    else if (const auto found = known.find(type); found != known.end() &&
             (found->second.first == CType::kSigned ? found->second.second == width : found->second.second <= width)) {
        text.type = found->second.first;
        text.width = found->second.second;
    }
    return text;
}

void ExprBuilder::setDeclared(SsaId id, const std::string& type) { declared_[id] = typed({}, type, valueWidth(id)); }

void ExprBuilder::setKnown(SsaId id, const std::string& code, const std::string& type) {
    known_[id] = typed(code, type, valueWidth(id));
}

std::string ExprBuilder::name(SsaId id) const {
    id = source(id);
    if (id == kNoValue || id >= function_.values.size()) return "?";
    if (const auto known = known_.find(id); known != known_.end() && !materialized_.count(id)) return known->second.code;
    const auto override = names_.find(id);
    if (override != names_.end()) return override->second;
    const SsaValue& v = function_.values[id];
    if (v.def == SsaDef::kConstant) {
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "0x%llx",
                      static_cast<unsigned long long>(v.storage.offset));
        return buffer;
    }
    if (v.def == SsaDef::kEntry) {
        // An incoming value is worth naming after the register it arrived in: `in_x30`
        // says "the caller's link register", where a bare offset says nothing.
        if (v.storage.space == Space::kRegister) {
            return "in_" + registerName(function_.arch, v.storage.offset, v.storage.size);
        }
        return "in_" + std::to_string(v.storage.offset);
    }
    return "v" + std::to_string(id);
}

bool ExprBuilder::needsStatement(SsaId id) const {
    if (id == kNoValue || id >= function_.values.size()) return false;
    const SsaValue& v = function_.values[id];
    if (v.def != SsaDef::kInsn) return false;
    if (v.uses == 0) return false;
    if (v.defIndex >= function_.insns.size() || (known_.count(id) && !materialized_.count(id))) return false;
    const SsaInsn& definition = function_.insns[v.defIndex];
    const MintOp op = definition.op;
    if (op == MintOp::kCopy && source(id) != id) return false;
    // One use can inline its unknown value. This also avoids printing an
    // unknown input to a pure expression whose result is never rendered.
    return materialized_.count(id) || v.uses > 1 || (op != MintOp::kUndefined && !isPure(op));
}

const SsaInsn* ExprBuilder::inlined(SsaId id) const {
    if (id >= function_.values.size() || known_.count(id) || needsStatement(id)) return nullptr;
    const SsaValue& v = function_.values[id];
    return v.def == SsaDef::kInsn && v.defIndex < function_.insns.size() ? &function_.insns[v.defIndex] : nullptr;
}

void ExprBuilder::limitDepth() {
    std::vector<u8> depths(function_.values.size());  // 0 is not known yet.
    std::vector<SsaId> open;
    for (u32 index = 0; index < function_.insns.size(); ++index) {
        const SsaId root = function_.insns[index].dest;
        if (root >= depths.size() || depths[root] != 0 || function_.values[root].def != SsaDef::kInsn || function_.values[root].defIndex != index) continue;
        open.push_back(root);
        while (!open.empty()) {
            const SsaId id = open.back();
            const SsaInsn& insn = function_.insns[function_.values[id].defIndex];
            const bool first = depths[id] == 0;
            if (first) depths[id] = 2 * kMostNested;  // Nothing waits for itself.
            unsigned most = 0;
            for (SsaId operand : insn.use) {
                operand = source(operand);
                const SsaInsn* inner = inlined(operand);
                if (inner == nullptr) continue;
                if (first && depths[operand] == 0) open.push_back(operand);
                // What one machine instruction does stays together: a division is in the arm that has tested for zero.
                else if (depths[operand] >= 2 * kMostNested || (depths[operand] >= kMostNested && inner->address != insn.address)) materialize(operand);
                else most = std::max<unsigned>(most, depths[operand]);
            }
            if (open.back() != id) continue;
            // The text of a signed number in two registers has the number twice.
            depths[id] = static_cast<u8>(most + (insn.op == MintOp::kDivWideS || insn.op == MintOp::kRemWideS ? 8 : 1));
            open.pop_back();
        }
    }
}

bool ExprBuilder::reads(SsaId id, const std::set<SsaId>& variables) const {
    if (variables.empty()) return false;
    std::vector<SsaId> pending{id};
    std::unordered_set<SsaId> seen;
    while (!pending.empty()) {
        const SsaId at = source(pending.back());
        pending.pop_back();
        if (at >= function_.values.size() || !seen.insert(at).second) continue;
        if (variables.count(at)) return true;
        const SsaValue& v = function_.values[at];
        if (v.def != SsaDef::kInsn || v.defIndex >= function_.insns.size() || known_.count(at) != 0 || needsStatement(at)) continue;
        for (SsaId use : function_.insns[v.defIndex].use) pending.push_back(use);
    }
    return false;
}

namespace {
/// Drops one pair of parentheses around the whole expression.
std::string bare(const std::string& text) {
    if (text.size() < 2 || text.front() != '(' || text.back() != ')' || text.find('"') != std::string::npos) return text;
    int depth = 0;
    for (size_t at = 0; at + 1 < text.size(); ++at) {
        depth += text[at] == '(' ? 1 : text[at] == ')' ? -1 : 0;
        if (depth == 0) return text;
    }
    return text.substr(1, text.size() - 2);
}
}  // namespace

std::string ExprBuilder::value(SsaId id) {
    const Text text = render(id);
    return text.type == CType::kUnsigned && text.width < valueWidth(id) ? unsignedText(text, valueWidth(id)) : text.code;
}

std::string ExprBuilder::assigned(SsaId id) { return bare(render(id).code); }

std::string ExprBuilder::low(SsaId id, u8 bytes) {
    SsaId at = source(id);
    // An extension leaves the low bytes as they were.
    while (at < function_.values.size() && function_.values[at].def == SsaDef::kInsn && function_.values[at].uses != 0 && !needsStatement(at)) {
        const SsaInsn& insn = function_.insns[function_.values[at].defIndex];
        const SsaId inner = source(insn.use[0]);
        if (insn.dest != at || (insn.op != MintOp::kSignExt && insn.op != MintOp::kZeroExt) || inner >= function_.values.size() || valueWidth(inner) < bytes) break;
        at = inner;
    }
    const Text text = render(at);
    // The literal has the type int or unsigned int.
    const bool literal = text.type == CType::kSmall && at < function_.values.size() && function_.values[at].def == SsaDef::kConstant &&
                         function_.values[at].storage.offset <= 0xffffffff;
    return bytes == 4 && literal ? text.code : bare(unsignedText(text, bytes));
}

u8 ExprBuilder::variableWidth(SsaId id) const {
    const auto narrow = narrow_.find(id);
    return narrow == narrow_.end() ? valueWidth(id) : narrow->second;
}

std::string ExprBuilder::narrowed(SsaId id, u8 bytes) {
    const SsaId at = source(id);
    if (valueWidth(id) <= bytes || at >= function_.values.size()) return value(id);
    const std::string to = std::to_string(bytes * 8);
    if (const auto narrow = narrow_.find(at); narrow != narrow_.end() && needsStatement(at))
        return narrow->second == bytes ? name(at) : "op_fconvert" + std::to_string(narrow->second * 8) + "_" + to + "(" + name(at) + ")";
    // Nothing is lost on the way into the register and back.
    if (function_.values[at].def == SsaDef::kInsn && !needsStatement(at)) {
        const SsaInsn& insn = function_.insns[function_.values[at].defIndex];
        if (insn.op == MintOp::kFloatConvert && valueWidth(insn.use[0]) == bytes) return value(insn.use[0]);
    }
    return "op_fconvert80_" + to + "(" + value(id) + ")";
}

std::string ExprBuilder::joined(SsaId high, SsaId low) {
    const unsigned bytes = valueWidth(low), bits = bytes * 8;
    const auto constant = [&](SsaId id, u64* number) {
        id = source(id);
        if (id >= function_.values.size() || function_.values[id].def != SsaDef::kConstant) return false;
        *number = function_.values[id].storage.offset;
        return true;
    };
    u64 upper = 0, lower = 0;
    const bool known = constant(high, &upper);
    if (known && bytes == 4 && constant(low, &lower)) {
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(upper << 32 | (lower & 0xffffffff)));
        return buffer;
    }
    // The type of the lower half is unsigned, so C fills the upper one with zeros. It repeats the sign of a signed one.
    if (known && upper == 0) return bare(unsignedText(render(low), bytes));
    const SsaId top = source(high);
    if (top < function_.values.size() && function_.values[top].def == SsaDef::kInsn && !needsStatement(top)) {
        const SsaInsn& shift = function_.insns[function_.values[top].defIndex];
        if (shift.op == MintOp::kShrS && source(shift.use[0]) == source(low) && constant(shift.use[1], &upper) && upper == bits - 1) return signedText(low);
    }
    const Text text = render(low);
    return "((" + unsignedType(bytes * 2) + ")" + render(high).code + " << " + std::to_string(bits) + ") | " + (keepsValue(text) ? text.code : unsignedText(text, bytes));
}

std::string ExprBuilder::describe(SsaId id) {
    const auto before = uncounted_;
    const auto undefined = renderedUndefinedValues_.size();
    std::string text = value(id);
    uncounted_ = before;
    renderedUndefinedValues_.resize(undefined);
    return text;
}

std::string ExprBuilder::condition(SsaId id, bool negated) {
    const SsaId at = source(id);
    if (negated && at < function_.values.size() && function_.values[at].def == SsaDef::kInsn && !needsStatement(at)) {
        const SsaInsn& test = function_.insns[function_.values[at].defIndex];
        const auto inverse = [&](MintOp op, unsigned a, unsigned b) { return bare(comparison(op, test.use[a], test.use[b]).code); };
        switch (test.op) {
            case MintOp::kEqual: return inverse(MintOp::kNotEqual, 0, 1);
            case MintOp::kNotEqual: return inverse(MintOp::kEqual, 0, 1);
            case MintOp::kLessU: return inverse(MintOp::kLessEqU, 1, 0);
            case MintOp::kLessS: return inverse(MintOp::kLessEqS, 1, 0);
            case MintOp::kLessEqU: return inverse(MintOp::kLessU, 1, 0);
            case MintOp::kLessEqS: return inverse(MintOp::kLessS, 1, 0);
            default: break;
        }
    }
    if (at < function_.values.size() && function_.values[at].def == SsaDef::kConstant && !names_.count(at))
        return (function_.values[at].storage.offset != 0) != negated ? "0x1" : "0x0";
    const std::string text = value(id);
    if (!negated) return bare(text);
    return text == name(id) ? "!" + text : "!(" + bare(text) + ")";
}

ExprBuilder::Text ExprBuilder::render(SsaId id) {
    id = source(id);
    if (id == kNoValue || id >= function_.values.size()) return {"/*invalid*/0"};
    const SsaValue& v = function_.values[id];
    const u8 width = valueWidth(id);
    if (v.def == SsaDef::kConstant) {
        Text text{name(id)};
        if (!names_.count(id) && width <= 8 && (width == 8 || v.storage.offset >> (width * 8) == 0)) text.type = CType::kSmall;
        return text;
    }
    const bool statement = needsStatement(id);
    if (const auto known = known_.find(id); known != known_.end() && !statement) return known->second;
    if (v.def == SsaDef::kEntry || v.def == SsaDef::kPhi || statement) {
        if (v.uses == 0) uncounted_.insert(id);
        if (reinterpreted_.count(id)) return {unsignedCast(width, name(id)), CType::kUnsigned, width, true};
        // Machine address arithmetic counts bytes, not C pointed-to elements.
        if (numericPointers_.count(id)) return {"((uintptr_t)" + name(id) + ")", width == 8 ? CType::kUnsigned : CType::kUnknown, width, true};
        const auto declared = declared_.find(id);
        if (const auto narrow = narrow_.find(id); narrow != narrow_.end())
            return {"op_fconvert" + std::to_string(narrow->second * 8) + "_80(" + name(id) + ")", CType::kUnsigned, width};
        if (declared == declared_.end()) return {name(id)};
        return {name(id), declared->second.type, declared->second.width};
    }
    if (v.defIndex >= function_.insns.size()) return {name(id)};
    const SsaInsn& insn = function_.insns[v.defIndex];
    // Another value of a call or an intrinsic, or an effect, exists only after its statement.
    if (insn.dest != id || (v.uses == 0 && insn.op != MintOp::kUndefined && !isPure(insn.op))) {
        uncounted_.insert(id);
        return {name(id)};
    }
    // An uncounted computation would be written again at every use.
    if (v.uses == 0 && insn.op != MintOp::kUndefined) uncounted_.insert(id);
    // A cycle can only be reached through a phi, which is handled above, and limitDepth() has cut what is counted. The
    // guard stays: an expression that contains itself, or a deep one that is not counted, would end the program.
    if (visiting_.size() >= 3 * kMostNested || !visiting_.insert(id).second) {
        uncounted_.insert(id);
        return {name(id)};
    }
    Text result = operation(insn);
    visiting_.erase(id);
    return result;
}

/// The expression as an operand inside parentheses of its own.
std::string ExprBuilder::operand(const Text& text) { return text.cast ? bare(text.code) : text.code; }

std::string ExprBuilder::unsignedText(const Text& text, unsigned bytes) {
    return text.type == CType::kUnsigned && text.width == bytes ? text.code : unsignedCast(bytes, text.code);
}

std::string ExprBuilder::signedText(SsaId id, const Text& text) const {
    const u8 width = valueWidth(id);
    const SsaId at = source(id);
    if (text.type == CType::kSigned) return text.code;
    if (text.type == CType::kSmall && at < function_.values.size() && function_.values[at].def == SsaDef::kConstant) {
        const u64 bits = function_.values[at].storage.offset, sign = u64{1} << (width * 8 - 1);
        if (!(bits & sign)) return text.code;
        const u64 magnitude = (~bits + 1) & (sign - 1);
        if (magnitude != 0) {  // The lowest value has no literal.
            char buffer[32];
            std::snprintf(buffer, sizeof(buffer), "-0x%llx%s", static_cast<unsigned long long>(magnitude), magnitude > 0x7fffffff ? "LL" : "");
            return buffer;
        }
    }
    return "(" + signedType(width) + ")" + text.code;
}

std::string ExprBuilder::arithmetic(const Text& a, const std::string& symbol, const Text& b, unsigned bytes) {
    const auto exact = [&](const Text& text) { return text.type == CType::kUnsigned && text.width == bytes; };
    const auto cast = [&](const Text& text) { return "(" + unsignedType(bytes) + ")" + text.code; };
    // One operand of the unsigned type gives the other one that type too.
    const bool neither = keepsValue(a) && !exact(a) && keepsValue(b) && !exact(b);
    return "(" + (keepsValue(a) && !neither ? operand(a) : cast(a)) + " " + symbol + " " + (keepsValue(b) ? operand(b) : cast(b)) + ")";
}

ExprBuilder::Text ExprBuilder::comparison(MintOp op, SsaId a, SsaId b) {
    const u8 width = valueWidth(a);
    const auto literal = [&](SsaId id) {
        id = source(id);
        return id < function_.values.size() && function_.values[id].def == SsaDef::kConstant;
    };
    // A constant reads better on the right.
    std::string sign = symbol(op);
    if (op != MintOp::kEqual && op != MintOp::kNotEqual && literal(a) && !literal(b)) {
        std::swap(a, b);
        sign[0] = '>';
    }
    if (op == MintOp::kLessS || op == MintOp::kLessEqS)
        return {"(" + signedText(a) + " " + sign + " " + signedText(b) + ")", CType::kSmall, 1};
    const Text left = render(a), right = render(b);
    const auto side = [&](const Text& text) { return keepsValue(text) ? operand(text) : "(" + unsignedType(width) + ")" + text.code; };
    return {"(" + side(left) + " " + sign + " " + side(right) + ")", CType::kSmall, 1};
}

ExprBuilder::Text ExprBuilder::operation(const SsaInsn& insn) {
    rendered_.insert(insn.address);
    if (insn.op == MintOp::kUndefined) {
        const auto handed = unwinderValues_.find(insn.dest);
        if (handed != unwinderValues_.end()) return {handed->second};
        renderedUndefinedValues_.push_back(insn.address);
        return {"op_undefined()"};
    }
    if (insn.op == MintOp::kCopy) return render(insn.use[0]);
    if (const auto known = known_.find(insn.dest); known != known_.end()) return known->second;
    const u8 width = valueWidth(insn.dest);
    // Integer promotions otherwise evaluate an inlined 8/16-bit result as
    // signed int. Evaluate in an unsigned type and retain the machine width at
    // the result, even when no declaration stands between this op and its use.
    const u8 evalWidth = std::max<u8>(width, 4);
    const auto integerResult = [&](const std::string& expression) {
        return Text{width == evalWidth ? expression : unsignedCast(width, expression), CType::kUnsigned, width, width != evalWidth};
    };
    if (isComparison(insn.op)) return comparison(insn.op, insn.use[0], insn.use[1]);
    if (insn.op == MintOp::kLoad || insn.op == MintOp::kVectorLoad) {
        // A recovered field reads as itself; the cast and the arithmetic are what
        // the field name replaces.
        const std::string field = fieldAccess(insn.use[0]);
        if (!field.empty()) return {field};
    }
    if (const Text exact = bitOperation(insn); !exact.code.empty()) return exact;

    const Text ta = render(insn.use[0]), tb = render(insn.use[1]);
    const auto wide = [&](const Text& text, unsigned slot) {
        const u8 full = valueWidth(insn.use[slot]);
        return text.type == CType::kUnsigned && text.width < full ? unsignedText(text, full) : text.code;
    };
    const std::string a = wide(ta, 0), b = wide(tb, 1);
    if (insn.op == MintOp::kNeg || insn.op == MintOp::kNot) {
        const char operation = insn.op == MintOp::kNeg ? '-' : '~';
        return integerResult("(" + std::string(1, operation) + unsignedText(ta, evalWidth) + ")");
    }
    if (insn.op == MintOp::kFloatConvert && narrow_.count(source(insn.use[0])) != 0) return {narrowed(insn.use[0], width), CType::kUnsigned, width};
    if (insn.op == MintOp::kLoad || insn.op == MintOp::kVectorLoad) {
        if (width == 16) return {"op_vload(" + a + ")", CType::kUnsigned, 16};
        if (width > 8) return {"op_fload80(" + a + ")", CType::kUnsigned, width};
        return {"*(" + unsignedType(width) + "*)" + a, CType::kUnsigned, width};
    }
    if(insn.op==MintOp::kAtomicLoad)return {"__atomic_load_n(("+unsignedType(valueWidth(insn.dest))+"*)(uintptr_t)("+a+"), __ATOMIC_ACQUIRE)"};
    if(insn.op==MintOp::kAtomicAnd || insn.op==MintOp::kAtomicOr || insn.op==MintOp::kAtomicXor) {
        const auto operation=insn.op==MintOp::kAtomicAnd?"and":insn.op==MintOp::kAtomicOr?"or":"xor";
        return {std::string("__atomic_fetch_")+operation+"(("+unsignedType(valueWidth(insn.dest))+"*)(uintptr_t)("+a+"), "+b+", __ATOMIC_SEQ_CST)"};
    }
    if(insn.op==MintOp::kAtomicExchange || insn.op==MintOp::kAtomicAdd)return {std::string(insn.op==MintOp::kAtomicExchange?"__atomic_exchange_n((":"__atomic_fetch_add((")+unsignedType(valueWidth(insn.dest))+"*)(uintptr_t)("+a+"), "+b+", __ATOMIC_SEQ_CST)"};
    if (insn.op == MintOp::kSelect) {
        const Text tc = render(insn.use[2]);
        const auto exact = [&](const Text& text) { return text.type == CType::kUnsigned && text.width == width; };
        const auto arm = [&](const Text& text) { return keepsValue(text) ? operand(text) : "(" + unsignedType(width) + ")" + text.code; };
        const bool typed = width >= 4 && (exact(tb) || exact(tc) || !keepsValue(tb) || !keepsValue(tc));
        return {"(" + operand(ta) + " ? " + arm(tb) + " : " + arm(tc) + ")", typed ? CType::kUnsigned : CType::kSmall, width};
    }
    // Shift counts are reduced modulo the destination bit width before the C
    // shift. Every lifter already masks, but raw IR and plugin-built IR do not
    // have to, and a C shift with an unreduced count is undefined for the host.
    const auto shiftCount = [&]() -> std::string {
        const SsaId count = source(insn.use[1]);
        const unsigned bits = unsigned(width) * 8;
        if (count < function_.values.size() && function_.values[count].def == SsaDef::kConstant && tb.type == CType::kSmall)
            return std::to_string(function_.values[count].storage.offset % bits);
        return "(" + b + " & " + std::to_string(bits - 1) + ")";
    };
    if (insn.op == MintOp::kShrS) {
        // The opcode interprets these bits as signed even if the ABI argument
        // or temporary is unsigned. The result returns to the same bit width.
        // A literal is an int, and the count may exceed its width.
        const std::string shifted = ta.type == CType::kSmall ? "(" + signedType(width) + ")" + ta.code : signedText(insn.use[0], ta);
        return {unsignedCast(width, "(" + shifted + " >> " + shiftCount() + ")"), CType::kUnsigned, width, true};
    }
    // Division and remainder are written in C rather than kept as helpers: the
    // helper name alone made the emitted unit fail to compile. The host traps
    // where the machine traps — a zero divisor, and INT_MIN / -1 for the signed
    // forms — and nothing here invents a result for those.
    if (insn.op == MintOp::kDivU || insn.op == MintOp::kRemU)
        return integerResult(arithmetic(ta, insn.op == MintOp::kDivU ? "/" : "%", tb, evalWidth));
    if (insn.op == MintOp::kDivS || insn.op == MintOp::kRemS) {
        // Sign-extend each operand from its own width first: the operand type is
        // unsigned, so a plain cast would read 0xFF as 255, not -1.
        const auto signedOperand = [&](SsaId id, const Text& operand) {
            const std::string text = signedText(id, operand);
            return valueWidth(id) == evalWidth ? text : "(" + signedType(evalWidth) + ")" + text;
        };
        return integerResult(unsignedCast(evalWidth, "(" + signedOperand(insn.use[0], ta) + " " +
                             (insn.op == MintOp::kDivS ? "/" : "%") + " " + signedOperand(insn.use[1], tb) + ")"));
    }
    if (insn.op == MintOp::kDivWideU || insn.op == MintOp::kRemWideU ||
        insn.op == MintOp::kDivWideS || insn.op == MintOp::kRemWideS) {
        // Wide divide: the dividend is the (high:low) pair, twice the destination
        // width, so only a doubled host type holds it. The quotient keeps the
        // destination width; a target that raises #DE when it does not fit is
        // still a host truncation here, never a silently widened value.
        const bool signedWide = insn.op == MintOp::kDivWideS || insn.op == MintOp::kRemWideS;
        const bool remainder = insn.op == MintOp::kRemWideU || insn.op == MintOp::kRemWideS;
        const std::string wideType = signedWide ? "__int128" : "unsigned __int128";
        const std::string narrow = signedWide ? signedType(width) : unsignedType(width);
        // Concatenate in the unsigned doubled type first: shifting a negative
        // signed value is implementation-defined in C. A signed dividend is then
        // sign-extended from twice the width by subtracting 2^bits where the sign
        // bit is set, which keeps the conversion value-preserving.
        const std::string concatenated = "((((unsigned __int128)" + unsignedText(tb, width) +
            " << " + std::to_string(unsigned(width) * 8) + ") | (unsigned __int128)" +
            unsignedText(ta, width) + "))";
        const unsigned bits = unsigned(width) * 16;
        const std::string dividend = !signedWide || bits == 128
            ? (signedWide ? "((__int128)" + concatenated + ")" : concatenated)
            : "((__int128)" + concatenated + " - (__int128)(((unsigned __int128)" + concatenated +
              " >> " + std::to_string(bits - 1) + ") & 1) * (__int128)(((unsigned __int128)1) << " +
              std::to_string(bits) + "))";
        const std::string quotient = "(" + dividend + (remainder ? " % " : " / ") + "(" + wideType +
            ")(" + narrow + ")" + unsignedText(render(insn.use[2]), width) + ")";
        return {unsignedCast(width, quotient), CType::kUnsigned, width};
    }
    if (insn.op == MintOp::kSignExt) {
        // SSA stores bits. Only the conversion reads the source as signed.
        return {unsignedCast(width, signedText(insn.use[0], ta)), CType::kUnsigned, width, true};
    }
    // The value is the same; the reader widens it where the type matters.
    if (insn.op == MintOp::kZeroExt)
        return keepsValue(ta) ? ta : Text{unsignedCast(valueWidth(insn.use[0]), ta.code), CType::kUnsigned, valueWidth(insn.use[0]), true};
    if (insn.op == MintOp::kTrunc && ta.type == CType::kUnsigned && ta.width <= width) return ta;
    if (insn.op == MintOp::kTrunc) return {unsignedCast(width, ta.code), CType::kUnsigned, width, true};
    const auto typedOperand = [&](const Text& text) {
        return text.type == CType::kUnsigned && text.width == evalWidth ? operand(text) : "(" + unsignedType(evalWidth) + ")" + text.code;
    };
    if (insn.op == MintOp::kShl) return integerResult("(" + typedOperand(ta) + " << " + shiftCount() + ")");
    if (insn.op == MintOp::kShrU) {
        // A promoted operand is not negative, so the shift brings in zeros.
        if (width < 4 && keepsValue(ta)) return {"(" + operand(ta) + " >> " + shiftCount() + ")", CType::kSmall, width};
        return integerResult("(" + typedOperand(ta) + " >> " + shiftCount() + ")");
    }
    if (const char* op = symbol(insn.op)) {
        const bool bitwise = insn.op == MintOp::kAnd || insn.op == MintOp::kOr || insn.op == MintOp::kXor;
        if (width < 4 && keepsValue(ta) && keepsValue(tb)) {
            if (bitwise) return {"(" + operand(ta) + " " + op + " " + operand(tb) + ")", CType::kSmall, width};
            // Neither the sum nor the difference leaves int, and the cast reduces it.
            if (insn.op != MintOp::kMul || width == 1) return integerResult("(" + operand(ta) + " " + op + " " + operand(tb) + ")");
        }
        // Adding a negative constant is a subtraction.
        const SsaId right = source(insn.use[1]);
        if (width <= 8 && (insn.op == MintOp::kAdd || insn.op == MintOp::kSub) && tb.type == CType::kSmall &&
            right < function_.values.size() && function_.values[right].def == SsaDef::kConstant) {
            const u64 bits = function_.values[right].storage.offset, sign = u64{1} << (width * 8 - 1);
            const u64 magnitude = (~bits + 1) & (sign - 1);
            if ((bits & sign) && magnitude != 0) {
                char buffer[32];
                std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(magnitude));
                return integerResult(arithmetic(ta, insn.op == MintOp::kAdd ? "-" : "+", {buffer, CType::kSmall, width}, evalWidth));
            }
        }
        return integerResult(arithmetic(ta, op, tb, evalWidth));
    }
    if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) return {"call(" + a + ")"};

    // Everything with no operator spelling — floating point and vector operations —
    // becomes a named helper rather than a bare identifier. Returning the destination's name here was silently
    // producing C that referenced a variable nothing declared or assigned.
    std::string call = helperName(insn) + "(";
    const unsigned arity = opInfo(insn.op).sources;
    for (unsigned slot = 0; slot < arity; ++slot) {
        if (slot != 0) call += ", ";
        call += slot == 0 ? a : slot == 1 ? b : value(insn.use[2]);
    }
    const bool test = insn.op == MintOp::kFloatEqual || insn.op == MintOp::kFloatLess || insn.op == MintOp::kFloatUnordered;
    return {call + ")", test ? CType::kSmall : width == x86::kStSize ? CType::kUnsigned : CType::kUnknown, width};
}

std::string ExprBuilder::helperName(const SsaInsn& insn) const {
    std::string name = "op_" + std::string(opName(insn.op));
    const auto bits = [](u8 bytes) { return std::to_string(unsigned(bytes) * 8); };
    const std::string from = bits(valueWidth(insn.use[0])), to = bits(valueWidth(insn.dest));
    switch (insn.op) {
        case MintOp::kFloatAdd: case MintOp::kFloatSub: case MintOp::kFloatMul: case MintOp::kFloatDiv:
        case MintOp::kFloatSqrt: case MintOp::kFloatAbs: case MintOp::kFloatNeg: case MintOp::kFloatCmp:
        case MintOp::kFloatEqual: case MintOp::kFloatLess: case MintOp::kFloatUnordered: case MintOp::kFloatFma:
        case MintOp::kFloatRound:
            return name + from;
        case MintOp::kIntToFloat: case MintOp::kIntToFloatU: case MintOp::kFloatConvert:
            return name + from + "_" + to;
        case MintOp::kFloatToInt: case MintOp::kFloatToIntU:
            // Out-of-range inputs give a different integer on every target.
            name += from + "_" + to;
            switch (function_.arch) {
                case Arch::kX86_64: case Arch::kX86_32: return name + "_x86";
                case Arch::kRiscV64: case Arch::kRiscV32: return name + "_riscv";
                default: return name + "_arm";
            }
        default: return insn.laneWidth ? name + bits(insn.laneWidth) : name;
    }
}

ExprBuilder::Text ExprBuilder::bitOperation(const SsaInsn& insn) {
    switch (insn.op) {
        case MintOp::kCarryAdd: case MintOp::kBorrowSub: case MintOp::kOverflowAdd: case MintOp::kOverflowSub:
        case MintOp::kMulHiU: case MintOp::kMulHiS: case MintOp::kRotL: case MintOp::kRotR: case MintOp::kPopCount:
        case MintOp::kClz: case MintOp::kCtz: case MintOp::kByteSwap: case MintOp::kBitReverse: break;
        default: return {};
    }
    const u8 width = valueWidth(insn.dest);
    const u8 operand = valueWidth(insn.use[0]);
    if (operand == 0 || operand > 8 || width > 8) return {};
    const unsigned bits = unsigned(operand) * 8;
    // Rendering an operand twice would double the time with each operation inside it.
    const Text first = render(insn.use[0]);
    const std::string a = unsignedText(first, operand);
    const bool wide = operand == 8;
    const auto result = [&](const std::string& expression) { return Text{unsignedCast(width, expression), CType::kUnsigned, width, true}; };
    const auto test = [&](const std::string& expression) { return Text{expression, CType::kSmall, width}; };
    const auto second = [&] { return unsignedText(render(insn.use[1]), operand); };
    switch (insn.op) {
        // a + b carries out exactly when a exceeds the distance left above b.
        case MintOp::kCarryAdd: return test("(" + a + " > " + unsignedCast(operand, "(~" + second() + ")") + ")");
        case MintOp::kBorrowSub: return test("(" + a + " < " + second() + ")");
        case MintOp::kOverflowAdd:
        case MintOp::kOverflowSub: {
            // The exact result fits the signed width when biasing it by half the
            // range leaves no bits above that width.
            const std::string exact = wide ? "__int128" : "int64_t";
            const std::string half = wide ? "((__int128)1 << 63)" : "((int64_t)1 << " + std::to_string(bits - 1) + ")";
            return test("(((" + std::string(wide ? "unsigned __int128" : "uint64_t") + ")((" + exact + ")" + signedText(insn.use[0], first) +
                        (insn.op == MintOp::kOverflowAdd ? " + " : " - ") + "(" + exact + ")" + signedText(insn.use[1]) + " + " +
                        half + ") >> " + std::to_string(bits) + ") != 0)");
        }
        case MintOp::kMulHiU:
        case MintOp::kMulHiS: {
            const bool isSigned = insn.op == MintOp::kMulHiS;
            const std::string doubled = isSigned ? (wide ? "__int128" : "int64_t") : (wide ? "unsigned __int128" : "uint64_t");
            const auto factor = [&](SsaId id, const Text& text) {
                return "(" + doubled + ")" + (isSigned ? signedText(id, text) : unsignedText(text, operand));
            };
            return result("((" + factor(insn.use[0], first) + " * " + factor(insn.use[1], render(insn.use[1])) + ") >> " + std::to_string(bits) + ")");
        }
        case MintOp::kRotL:
        case MintOp::kRotR: {
            const std::string b = value(insn.use[1]), mask = std::to_string(bits - 1);
            const std::string count = "((uint32_t)" + b + " & " + mask + ")";
            const std::string rest = "((0u - (uint32_t)" + b + ") & " + mask + ")";
            const bool left = insn.op == MintOp::kRotL;
            return result("((" + a + " << " + (left ? count : rest) + ") | (" + a + " >> " + (left ? rest : count) + "))");
        }
        case MintOp::kPopCount: return result("__builtin_popcountll(" + a + ")");
        // The builtins are undefined at zero; the opcode counts the whole width there.
        case MintOp::kClz:
            return result("(" + a + " ? __builtin_clzll(" + a + ") - " + std::to_string(64 - bits) + " : " + std::to_string(bits) + ")");
        case MintOp::kCtz:
            return result("(" + a + " ? __builtin_ctzll(" + a + ") : " + std::to_string(bits) + ")");
        case MintOp::kByteSwap:
            if (operand == 1) return {};
            return result("__builtin_bswap" + std::to_string(bits) + "(" + a + ")");
        // A Clang builtin; other compilers have no spelling for it.
        default: return result("__builtin_bitreverse" + std::to_string(bits) + "(" + a + ")");
    }
}

u8 ExprBuilder::valueWidth(SsaId id) const {
    if (id == kNoValue || id >= function_.values.size()) return 8;
    return function_.values[id].storage.size;
}

std::string ExprBuilder::instruction(const SsaInsn& insn) { return bare(operation(insn).code); }

}  // namespace mint
