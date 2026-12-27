#pragma once

#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "mint/ssa/ssa_function.h"

namespace mint {

/// Operations whose value depends only on their operands, and which can therefore be
/// moved to the point of use without changing what the program computes.
bool isPure(MintOp op);

/// Turns SSA values into C expressions.
///
/// The one rule worth stating is when a value becomes an inline subexpression rather
/// than its own statement. Inlining everything reads better but is not always sound:
/// a load moved past a store reads different memory, and this form does not version
/// memory, so it cannot tell whether that happened. A value is therefore folded into
/// its use only when it has exactly one use and its defining operation is pure.
/// Loads, calls and intrinsics always get a statement of their own and are referred
/// to afterwards by name, which keeps them in the order the machine had them.
/// See limitDepth() for what happens to very deep expressions.
class ExprBuilder {
public:
    /// `pinned` marks the values a copy must not be looked through; it outlives the builder.
    explicit ExprBuilder(const SsaFunction& function, const std::vector<bool>* pinned = nullptr);

    /// Overrides the printed name of a value — used to call the entry value of the
    /// first argument register `a0` rather than `arg_0`, which reads as an offset.
    void setName(SsaId id, const std::string& name) { names_[id] = name; }
    void clearName(SsaId id) { names_.erase(id); }
    void setNumericPointer(SsaId id) { numericPointers_.insert(id); }
    void materialize(SsaId id) { materialized_.insert(id); }
    /// Gives values inside each deep expression a statement of their own, so that neither this program nor a compiler
    /// needs much stack for one. To be called when it is known what is read, and what else has a statement.
    void limitDepth();
    /// `id` is a kUndefined value that the unwinder hands to a landing pad: `text` names
    /// it, in a statement at the start of the pad.
    void setUnwinderValue(SsaId id, const std::string& text) { unwinderValues_[id] = text; materialized_.insert(id); }
    /// The value is declared with a user type whose C conversions differ from the
    /// machine's: reads go through the unsigned type of its storage width.
    void setReinterpreted(SsaId id) { reinterpreted_.insert(id); }

    /// The C type `id` is declared with. Without it every read of the name is cast.
    void setDeclared(SsaId id, const std::string& type);

    /// `id` is `code`, an expression of the C type `type` without effects whose value never changes.
    /// It takes the place of the instruction, and of the name unless that is materialized.
    void setKnown(SsaId id, const std::string& code, const std::string& type);
    bool isKnown(SsaId id) const { return known_.count(id) != 0; }

    /// Renders an address value as a struct field access — `p->field_18` — instead
    /// of `(p + 0x18)`.
    ///
    /// Safe because a load is never re-materialised: it is impure, so it always gets
    /// a statement of its own and happens exactly once, where the machine had it.
    /// Inlining the field expression into several uses would be a different matter —
    /// an intervening store could make the second rendering a different value.
    void setFieldAccess(SsaId addressValue, const std::string& text) {
        fields_[addressValue] = text;
    }

    /// The field text for an address value, or empty when it is not a known field.
    std::string fieldAccess(SsaId addressValue) const {
        const auto found = fields_.find(addressValue);
        return found == fields_.end() ? std::string() : found->second;
    }

    /// `id` is a number a call left on the x87 stack, and its variable holds it as a float or a double:
    /// that is all the callee is known to return.
    void setNarrow(SsaId id, u8 bytes) { narrow_[id] = bytes; }
    /// The bytes of the variable of `id`.
    u8 variableWidth(SsaId id) const;
    /// The number `id` holds in an x87 register as a float or a double of `bytes`.
    std::string narrowed(SsaId id, u8 bytes);

    /// An expression with the bits of `id` at the width of `id`.
    std::string value(SsaId id);
    /// The same for the right side of an assignment, where C converts the type itself.
    std::string assigned(SsaId id);
    /// The low `bytes` of `id` as an unsigned number of that width, for an argument that C does not convert.
    std::string low(SsaId id, u8 bytes);
    /// The value as a test, or its negation, without outer parentheses.
    std::string condition(SsaId id, bool negated);
    /// The number twice as wide whose halves these are, for the right side of an assignment to its unsigned type.
    std::string joined(SsaId high, SsaId low);
    /// value() for a comment: it needs no statement that computes it.
    std::string describe(SsaId id);
    std::string instruction(const SsaInsn& insn);
    std::string name(SsaId id) const;
    /// True when the expression for `id` reads the variable of one of `variables`.
    bool reads(SsaId id, const std::set<SsaId>& variables) const;
    /// Instructions computed inside the text rendered since the last call.
    std::set<Address> takeRendered() { return std::exchange(rendered_, {}); }
    /// Values that were read although their use count says that nothing reads them.
    const std::set<SsaId>& uncounted() const { return uncounted_; }
    const std::vector<Address>& renderedUndefinedValues() const { return renderedUndefinedValues_; }

    /// True when `id` is emitted as its own statement rather than folded into its use.
    bool needsStatement(SsaId id) const;

private:
    /// What is known about the C type of an expression.
    enum class CType : u8 {
        kUnknown,
        kUnsigned,  ///< Unsigned, `width` bytes: at most the width of the value, with the same value.
        kSigned,    ///< Signed, exactly the width of the value.
        kSmall,     ///< Any integer type; never negative and within the width of the value.
    };
    struct Text {
        std::string code;
        CType type = CType::kUnknown;
        u8 width = 0;
        bool cast = false;  ///< The parentheses hold a cast, which binds tighter than any operator.
    };
    static std::string operand(const Text& text);
    /// What a C type says about a value of `width` bytes.
    static Text typed(const std::string& code, const std::string& type, u8 width);
    Text render(SsaId id);
    Text operation(const SsaInsn& insn);
    Text comparison(MintOp op, SsaId a, SsaId b);
    static bool keepsValue(const Text& text) { return text.type == CType::kUnsigned || text.type == CType::kSmall; }
    /// The expression in the unsigned type of `bytes`.
    static std::string unsignedText(const Text& text, unsigned bytes);
    /// The value read as signed, in a type of at least its width. `text` is what render() gives for it.
    std::string signedText(SsaId id, const Text& text) const;
    std::string signedText(SsaId id) { return signedText(id, render(id)); }
    /// `a symbol b`, computed in the unsigned type of `bytes`.
    static std::string arithmetic(const Text& a, const std::string& symbol, const Text& b, unsigned bytes);
    SsaId source(SsaId id) const;
    /// What computes `id`, where that is written inside the expression that reads it.
    const SsaInsn* inlined(SsaId id) const;
    /// The helper for an opcode C has no operator for, with its widths in the name.
    /// docs/user/mint_pseudo_c.h defines each of these.
    std::string helperName(const SsaInsn& insn) const;
    /// Carry, overflow, high-multiply, rotate and bit-count opcodes in plain C.
    /// Empty when the opcode is none of these or its width has no host integer.
    Text bitOperation(const SsaInsn& insn);
    u8 valueWidth(SsaId id) const;

    const SsaFunction& function_;
    std::unordered_set<SsaId> visiting_;
    std::unordered_map<SsaId, std::string> names_;
    std::unordered_map<SsaId, std::string> fields_;
    std::unordered_set<SsaId> numericPointers_;
    std::unordered_set<SsaId> materialized_;
    std::unordered_set<SsaId> reinterpreted_;
    std::vector<Address> renderedUndefinedValues_;
    std::unordered_map<SsaId, std::string> unwinderValues_;
    std::unordered_map<SsaId, Text> declared_;
    std::unordered_map<SsaId, Text> known_;
    std::unordered_map<SsaId, u8> narrow_;
    std::set<SsaId> uncounted_;
    std::set<Address> rendered_;
    const std::vector<bool>* pinned_;
};

}  // namespace mint
