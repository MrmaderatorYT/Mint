#pragma once

#include <string>
#include <vector>
#include "mint/base/status.h"
#include "mint/ir/stack_analysis.h"
#include "mint/ssa/ssa_function.h"
#include "mint/types/data_type_manager.h"

namespace mint {

struct LocalVariableEdit {
    std::string identity;
    std::string name;
    // DTM expression, not an arbitrary C fragment. Empty preserves inference.
    std::string type;
};
struct LocalVariable {
    std::string identity;
    /// The identity of this variable in projects written before `identity` stopped using
    /// SSA numbers. Edits saved under it still apply while the SSA is unchanged.
    std::string former;
    bool is(const std::string& saved) const { return saved == identity || saved == former; }
    std::string name;
    u8 width = 0;
    SsaId value = kNoValue;
    bool stack = false;
    i64 stackOffset = 0;
};

// An identity names the machine definition of a value (instruction, block or entry, and
// storage) and is guarded by a hash of the lifted code. A patch, different lifter, or
// changed control flow invalidates bindings instead of silently applying an old edit to
// an unrelated value. Declaring another function does not.
/// A source variable that debug data places at one address for the whole function.
struct DebugLocal {
    std::string name;
    u64 width = 0;
    /// The base register in IR numbering, or the canonical frame address when invalid.
    Varnode frame = Varnode::invalid();
    i64 offset = 0;
};
/// Names the slots that debug data describes. A slot keeps its generated name when its base is
/// not one proven distance from the entry stack pointer, when the size differs, or when several
/// variables share the bytes: a reused slot is not one source variable.
void nameDebugSlots(const SsaFunction& function, const std::vector<DebugLocal>& debug, StackAnalysis* stack);
std::vector<LocalVariable> localVariables(const SsaFunction& function, const std::vector<DebugLocal>& debug = {});
/// The generated name of every value: `v1c` is computed by the instruction at entry + 0x1c,
/// `v1c_x0` is what that instruction leaves in x0, and `j40_x0` is x0 where paths join at
/// entry + 0x40. Declaring another function or renaming a variable does not change them.
std::vector<std::string> valueNames(const SsaFunction& function);
Status parseLocalVariableEdits(const std::string& text, std::vector<LocalVariableEdit>* out);
std::string serializeLocalVariableEdits(const std::vector<LocalVariableEdit>& edits);
std::string localTypeExpression(const std::string& type);
std::string localCType(const std::string& type);
// The declaration type of a variable that holds machine bits. C `bool` converts
// every stored value to 0 or 1, so it is spelled as its byte, as in cHeader().
std::string localStorageCType(const std::string& type);
Status validateLocalVariableEdit(const SsaFunction& function,const LocalVariable& variable,
                                const DataTypeManager& types,const std::string& name,
                                const std::string& type,
    bool inferredParameter=false);

} // namespace mint
