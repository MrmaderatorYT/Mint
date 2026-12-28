#pragma once

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "mint/analysis/function_result.h"
#include "mint/analysis/interprocedural_prototypes.h"
#include "mint/analysis/kept_registers.h"
#include "mint/analysis/user_prototype.h"
#include "mint/base/status.h"
#include "mint/ir/ir_function.h"
#include "mint/ir/memory_contract.h"
#include "mint/ssa/ssa_function.h"
#include "mint/types/data_type_manager.h"

namespace mint {

/// The argument registers of a calling convention as whole storage units: the integer
/// registers in order, then the floating-point registers. Masks count these entries.
struct ArgumentLayout {
    std::string convention;
    std::vector<Varnode> units;
    u32 integers = 0;     ///< How many entries are integer registers.
    u8 word = 0;          ///< Bytes of an integer register and of a stack slot. Zero: no such convention.
    bool shared = false;  ///< Windows x64: integer and floating-point entry n are the same argument.
    bool pairs = false;   ///< AAPCS32: a 64-bit argument starts at an even register.
    bool local = false;   ///< The compiler's own choice for a function local to its file.
    bool unnamedOnStack = false;  ///< See UserPrototype.
    u32 stack = 0;        ///< Where the first word on the stack lies, from the stack pointer that the callee gets.
    bool packed = false;  ///< AAPCS32 with floating-point registers: one entry behind the integers can hold
                          ///< several arguments, see VfpParts.
    Varnode number;       ///< Where only a function with such a choice returns a floating-point value.
};
ArgumentLayout argumentLayout(Arch arch, bool windowsAbi, const std::string& convention);
/// The registers to look at. x86-32 passes nothing in one, and ARM without a convention for them nothing in a
/// floating-point one, except to a function that only its own file calls: there the compiler chooses them itself.
ArgumentLayout evidenceLayout(Arch arch, bool windowsAbi, const std::string& convention);
/// The register of a floating-point result: the one of the first such argument. Invalid where there is none.
Varnode floatingResultRegister(const ArgumentLayout& layout);

/// What is known about the arguments of a function nobody declared. The masks count the registers
/// of evidenceLayout().
struct CalleeSignature {
    enum class Source : u8 {
        kNone,      ///< Nothing.
        kCode,      ///< Its own code reads these arguments.
        kContract,  ///< A reviewed library contract counts them.
    };
    Source source = Source::kNone;
    u32 read = 0;         ///< Argument registers it uses.
    u32 single = 0;       ///< The part of `read` that is a four-byte floating-point value.
    u32 vectors = 0;      ///< The part of `read` that is more than a scalar.
    VfpParts parts;       ///< Instead of these two, where the layout is packed. `read` has the registers they lie in.
    u32 open = 0;         ///< Registers that also reach code nobody looked at.
    u32 passedBack = 0;   ///< Registers it can leave alone where its result lies. An argument if a caller reads that result.
    u32 stackWords = 0;   ///< Words it loads from its stack arguments.
    bool openStack = false;  ///< Its stack arguments also reach code nobody looked at. So there can be more of them.
    bool taken = false;   ///< Only the bytes that an unknown function takes off the stack say how many words there are.
    bool variadic = false;
    bool keeps = false;   ///< It puts every register it uses into its frame first, as unoptimized code does.
    bool more = false;    ///< It can load stack words behind the counted ones.
    bool list = false;    ///< It takes the address of the one right behind them, as `va_start` does where unnamed arguments are on the stack.
    bool foreign = false; ///< Not a function of this image, so its file does not decide how it is called. It can
                          ///< get arguments in the registers of `open` only.
    /// The callee takes this many bytes of arguments off the stack. So it has them, whether it reads them or not.
    /// `all`: one that does so takes all of them, as on 32-bit Windows.
    void takes(u32 bytes, bool all);
};
using CalleeSignatureResolver = std::function<CalleeSignature(Address)>;

/// What one function says about its own arguments and its result. A register that still holds its
/// entry value at a call is an argument if the callee of that call reads it.
struct SignatureFacts {
    /// `used`: those that hold a result behind the call. `between`: those in front of one that is written for it.
    /// `aligned`: those of them that an unnamed 64-bit argument can leave out. `waited`: other calls came first, which
    /// leave these registers alone. A callee that reads them gets an argument, and any other says nothing.
    struct Passed { Address target = 0; u32 registers = 0; u32 used = 0; u32 between = 0; u32 aligned = 0; bool waited = false; };
    struct Pushed { Address target = 0; u32 registers = 0; u32 word = 0; };
    struct Handed { Address target = 0; u32 from = 0; u32 to = 0; u8 over = 0; bool whole = false; u8 most = 16; };
    /// `taken`: an unknown target takes this many words off the stack, which are all that it gets. Zero: nobody knows.
    struct HandedStack { Address target = 0; u32 word = 0; u32 taken = 0; };
    struct Unnamed { Address call = 0; u32 registers = 0; };
    /// The instruction at `write` puts a value into the register `unit` that only calls read. The one at `call` can be the reader.
    struct Shared { Address write = 0; Address call = 0; u32 unit = 0; };
    CalleeSignature own;
    std::vector<Passed> passed;
    std::vector<Pushed> pushed;  ///< The same for a stack word of the callee.
    std::vector<Handed> handed;  ///< Floating-point registers whose value a callee gets, behind its first `over` bytes.
    std::vector<FunctionPrototypeEvidence::HandedPart> handedParts;  ///< The same for a packed layout.
    std::vector<HandedStack> handedStack;  ///< Jumps that leave the stack arguments to their target, see FunctionPrototypeEvidence.
    bool packed = false;
    std::vector<Unnamed> unnamed;  ///< Registers that can hold unnamed arguments of a library function.
    std::vector<Shared> shared;  ///< What such a value is computed from is used, whichever call reads it.
    ResultKind returned = ResultKind::kUnknown;  ///< What a declaration or a contract says.
    std::optional<ResultEvidence> result;        ///< What the code says.
    SecondResult second;                         ///< The part of it that inferCallSignatures() finds.
};

/// Follows the registers and the stack words a function passes on. `facts` answers for one function at a time and is
/// asked for a bounded number of them; what lies behind that bound stays in `open` and `openStack`.
CalleeSignature resolveCalleeSignature(Address function, const std::function<SignatureFacts(Address)>& facts);
/// The same for the result: a function can return what its last call returns.
ResultKind resolveResultKind(Address function, const std::function<SignatureFacts(Address)>& facts);

/// The facts a declaration, a library contract or the code of a function gives.
SignatureFacts declaredSignature(const UserPrototype& prototype, const ArgumentLayout& layout, Arch arch,
                                 const std::function<Status(const std::string&, DataTypeLayout*)>& typeLayouts);
SignatureFacts contractSignature(const MemoryContract& contract, const ArgumentLayout& layout);

/// The signature one call is shown with. The types are the storage the arguments travel in: words
/// and floating-point registers. A register does not say more.
struct CallSignature {
    enum class Source : u8 {
        kSite,      ///< Only what is written for the call. There can be more arguments.
        kCallee,    ///< The code of the callee reads them.
        kContract,
        kDeclared,  ///< A variadic declaration, continued by what is written for the call.
        kStack,     ///< The callee takes the arguments off the stack. Nobody looked for others in registers.
    };
    Source source = Source::kSite;
    UserPrototype prototype;
    size_t named = 0;       ///< Parameters in front of the ellipsis.
    bool complete = false;  ///< No other register is an argument.
    bool more = false;      ///< There can be arguments behind the shown ones.
    bool passing = false;   ///< The only sign of `more` is a register this function never wrote.
    bool list = false;      ///< See CalleeSignature. Then a format can say what the others are.
    bool goesOn = false;    ///< Only the stack can hold another argument, and nobody knows how many words the callee gets.
    bool ambiguousPair = false;  ///< AAPCS32: r2 and r3 can also be separate arguments following r1.
};
/// The signatures of the calls without a full declaration, by the address of the call.
struct CallSignatures {
    ArgumentLayout layout;
    std::map<Address, CallSignature> calls;
    /// The function itself, as its callers show it. Without a value when it is declared or nothing is known.
    std::optional<CallSignature> own;
    bool unknown = false;  ///< It has no declaration, and nobody knows its parameters. It can lead to another library, for example.
    /// The results of the functions that are called or jumped to directly, by their address. Declared ones too.
    std::map<Address, ResultKind> returned;
    std::function<std::string(Address)> texts;  ///< See CallSignatureOptions.
    SecondResult second;  ///< What the function itself leaves in the second register of a result.
};

struct CallSignatureOptions {
    std::string convention;  ///< The one the container declares; empty selects the default.
    bool unnamedOnStack = false;  ///< See UserPrototype.
    std::function<UserPrototype(Address)> prototypes;
    std::function<Status(const std::string&, DataTypeLayout*)> typeLayouts;
    CalleeSignatureResolver callees;
    std::function<ResultKind(Address)> results;
    /// A text of any length as a literal, for an argument that has to be one. Empty: there is no text at the address.
    std::function<std::string(Address)> texts;
    std::function<CallEffect(Address, u64 always, u64 ifCheck)> effects;
    bool takesAll = false;   ///< A callee that takes arguments off the stack takes all of them, as on 32-bit Windows.
};

/// Notes the registers that the calls of `function` leave alone for the code behind them and for its caller.
/// What it returns is declared, or `results` knows it. See bindKeptRegisters().
void bindKeptRegisters(IrFunction* function, const CallSignatureOptions& options);

/// Finds the arguments of every call without a declaration and makes their registers explicit
/// uses of the call, as `bindCallInputs` does for the declared ones, whose inputs are set already.
/// The function is normalized and not simplified. `facts` receives what the calls say about the
/// arguments of the function itself. Without a declaration of its own its result is expected.
CallSignatures inferCallSignatures(IrFunction* function, const CallSignatureOptions& options, SignatureFacts* facts = nullptr);

/// Names the registers of a result nobody declared. Its last call can leave the result there, and
/// then no instruction of the function mentions them. `others` can be invalid.
void expectResult(IrFunction* function, const std::vector<Varnode>& others = {});

/// Adds what the body reads of its own arguments and how it leaves a result. The calls of `body`
/// name their inputs.
void readOwnSignature(const SsaFunction& body, const std::string& convention, SignatureFacts* facts, const FormatCalls& formats = {});
/// What one call of a library function with a format takes when the format is `literal`. Without a literal: the
/// arguments that every call has, and the format is the last of them. No value when nobody can tell.
std::optional<AbiModel> formatCall(const MemoryContract& contract, const std::string* literal, const ArgumentLayout& layout, Arch arch, ByteOrder order);

}  // namespace mint
