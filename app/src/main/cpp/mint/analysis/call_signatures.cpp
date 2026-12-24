#include "mint/analysis/call_signatures.h"

#include <algorithm>

#include "mint/analysis/abi_model.h"
#include "mint/analysis/interprocedural_prototypes.h"
#include "mint/ir/call_arguments.h"
#include "mint/ir/registers.h"

namespace mint {
namespace {

constexpr size_t kMaxFunctions = 64;  // Functions one signature is followed through.
constexpr u32 kMaxStackWords = 32;    // Behind these an object lies there that no call shows as words.

u32 low(size_t count) { return count >= 32 ? ~u32{0} : (u32{1} << count) - 1; }
/// The registers of one layout that `mask` names in another one.
u32 moved(u32 mask, const ArgumentLayout& from, const ArgumentLayout& to) {
    if (from.convention == to.convention) return mask;
    u32 result = 0;
    for (size_t n = 0; n < from.units.size(); ++n) for (size_t m = 0; m < to.units.size(); ++m)
        if ((mask >> n & 1) && from.units[n] == to.units[m]) result |= u32{1} << m;
    return result;
}
u32 length(u32 mask) {
    u32 count = 0;
    for (; mask != 0; mask >>= 1) ++count;
    return count;
}

/// Entry `n` holds a value no caller would pass: an earlier call left it there.
bool gap(u32 n, u32 proven, const CallRegisters& site, const CalleeSignature& callee, const ArgumentLayout& layout) {
    const auto lost = [&](u32 entry) { return (site.destroyed >> entry & 1) != 0 && (callee.read >> entry & 1) == 0; };
    if (!lost(n)) return false;
    const u32 other = n < layout.integers ? n + layout.integers : n - layout.integers;
    return !layout.shared || !((proven | callee.read) >> other & 1);
}

/// What is written for this call, without what the rest of the evidence contradicts.
u32 provenRegisters(const CallRegisters& site, const CalleeSignature& callee, const ArgumentLayout& layout) {
    u32 proven = site.written;
    // The register allocator leaves copies behind. One the callee does not read is no argument.
    if (callee.source == CalleeSignature::Source::kCode && !callee.variadic) proven &= ~site.copied | callee.read | callee.open;
    // Unoptimized code uses all of its parameters, and leaves unused results in registers. A compiler
    // that chooses the registers itself has no unused parameter either.
    if ((callee.keeps && !callee.variadic) || layout.local) proven &= callee.read | (layout.local ? callee.open : 0);
    // A contract says how many there are.
    if (callee.source == CalleeSignature::Source::kContract && !callee.variadic) return proven & callee.read;
    // Arguments fill their registers in order, so nothing is passed behind a gap.
    const u32 total = static_cast<u32>(layout.units.size());
    const u32 before = proven;
    for (const auto& [begin, end] : {std::pair<u32, u32>{0, layout.integers}, {layout.integers, total}}) {
        for (u32 n = begin; n < end; ++n) {
            if (!gap(n, before, site, callee, layout)) continue;
            proven &= low(n) | ~low(end);
            if (layout.shared) proven &= begin == 0 ? low(n + layout.integers) : low(n - layout.integers) | ~low(layout.integers);
            break;
        }
    }
    return proven;
}

struct Entry { u32 unit; bool pair; };

/// The register entries of the argument list, in order. `cut` is set when one of them cannot be shown.
std::vector<Entry> shownRegisters(u32 proven, const CalleeSignature& callee, const ArgumentLayout& layout, bool* cut) {
    const u32 total = static_cast<u32>(layout.units.size());
    const u32 shown = (proven | callee.read) & low(total);
    std::vector<Entry> list;
    if (layout.shared) {
        const u32 count = std::max(length(shown & low(layout.integers)), length(shown >> layout.integers));
        for (u32 n = 0; n < count; ++n) {
            const bool floating = n + layout.integers < total && (shown >> (n + layout.integers) & 1);
            list.push_back({floating ? n + layout.integers : n, false});
        }
        return list;
    }
    const u32 integers = length(shown & low(layout.integers));
    for (u32 n = 0; n < integers; ++n) {
        if (layout.pairs && n % 2 == 1 && n + 2 < layout.integers && !(shown >> n & 1) && (shown >> (n + 1) & 3) == 3) {
            list.push_back({n + 1, true});
            n += 2;
        } else {
            list.push_back({n, false});
        }
    }
    const u32 floating = layout.integers < 32 && !layout.packed ? length(shown >> layout.integers) : 0;
    for (u32 n = 0; n < floating; ++n) {
        // A vector has no scalar type, and what follows it would move to its register.
        if (callee.vectors >> (layout.integers + n) & 1) { *cut = true; break; }
        list.push_back({layout.integers + n, false});
    }
    return list;
}

/// Nobody counts the unnamed arguments. A value that has another reader too can be one, and behind
/// the last register they go on in the stack.
void unnamedCanFollow(const std::vector<Entry>& entries, const CallRegisters& site, const ArgumentLayout& layout, CallSignature* signature) {
    const u32 total = static_cast<u32>(layout.units.size());
    bool written = false, passing = false;
    for (const auto& [begin, end] : {std::pair<u32, u32>{0, layout.integers}, {layout.integers, total}}) {
        if (begin != 0 && (begin == end || layout.packed)) continue;  // Unnamed floating-point values travel as words.
        u32 next = begin;
        for (const Entry& entry : entries) if (entry.unit >= begin && entry.unit < end) next = entry.unit + (entry.pair ? 2 : 1);
        written |= next == end;
        const u32 behind = layout.pairs && next % 2 == 1 ? next + 2 : next + 1;
        for (u32 n = next; n < std::min(behind, end); ++n) {
            if ((site.destroyed | site.returned) >> n & 1) continue;
            (site.untouched >> n & 1 ? passing : written) = true;
        }
    }
    signature->more = written || passing;
    signature->passing = passing && !written;
}

ResultKind declaredResult(const AbiModel& model) {
    if (model.result.indirect) return ResultKind::kUnknown;  // Some conventions return the address of the object.
    if (model.result.pieces.empty()) return ResultKind::kNone;
    const AbiStoragePiece& piece = model.result.pieces.front();
    return !piece.floating ? ResultKind::kInteger : piece.width == 4 ? ResultKind::kFloat : ResultKind::kDouble;
}

}  // namespace

ArgumentLayout argumentLayout(Arch arch, bool windowsAbi, const std::string& convention) {
    ArgumentLayout out;
    std::vector<AbiSlotLayout> slots;
    out.convention = convention;
    if (convention.empty() || !abiArgumentSlots(arch, convention, &slots).ok()) {
        if (windowsAbi && arch == Arch::kX86_64) out.convention = "windows64";
        else if (!defaultAbiConvention(arch, &out.convention).ok()) return {};
        if (!abiArgumentSlots(arch, out.convention, &slots).ok()) return {};
    }
    for (const auto& slot : slots) {
        out.word = slot.width;
        if (slot.kind == AbiStorageKind::kRegister) out.units.push_back(Varnode::reg(slot.offset, slot.width));
    }
    out.integers = static_cast<u32>(out.units.size());
    if (abiFloatingSlots(arch, out.convention, &slots).ok())
        for (const auto& slot : slots) out.units.push_back(Varnode::reg(slot.offset, arch == Arch::kRiscV32 || arch == Arch::kRiscV64 ? 8 : 16));
    if (out.units.size() > 32) out.units.resize(32);
    out.shared = out.convention == "windows64";
    out.pairs = out.convention == "aapcs32" || out.convention == "aapcs32-vfp";
    out.local = out.convention == "clang-local32" || out.convention == "gcc-local32";
    out.packed = out.convention == "aapcs32-vfp";
    if (out.packed) for (u32 n = 0; n < 4; ++n) out.units.push_back(Varnode::reg(arm32::kV0 + n * 16, 16));
    return out;
}

ArgumentLayout evidenceLayout(Arch arch, bool windowsAbi, const std::string& convention) {
    return arch == Arch::kX86_32 ? argumentLayout(arch, windowsAbi, "gcc-local32") : argumentLayout(arch, windowsAbi, convention);
}

Varnode floatingResultRegister(const ArgumentLayout& layout) {
    return layout.integers < layout.units.size() ? layout.units[layout.integers] : Varnode{};
}

SignatureFacts declaredSignature(const UserPrototype& prototype, const ArgumentLayout& layout, Arch arch,
                                 const std::function<Status(const std::string&, DataTypeLayout*)>& typeLayouts) {
    SignatureFacts facts;
    AbiModel model;
    if (!prototype.valid() || !buildAbiModel(arch, prototype, &model, typeLayouts).ok()) return facts;
    facts.own.source = CalleeSignature::Source::kCode;
    facts.own.variadic = prototype.variadic;
    facts.returned = declaredResult(model);
    std::vector<AbiStoragePiece> pieces = model.hiddenResult;
    for (const auto& parameter : model.parameters) pieces.insert(pieces.end(), parameter.pieces.begin(), parameter.pieces.end());
    for (const auto& piece : pieces) {
        if (!piece.storage.valid()) { ++facts.own.stackWords; continue; }
        for (size_t n = 0; n < layout.units.size(); ++n) if (layout.units[n].overlaps(piece.storage)) {
            facts.own.read |= u32{1} << n;
            if (piece.floating && piece.width == 4) facts.own.single |= u32{1} << n;
            if (piece.floating && piece.width > 8) facts.own.vectors |= u32{1} << n;
        }
    }
    return facts;
}

SignatureFacts contractSignature(const MemoryContract& contract, const ArgumentLayout& layout) {
    SignatureFacts facts;
    // `returnsTwice` says nothing about the arguments.
    const u32 floating = static_cast<u32>(layout.units.size()) - layout.integers;
    if (contract.returnsTwice || contract.floating > floating || (layout.integers && contract.arguments > layout.integers)) return facts;
    facts.own.source = CalleeSignature::Source::kContract;
    facts.own.variadic = contract.variadic;
    if (layout.integers) facts.own.read = low(contract.arguments);
    else facts.own.stackWords = contract.arguments;
    const u32 registers = low(contract.floating) << layout.integers;
    facts.own.read |= registers;
    if (contract.floatingBytes == 4) facts.own.single = registers;
    using Returns = MemoryContract::Returns;
    facts.returned = contract.returns == Returns::kNothing ? ResultKind::kNone : contract.returns == Returns::kWord ? ResultKind::kInteger :
                     contract.returns == Returns::kFloat ? ResultKind::kFloat : contract.returns == Returns::kDouble ? ResultKind::kDouble : ResultKind::kUnknown;
    return facts;
}

CalleeSignature resolveCalleeSignature(Address function, const std::function<SignatureFacts(Address)>& facts) {
    const SignatureFacts first = facts(function);
    CalleeSignature result = first.own;
    if (result.source == CalleeSignature::Source::kNone) return result;
    const auto pushed = [&](const SignatureFacts& from, u32 registers) {
        for (const auto& item : from.pushed) {
            const u32 bits = item.registers & registers & ~result.read;
            if (bits == 0) continue;
            const CalleeSignature callee = facts(item.target).own;
            if (item.word < callee.stackWords) { result.read |= bits; result.keeps = false; }
            else if (callee.source == CalleeSignature::Source::kNone || callee.variadic || callee.more) result.open |= bits;
        }
    };
    pushed(first, ~u32{0});
    // The registers each function was asked about. Passing them around in a circle adds nothing.
    std::map<Address, u32> asked{{function, ~u32{0}}};
    std::vector<SignatureFacts::Passed> pending(first.passed.rbegin(), first.passed.rend());
    while (!pending.empty()) {
        SignatureFacts::Passed item = pending.back();
        pending.pop_back();
        auto known = asked.find(item.target);
        if (known != asked.end()) item.registers &= ~known->second;
        if ((item.registers | item.used) == 0) continue;
        if (known == asked.end()) {
            if (asked.size() >= kMaxFunctions) { result.open |= item.registers; continue; }
            known = asked.emplace(item.target, 0).first;
        }
        known->second |= item.registers;
        const SignatureFacts next = facts(item.target);
        if (next.own.source == CalleeSignature::Source::kNone) {
            if (!next.own.foreign) result.open |= item.registers;
            continue;
        }
        const u32 added = (next.own.read & item.registers) | (next.own.passedBack & item.used);
        result.keeps &= (added & ~result.read) == 0;
        result.single = (result.single & ~(added & ~next.own.single)) | (added & next.own.single & ~result.read);
        result.read |= added;
        result.vectors |= next.own.vectors & item.registers;
        result.open |= (next.own.variadic ? ~next.own.read : next.own.open) & item.registers;
        pushed(next, item.registers);
        for (auto passed = next.passed.rbegin(); passed != next.passed.rend(); ++passed)
            if (passed->registers & item.registers) pending.push_back({passed->target, passed->registers & item.registers, passed->used & item.registers});
    }
    result.open &= ~result.read;
    return result;
}

ResultKind resolveResultKind(Address function, const std::function<SignatureFacts(Address)>& facts) {
    std::map<Address, SignatureFacts> asked;
    return resolveResult(function, [&](Address at) -> ResultSource {
        const SignatureFacts& known = asked[at] = facts(at);
        return {known.returned, known.result ? &*known.result : nullptr};
    });
}

void expectResult(IrFunction* function, const Varnode& floating) {
    const auto registers = abiResultRegisters(function->arch);
    if (!registers.empty()) function->declaredResult = {registers.front()};
    if (floating.valid()) function->declaredResult.push_back(floating);
}

void bindKeptRegisters(IrFunction* function, const CallSignatureOptions& options) {
    const auto registers = abiResultRegisters(function->arch);
    if (registers.empty() || !options.effects) return;
    const Varnode integer = registers.front(), floating = floatingResultRegister(argumentLayout(function->arch, function->windowsAbi, options.convention));
    std::vector<Varnode> returned = function->declaredResult, passedBack;
    if (!options.prototypes || !options.prototypes(function->entry).valid()) {
        // Other registers a result could have stay out of it: they would look like arguments that are passed on.
        const ResultKind kind = options.results ? options.results(function->entry) : ResultKind::kUnknown;
        returned.clear();
        if (kind == ResultKind::kInteger || kind == ResultKind::kUnknown) returned.push_back(integer);
        if (floatingBytes(kind) != 0 || !options.results) returned.push_back(floating);
    }
    // `real(double)` on soft-float ARM can leave the upper half of its argument where the one of its result is.
    const bool two = registers.size() > 1 && !(function->windowsAbi && function->arch == Arch::kX86_64);
    for (const Varnode& unit : evidenceLayout(function->arch, function->windowsAbi, options.convention).units)
        if (unit == integer || unit == floating || (two && unit == registers[1])) passedBack.push_back(unit);
    bindKeptRegisters(function, returned, passedBack, options.effects);
}

CallSignatures inferCallSignatures(IrFunction* function, const CallSignatureOptions& options, SignatureFacts* facts) {
    CallSignatures result;
    result.layout = argumentLayout(function->arch, function->windowsAbi, options.convention);
    if (result.layout.word == 0) return result;
    const std::string word = result.layout.word == 4 ? "uint32_t" : "uint64_t";
    const ArgumentLayout evidence = evidenceLayout(function->arch, function->windowsAbi, options.convention);
    const ArgumentLayout clang = evidence.local ? argumentLayout(function->arch, function->windowsAbi, "clang-local32") : ArgumentLayout{};
    bindKeptRegisters(function, options);
    std::vector<u64> keptBits;
    for (const Varnode& unit : evidence.units) keptBits.push_back(keptRegisterBit(function->arch, function->windowsAbi, unit));

    struct Call { CallRegisters site; CalleeSignature callee; UserPrototype declared; const ArgumentLayout* layout = nullptr; u32 untouched = 0, used = 0; bool direct = false, hidden = false; };
    std::vector<Call> calls;
    {
        const auto sites = callRegisters(*function, evidence.units);
        std::map<u32, const CallRegisters*> found;
        for (const CallRegisters& site : sites) found.emplace(site.instruction, &site);
        std::map<Address, std::pair<UserPrototype, CalleeSignature>> targets;
        for (const IrBlock& block : function->blocks) for (u32 index = block.firstInsn; index < block.firstInsn + block.insnCount; ++index) {
            const IrInsn& insn = function->insns[index];
            if (insn.op != MintOp::kCall && insn.op != MintOp::kCallInd) continue;
            Call call;
            const auto site = found.find(index);
            if (site != found.end()) call.site = *site->second;
            call.site.instruction = index;
            call.direct = insn.op == MintOp::kCall && insn.a.isConstant();
            if (call.direct) {
                auto [target, added] = targets.try_emplace(insn.a.offset);
                if (added) {
                    if (options.prototypes) target->second.first = options.prototypes(insn.a.offset);
                    if (target->second.first.variadic) target->second.second = declaredSignature(target->second.first, evidence, function->arch, options.typeLayouts).own;
                    else if (!target->second.first.valid() && options.callees) target->second.second = options.callees(insn.a.offset);
                }
                call.declared = target->second.first;
                call.callee = target->second.second;
            }
            // A result this function reads, in a register the callee can leave alone: that is an argument
            // passed back. How much of a floating-point register it fills nobody says.
            for (size_t n = 0; n < keptBits.size(); ++n) {
                // Somebody behind the call reads a register it leaves alone. So that was not written for the call.
                if ((insn.kept & keptBits[n]) == 0 || (call.callee.read >> n & 1)) continue;
                for (u32* mask : {&call.site.written, &call.site.copied, &call.site.untouched, &call.site.used}) *mask &= ~(u32{1} << n);
            }
            const u32 back = call.callee.passedBack & call.site.used & ~call.callee.read;
            call.callee.read |= back & low(evidence.integers);
            call.hidden = back >> evidence.integers != 0;
            call.untouched = call.site.untouched;
            call.used = call.site.used;
            call.layout = &result.layout;
            if (evidence.local) {
                // Only Clang leaves `eax` alone.
                if (call.callee.read != 0) call.layout = call.callee.read & 1 ? &evidence : &clang;
                for (u32* mask : {&call.site.written, &call.site.copied, &call.site.untouched, &call.site.destroyed, &call.site.returned,
                                  &call.callee.read, &call.callee.single, &call.callee.vectors, &call.callee.open})
                    *mask = moved(*mask, evidence, *call.layout);
            }
            calls.push_back(std::move(call));
        }
    }

    // One machine call can stand in several copies of its block. It is shown the same in all of them.
    std::map<Address, u32> proven;
    for (const Call& call : calls) {
        const Address address = function->insns[call.site.instruction].address;
        proven[address] |= provenRegisters(call.site, call.callee, *call.layout);
    }
    for (const Call& call : calls) {
        IrInsn& insn = function->insns[call.site.instruction];
        const ArgumentLayout& layout = *call.layout;
        const bool declared = call.declared.valid();
        u32 bound = 0;
        if (!declared || (call.declared.variadic && call.callee.source != CalleeSignature::Source::kNone)) {
            const CalleeSignature& callee = call.callee;
            const u32 written = proven[insn.address];
            bool cut = call.hidden || (layout.packed && !callee.variadic && (written | callee.read) >> layout.integers);
            auto entries = shownRegisters(declared ? written & ~callee.read : written, callee, layout, &cut);
            // What an earlier call left there is not a value of this function.
            const auto lost = [&](const Entry& entry) { return !entry.pair && (call.site.destroyed >> entry.unit & 1) && !(call.site.written >> entry.unit & 1); };
            // At the end of the list it is no argument either, whatever the callee seems to read.
            bool dropped = false;
            for (const bool floating : {true, false}) for (bool more = callee.source != CalleeSignature::Source::kContract && !declared; more;) {
                const auto last = std::find_if(entries.rbegin(), entries.rend(), [&](const Entry& entry) { return (entry.unit >= layout.integers) == floating; });
                more = last != entries.rend() && (lost(*last) || (dropped && !((written | callee.read) >> last->unit & 1)));
                if (more) entries.erase(std::next(last).base());
                dropped |= more;
            }
            CallSignature signature;
            signature.source = declared ? CallSignature::Source::kDeclared :
                               callee.source == CalleeSignature::Source::kContract ? CallSignature::Source::kContract :
                               callee.source == CalleeSignature::Source::kNone || (callee.open != 0 && callee.read == 0 && callee.stackWords == 0) ?
                                                                                      CallSignature::Source::kSite : CallSignature::Source::kCallee;
            signature.complete = callee.source != CalleeSignature::Source::kNone && callee.open == 0 && !callee.variadic && !dropped;
            UserPrototype& prototype = signature.prototype;
            if (declared) prototype = call.declared;
            else { prototype.returnType = word; prototype.callingConvention = layout.convention; }
            signature.named = prototype.parameters.size();
            prototype.variadic = callee.variadic;
            const auto typeOf = [&](const Entry& entry) -> std::string {
                if (entry.pair) return "uint64_t";
                if (entry.unit < layout.integers) return word;
                return callee.single >> entry.unit & 1 ? "float" : "double";
            };
            const auto bind = [&](u32 unit) {
                if ((call.site.destroyed >> unit & 1) && !(call.site.written >> unit & 1)) return;
                bound |= u32{1} << unit;
            };
            // The parameters of a variadic function come first, whatever register they travel in.
            bool words = false;
            for (const bool first : {true, false}) {
                for (const Entry& entry : entries) {
                    const bool named = !callee.variadic || (entry.unit < layout.integers ? low(length(callee.read & low(layout.integers))) : callee.read) >> entry.unit & 1;
                    if (named != first) continue;
                    if (named && declared) continue;  // Its declaration has them.
                    prototype.parameters.push_back({typeOf(entry), {}});
                    if (named) ++signature.named;
                    bind(entry.unit);
                    if (entry.pair) bind(entry.unit + 1);
                }
                // Words on the stack follow a full set of registers, or a 64-bit argument that finds
                // no even register any more. Behind fewer of them lies an argument that is no scalar.
                u32 filled = 0;
                for (const Entry& entry : entries) if (entry.unit < layout.integers) filled = entry.unit + (entry.pair ? 2 : 1);
                if (layout.shared) filled = static_cast<u32>(entries.size());
                const bool wide = layout.pairs && filled + 1 == layout.integers && callee.stackWords >= 2;
                if (!first || declared || (callee.variadic && callee.source != CalleeSignature::Source::kContract) || (filled < layout.integers && !wide)) continue;
                words = true;
                if (wide) { prototype.parameters.push_back({"uint64_t", {}}); ++signature.named; }
                for (u32 n = wide ? 2 : 0; n < callee.stackWords; ++n) { prototype.parameters.push_back({word, {}}); ++signature.named; }
                if (callee.stackWords) {
                    const u64 stack = function->arch == Arch::kAArch64 ? arm64::kSp : layout.pairs ? arm32::kSp :
                                      function->arch == Arch::kRiscV32 || function->arch == Arch::kRiscV64 ? riscv::kSp : x86::kRsp;
                    insn.callInputs.push_back(Varnode::reg(stack, layout.word));
                }
            }
            if (callee.variadic) unnamedCanFollow(entries, call.site, layout, &signature);
            else signature.more = callee.more || (callee.stackWords != 0 && !words);
            if (cut) {
                signature.more = true;
                signature.passing = false;
                signature.complete = false;
            }
            for (size_t n = 0; n < layout.units.size(); ++n)
                if ((bound >> n & 1) && std::find(insn.callInputs.begin(), insn.callInputs.end(), layout.units[n]) == insn.callInputs.end())
                    insn.callInputs.push_back(layout.units[n]);
            if (insn.callInputs.size() > kMaxCallInputs) insn.callInputs.resize(kMaxCallInputs);
            result.calls.insert_or_assign(insn.address, std::move(signature));
        }
        if (facts == nullptr || declared) continue;
        const u32 rest = call.untouched & ~moved(bound, layout, evidence);
        if (rest == 0 || call.callee.source == CalleeSignature::Source::kContract) continue;
        if (call.direct) facts->passed.push_back({insn.a.offset, rest, rest & call.used & low(evidence.integers)});
        else if (!evidence.local) facts->own.open |= rest;  // A function whose address is taken has the standard convention.
    }
    if (facts != nullptr) for (const IrInsn& insn : function->insns)
        if (insn.op == MintOp::kIntrinsic || insn.op == MintOp::kTailCall || (insn.op == MintOp::kBranchInd && !insn.targetsProven)) facts->own.open = ~u32{0};

    bool floating = false;
    for (const IrInsn& insn : function->insns) {
        if ((insn.op != MintOp::kCall && insn.op != MintOp::kTailCall) || !insn.a.isConstant()) continue;
        const auto [target, added] = result.returned.try_emplace(insn.a.offset, ResultKind::kUnknown);
        if (added) {
            const UserPrototype declared = options.prototypes ? options.prototypes(insn.a.offset) : UserPrototype{};
            if (declared.valid()) target->second = declaredSignature(declared, evidence, function->arch, options.typeLayouts).returned;
            else if (options.results) target->second = options.results(insn.a.offset);
        }
        floating |= insn.op == MintOp::kCall && floatingBytes(target->second) != 0;
    }
    if (!options.prototypes || !options.prototypes(function->entry).valid())
        expectResult(function, floating ? floatingResultRegister(result.layout) : Varnode{});
    return result;
}

void readOwnSignature(const SsaFunction& body, const std::string& convention, SignatureFacts* facts) {
    facts->result = resultEvidence(body, floatingResultRegister(argumentLayout(body.arch, body.windowsAbi, convention)));
    const ArgumentLayout layout = evidenceLayout(body.arch, body.windowsAbi, convention);
    InterproceduralPrototypeReport report;
    InterproceduralPrototypeOptions options;
    options.convention = layout.convention;
    if (layout.word == 0 || !inferInterproceduralPrototypes({&body}, {}, {}, &report, options).ok() || report.functions.empty()) return;
    const auto found = std::find_if(report.functions.begin(), report.functions.end(), [&](const auto& item) { return item.entry == body.entry; });
    if (found == report.functions.end()) return;
    CalleeSignature& own = facts->own;
    own.source = CalleeSignature::Source::kCode;
    own.variadic = found->variadic;
    own.stackWords = std::min(found->stackWords, kMaxStackWords);
    own.more = found->stackKept || found->stackWords > kMaxStackWords;
    u32 integer = 0, floating = layout.integers, kept = 0;
    for (const auto& position : found->parameters) {
        if (position.stack) continue;
        const u32 n = position.floating ? floating++ : integer++;
        if (n >= layout.units.size()) continue;
        if (found->passedBack >> (&position - found->parameters.data()) & 1) own.passedBack |= u32{1} << n;
        if (position.width == 0 && !position.pointer && !position.vector) continue;
        own.read |= u32{1} << n;
        if (position.kept) kept |= u32{1} << n;
        if (position.vector) own.vectors |= u32{1} << n;
        else if (position.floating && position.width == 4) own.single |= u32{1} << n;
    }
    own.keeps = own.read != 0 && own.read == kept;
    if (layout.packed) {
        own.read |= found->packed << layout.integers;
        own.passedBack |= found->passedBack >> found->parameters.size() << layout.integers;
    }
    for (const auto& item : found->pushed) {
        // The integer registers come first.
        if (item.position >= layout.integers) continue;
        if (item.target == kNoAddress) own.open |= u32{1} << item.position;
        else facts->pushed.push_back({item.target, u32{1} << item.position, item.word});
    }
    own.open &= ~own.read;
}

}  // namespace mint
