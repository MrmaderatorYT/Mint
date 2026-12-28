#include "mint/analysis/call_signatures.h"

#include <algorithm>
#include <array>
#include <set>
#include <tuple>

#include "mint/analysis/abi_model.h"
#include "mint/analysis/callee_cleanup.h"
#include "mint/analysis/interprocedural_prototypes.h"
#include "mint/analysis/library_contracts.h"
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

constexpr u32 kPackedRegisters = 4;  // In front of q0 in a packed layout.
/// The registers of a packed layout that these parts lie in.
u32 registersOf(u16 parts) {
    u32 mask = 0;
    for (u32 n = 0; n < 4; ++n) if (parts >> (n * 4) & 15) mask |= u32{1} << (kPackedRegisters + n);
    return mask;
}
/// Notes an argument of 4, 8 or 16 bytes that starts with the part `first`.
void addPart(VfpParts* parts, unsigned first, unsigned bytes) {
    const u16 all = static_cast<u16>(((1u << bytes / 4) - 1) << first);
    parts->read |= all;
    if (bytes == 8) parts->wide |= all;
    if (bytes == 16) parts->whole |= all;
}

/// The convention that goes with the registers a callee reads, where the compiler could choose one.
const ArgumentLayout& chosenLayout(const CalleeSignature& callee, const ArgumentLayout& standard, const ArgumentLayout& evidence, const ArgumentLayout& clang) {
    if (evidence.packed) return callee.read >> evidence.integers ? evidence : standard;
    return callee.read == 0 ? standard : callee.read & 1 ? evidence : clang;  // Only Clang leaves `eax` alone.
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

/// `bytes`: it is the part of a packed register that starts with `part`.
struct Entry { u32 unit; bool pair; unsigned bytes = 0, part = 0; };

/// The arguments in q0 to q3, in an order in which each of them gets its place again. An argument takes the first
/// place that is free and aligned for it. So one that nobody reads fills every other such place in front of it.
/// `chosen`: the compiler has chosen the registers itself, and it passes nothing that nobody reads. Then a free place in
/// front says that the value is a part of a wider one, for which that is no place.
void addParts(const VfpParts& parts, bool chosen, std::vector<Entry>* list) {
    u32 used = 0;
    const auto place = [&](unsigned count) {
        unsigned at = 0;
        while (at < 16 && (used >> at & ((1u << count) - 1)) != 0) at += count;
        return at;
    };
    const auto add = [&](unsigned at, unsigned count) {
        used |= ((1u << count) - 1) << at;
        list->push_back({kPackedRegisters + at / 4, false, count * 4, at});
    };
    for (unsigned at = 0; at < 16;) {
        if (!(parts.read >> at & 1)) { ++at; continue; }
        unsigned count = parts.whole >> at & 1 ? 4 : parts.wide >> at & 1 ? 2 : 1;
        if (chosen) for (unsigned wider = count; wider <= 4; wider *= 2) if (place(wider) == at / wider * wider) { count = wider; break; }
        const unsigned first = at / count * count;
        while (place(count) < first) add(place(count), count);
        add(first, count);
        at = first + count;
    }
}

/// The register entries of the argument list, in order.
std::vector<Entry> shownRegisters(u32 proven, const CalleeSignature& callee, const ArgumentLayout& layout) {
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
    // RISC-V32 aligns only the unnamed arguments of a variadic function.
    const u32 aligned = layout.pairs ? 0 : callee.variadic && layout.word == 4 && layout.integers == 8 ? length(callee.read & low(layout.integers)) : layout.integers;
    for (u32 n = 0; n < integers; ++n) {
        if (n >= aligned && n % 2 == 1 && n + 2 < layout.integers && !(shown >> n & 1) && (shown >> (n + 1) & 3) == 3) {
            list.push_back({n + 1, true});
            n += 2;
        } else {
            list.push_back({n, false});
        }
    }
    if (layout.packed && !callee.variadic) addParts(callee.parts, layout.local, &list);
    const u32 floating = layout.integers < 32 && !layout.packed ? length(shown >> layout.integers) : 0;
    for (u32 n = 0; n < floating; ++n) list.push_back({layout.integers + n, false});
    return list;
}

const std::string& wordType(const ArgumentLayout& layout) {
    static const std::string narrow = "uint32_t", wide = "uint64_t";
    return layout.word == 4 ? narrow : wide;
}

/// Appends the parameters for `entries` and, in front of the unnamed ones, the words the callee loads from the
/// stack. `bind` gets every register of a parameter. False when there are such words and they are not shown.
template <typename Bind>
bool addParameters(const std::vector<Entry>& entries, const CalleeSignature& callee, const ArgumentLayout& layout, bool declared,
                   CallSignature* signature, const Bind& bind) {
    UserPrototype& prototype = signature->prototype;
    const auto parameter = [&](const Entry& entry) -> UserParameter {
        if (entry.pair) return {"uint64_t", {}};
        if (entry.bytes != 0) return entry.bytes == 16 ? UserParameter{"__uint128_t", {}, true} : UserParameter{entry.bytes == 4 ? "float" : "double", {}};
        if (entry.unit < layout.integers) return {wordType(layout), {}};
        if (callee.vectors >> entry.unit & 1) return {"__uint128_t", {}, true};
        return {callee.single >> entry.unit & 1 ? "float" : "double", {}};
    };
    bool words = callee.stackWords == 0;
    // The parameters of a variadic function come first, whatever register they travel in.
    for (const bool first : {true, false}) {
        for (const Entry& entry : entries) {
            const bool named = !callee.variadic || (entry.unit < layout.integers ? low(length(callee.read & low(layout.integers))) : callee.read) >> entry.unit & 1;
            if (named != first) continue;
            if (named && declared) continue;  // Its declaration has them.
            prototype.parameters.push_back(parameter(entry));
            prototype.parameters.back().unnamed = !named;
            if (named) ++signature->named;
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
        if (wide) { prototype.parameters.push_back({"uint64_t", {}}); ++signature->named; }
        for (u32 n = wide ? 2 : 0; n < callee.stackWords; ++n) { prototype.parameters.push_back({wordType(layout), {}}); ++signature->named; }
    }
    return words;
}

/// The first register of one kind behind the shown ones.
u32 behindShown(const std::vector<Entry>& entries, u32 begin, u32 end) {
    u32 next = begin;
    for (const Entry& entry : entries) if (entry.unit >= begin && entry.unit < end) next = entry.unit + (entry.pair ? 2 : 1);
    return next;
}
/// The next argument is a word on the stack.
bool registersFilled(const std::vector<Entry>& entries, const ArgumentLayout& layout) {
    return (layout.shared ? static_cast<u32>(entries.size()) : behindShown(entries, 0, layout.integers)) >= layout.integers;
}

/// The function itself, from what is known about it as a callee. `results` are the registers it returns a value of this `kind` in.
CallSignature ownSignature(CalleeSignature callee, const std::vector<Varnode>& results, ResultKind kind, const ArgumentLayout& standard, const ArgumentLayout& evidence, const ArgumentLayout& clang) {
    const ArgumentLayout* layout = &standard;
    // Returning what the caller left there makes that an argument.
    for (size_t n = 0; n < evidence.units.size(); ++n)
        if (std::find(results.begin(), results.end(), evidence.units[n]) != results.end() && (callee.passedBack >> n & 1)) {
            callee.read |= u32{1} << n;
            if (evidence.packed && n >= evidence.integers) addPart(&callee.parts, 0, floatingBytes(kind));
        }
    if (evidence.local) {
        layout = &chosenLayout(callee, standard, evidence, clang);
        for (u32* mask : {&callee.read, &callee.single, &callee.vectors, &callee.open}) *mask = moved(*mask, evidence, *layout);
    }
    CallSignature signature;
    signature.source = callee.source == CalleeSignature::Source::kContract ? CallSignature::Source::kContract : CallSignature::Source::kCallee;
    signature.prototype.returnType = wordType(*layout);
    signature.prototype.callingConvention = layout->convention;
    signature.prototype.variadic = callee.variadic;
    const std::vector<Entry> entries = shownRegisters(0, callee, *layout);
    const bool words = addParameters(entries, callee, *layout, false, &signature, [](u32) {});
    signature.goesOn = callee.openStack && registersFilled(entries, *layout);
    signature.more = callee.more || (!words && !callee.variadic) || callee.open != 0 || signature.goesOn;
    signature.complete = !signature.more && !callee.variadic;
    return signature;
}

/// Nobody counts the unnamed arguments. A value that has another reader too can be one, and behind
/// the last register they go on in the stack.
void unnamedCanFollow(const std::vector<Entry>& entries, const CallRegisters& site, const ArgumentLayout& layout, CallSignature* signature) {
    const u32 total = static_cast<u32>(layout.units.size());
    bool written = false, passing = false;
    for (const auto& [begin, end] : {std::pair<u32, u32>{0, layout.integers}, {layout.integers, total}}) {
        if (begin != 0 && (begin == end || layout.packed)) continue;  // Unnamed floating-point values travel as words.
        const u32 next = behindShown(entries, begin, end);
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

/// The register that a computed call takes the address of its callee from. Invalid where that is no register.
Varnode targetRegister(const IrFunction& function, u32 call) {
    const IrInsn& insn = function.insns[call];
    if (const auto known = function.computedTargets.find(insn.address); known != function.computedTargets.end()) return known->second.value;
    Varnode target = insn.a;
    // ARM and RISC-V clear the lowest bit of it, which is no part of the address.
    for (u32 at = call; !target.isRegister() && at-- > 0 && function.insns[at].address == insn.address;) {
        const IrInsn& near = function.insns[at];
        if (near.dest != target) continue;
        if (near.op != MintOp::kCopy && !((near.op == MintOp::kAnd || near.op == MintOp::kAdd) && near.b.isConstant())) break;
        target = near.a;
    }
    return target.isRegister() ? target : Varnode{};
}

/// Nobody knows how many arguments the callee has. Whether one behind the shown ones has a register that `holds` a
/// value for it, or a place on the stack. So can the register that a value of eight bytes has left out: then that is two.
void othersCanFollow(const std::vector<Entry>& entries, const ArgumentLayout& layout, const std::function<bool(u32)>& holds, CallSignature* signature) {
    const u32 total = static_cast<u32>(layout.units.size());
    for (const auto& [begin, end] : {std::pair<u32, u32>{0, layout.integers}, {layout.integers, total}}) {
        const u32 next = layout.shared ? begin + static_cast<u32>(entries.size()) : behindShown(entries, begin, end);
        const u32 behind = layout.pairs && next % 2 == 1 ? next + 2 : next + 1;
        for (u32 n = next; n < std::min(behind, end); ++n) signature->more |= holds(n);
    }
    signature->goesOn = registersFilled(entries, layout);
    for (const Entry& entry : entries) signature->more |= entry.pair && holds(entry.unit - 1);
}

ResultKind declaredResult(const AbiModel& model) {
    if (model.result.indirect) return ResultKind::kUnknown;  // Some conventions return the address of the object.
    const std::vector<AbiStoragePiece>& pieces = model.result.pieces;
    if (pieces.empty()) return ResultKind::kNone;
    if (pieces.front().storage == x86::x87Top())
        return pieces.front().width == 4 ? ResultKind::kX87Float : ResultKind::kX87Double;
    if (pieces.front().floating) return pieces.front().width == 4 ? ResultKind::kFloat : ResultKind::kDouble;
    return pieces.size() == 2 && !pieces.back().floating ? ResultKind::kWide : ResultKind::kNarrow;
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
        else { out.stack = static_cast<u32>(slot.offset); break; }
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
    if (out.convention == "aapcs32") out.number = Varnode::reg(arm32::kV0, 16);
    if (arch == Arch::kX86_32 && out.integers == 0) out.number = Varnode::reg(x86::kXmmN(0), 16);
    return out;
}

ArgumentLayout evidenceLayout(Arch arch, bool windowsAbi, const std::string& convention) {
    if (arch == Arch::kX86_32) return argumentLayout(arch, windowsAbi, "gcc-local32");
    ArgumentLayout layout = argumentLayout(arch, windowsAbi, convention);
    if (layout.convention == "aapcs32") {
        layout = argumentLayout(arch, windowsAbi, "aapcs32-vfp");
        layout.local = true;
    }
    return layout;
}

Varnode floatingResultRegister(const ArgumentLayout& layout) {
    return layout.integers < layout.units.size() ? layout.units[layout.integers] : layout.number;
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
            if (piece.floating && layout.packed) addPart(&facts.own.parts, static_cast<unsigned>(piece.storage.offset - arm32::kV0) / 4, piece.width);
        }
    }
    return facts;
}

SignatureFacts contractSignature(const MemoryContract& contract, const ArgumentLayout& layout) {
    SignatureFacts facts;
    // `returnsTwice` says nothing about the arguments.
    const u32 floating = static_cast<u32>(layout.units.size()) - layout.integers, bytes = contract.floatingBytes == 4 ? 4 : 8;
    if (contract.returnsTwice || contract.floating > (layout.packed ? 64 / bytes : floating) || (layout.integers && contract.arguments > layout.integers)) return facts;
    facts.own.source = CalleeSignature::Source::kContract;
    facts.own.variadic = contract.variadic;
    if (layout.integers) facts.own.read = low(contract.arguments);
    else facts.own.stackWords = contract.arguments;
    if (layout.packed) {
        for (u32 n = 0; n < contract.floating; ++n) addPart(&facts.own.parts, n * bytes / 4, bytes);
        facts.own.read |= registersOf(facts.own.parts.read);
    } else {
        const u32 registers = low(contract.floating) << layout.integers;
        facts.own.read |= registers;
        if (contract.floatingBytes == 4) facts.own.single = registers;
    }
    using Returns = MemoryContract::Returns;
    const ResultKind eightBytes = layout.word == 4 ? ResultKind::kWide : ResultKind::kNarrow;
    // A convention that passes numbers in integer registers returns them there, too. No library uses a convention
    // that the compiler chose for one file: 32-bit x86 returns them on the x87 stack.
    const bool soft = layout.integers != 0 && floating == 0, x87 = layout.local || layout.integers == 0;
    switch (contract.returns) {
        case Returns::kUnknown: break;
        case Returns::kNothing: facts.returned = ResultKind::kNone; break;
        case Returns::kWord: facts.returned = ResultKind::kNarrow; break;
        case Returns::kFloat: facts.returned = x87 ? ResultKind::kX87Float : soft ? ResultKind::kNarrow : ResultKind::kFloat; break;
        case Returns::kDouble: facts.returned = x87 ? ResultKind::kX87Double : soft ? eightBytes : ResultKind::kDouble; break;
        case Returns::kEightBytes: facts.returned = eightBytes; break;
    }
    return facts;
}

/// Bytes of the number in a floating-point register. A function that only hands it on does not say.
static u8 floatingWidth(Address function, u32 unit, const std::function<SignatureFacts(Address)>& facts) {
    struct Place { Address function; u32 unit; u8 over; bool whole; u8 most; };
    std::set<std::tuple<Address, u32, u8, bool, u8>> asked;
    std::vector<Place> pending{{function, unit, 0, false, 16}};
    u8 width = 4;
    while (!pending.empty() && width < 16) {
        const Place at = pending.back();
        pending.pop_back();
        if (!asked.insert({at.function, at.unit, at.over, at.whole, at.most}).second) continue;
        const SignatureFacts known = at.function == kNoAddress || asked.size() > kMaxFunctions ? SignatureFacts{} : facts(at.function);
        const u32 bit = u32{1} << at.unit;
        // An unnamed argument is at least a double.
        const bool unknown = known.own.source == CalleeSignature::Source::kNone || (known.own.variadic && !(known.own.read & bit));
        const u8 used = (known.own.vectors & bit) || (unknown && at.whole) ? 16 : unknown || (known.own.read & ~known.own.single & bit) ? 8 : 4;
        if (std::min(used, at.most) > at.over) width = std::max(width, std::min(used, at.most));
        for (const auto& item : known.handed)
            if (item.from == at.unit) pending.push_back({item.target, item.to, std::max(at.over, item.over), at.whole || item.whole, std::min(at.most, item.most)});
        // Left where it was, it is not known to be an argument of a function nobody looked at.
        for (const auto& item : known.passed)
            if ((item.registers & bit) && facts(item.target).own.source != CalleeSignature::Source::kNone) pending.push_back({item.target, at.unit, at.over, at.whole, at.most});
    }
    return width;
}

/// The same as resolveCalleeSignature() for the parts of q0 to q3, which can be handed on one by one.
static void resolveParts(Address function, const SignatureFacts& first, const std::function<SignatureFacts(Address)>& facts, CalleeSignature* result) {
    // For every part of a function that is reached: the parts of the first one whose value can be there.
    using Held = std::array<u16, 16>;
    std::map<Address, Held> reached;
    for (unsigned n = 0; n < 16; ++n) reached[function][n] = static_cast<u16>(1u << n);
    std::vector<Address> pending{function};
    result->parts = {};
    while (!pending.empty()) {
        const Address at = pending.back();
        pending.pop_back();
        const Held held = reached[at];
        const SignatureFacts known = at == function ? first : facts(at);
        if (known.own.source == CalleeSignature::Source::kNone) {
            for (unsigned n = 0; n < 16; ++n) if (held[n] != 0 && !known.own.foreign) result->open |= registersOf(held[n]);
            continue;
        }
        const auto give = [&](Address target, unsigned part, u16 from) {
            if (from == 0) return;
            if (reached.size() >= kMaxFunctions && reached.count(target) == 0) { result->open |= registersOf(from); return; }
            u16& there = reached[target][part];
            if ((there | from) == there) return;
            there |= from;
            pending.push_back(target);
        };
        for (const auto& item : known.passed) {
            if (item.waited && facts(item.target).own.source == CalleeSignature::Source::kNone) continue;
            for (unsigned n = 0; n < 16; ++n) if (item.registers >> (kPackedRegisters + n / 4) & 1) give(item.target, n, held[n]);
        }
        for (const auto& item : known.handedParts) give(item.target, item.to, held[item.from]);
    }
    for (const auto& [at, held] : reached) {
        const VfpParts parts = at == function ? first.own.parts : facts(at).own.parts;
        for (unsigned n = 0; n < 16; ++n) {
            if (parts.read >> n & 1) result->parts.read |= held[n];
            if (parts.wide >> n & 1) result->parts.wide |= held[n];
            if (parts.whole >> n & 1) result->parts.whole |= held[n];
        }
    }
    // A part of a wider value stands for all of it.
    for (unsigned n = 0; n < 16; n += 2) if (result->parts.wide >> n & 3) result->parts.wide |= static_cast<u16>(3u << n);
    for (unsigned n = 0; n < 16; n += 4) if (result->parts.whole >> n & 15) result->parts.whole |= static_cast<u16>(15u << n);
    result->parts.read |= result->parts.wide | result->parts.whole;
    result->read = (result->read & low(kPackedRegisters)) | registersOf(result->parts.read);
}

/// The same for the words on the stack. A jump leaves them where the caller of `function` has put them.
static void resolveStack(Address function, const SignatureFacts& first, const std::function<SignatureFacts(Address)>& facts, CalleeSignature* result) {
    std::map<Address, std::set<u32>> reached{{function, {0}}};  // With the word of `function` that is the first one there.
    std::vector<std::pair<Address, u32>> pending;
    std::set<u32> lists;  // Where those begin that can be longer than the words in front of them. ~0: anywhere.
    u32 taken = 0;
    const auto look = [&](const SignatureFacts& known, u32 word) {
        const CalleeSignature& own = known.own;
        if (own.stackWords != 0) result->stackWords = std::max(result->stackWords, word + own.stackWords);
        if (own.more) lists.insert(own.list ? word + own.stackWords : ~u32{0});
        result->openStack |= own.openStack;
        for (const SignatureFacts::HandedStack& item : known.handedStack) {
            const u32 at = word + item.word;
            if (item.taken != 0) { taken = std::max(taken, at + item.taken); continue; }
            const bool followed = item.target != kNoAddress && at <= kMaxStackWords && (reached.size() < kMaxFunctions || reached.count(item.target) != 0);
            if (!followed) result->openStack = true;
            else if (reached[item.target].insert(at).second) pending.push_back({item.target, at});
        }
    };
    look(first, 0);
    while (!pending.empty()) {
        const auto [target, word] = pending.back();
        pending.pop_back();
        const SignatureFacts next = facts(target);
        result->openStack |= next.own.source == CalleeSignature::Source::kNone || next.own.variadic;
        look(next, word);
    }
    result->taken = taken > result->stackWords;
    result->stackWords = std::max(result->stackWords, taken);
    result->more = !lists.empty() || result->stackWords > kMaxStackWords;
    result->list = lists.size() == 1 && *lists.begin() == result->stackWords && !result->openStack;
    result->stackWords = std::min(result->stackWords, kMaxStackWords);
}

void CalleeSignature::takes(u32 bytes, bool all) {
    if (bytes != 0) list = false;  // Only the caller knows how many unnamed arguments there are.
    if (bytes % 4 != 0 || bytes / 4 > kMaxStackWords) return;
    stackWords = std::max(stackWords, bytes / 4);
    openStack &= bytes == 0 || !all;
}

CalleeSignature resolveCalleeSignature(Address function, const std::function<SignatureFacts(Address)>& facts) {
    const SignatureFacts first = facts(function);
    CalleeSignature result = first.own;
    if (result.source == CalleeSignature::Source::kNone) {
        result.open = 0;
        return result;
    }
    const auto pushed = [&](const SignatureFacts& from, u32 registers, bool waited) {
        for (const auto& item : from.pushed) {
            const u32 bits = item.registers & registers & ~result.read;
            if (bits == 0) continue;
            const CalleeSignature callee = facts(item.target).own;
            if (item.word < callee.stackWords) { result.read |= bits; result.keeps = false; }
            else if (waited) continue;
            else if (callee.source == CalleeSignature::Source::kNone || callee.variadic || callee.more) result.open |= bits;
        }
    };
    pushed(first, ~u32{0}, false);
    u32 handed = 0;
    const auto handedOn = [&](const SignatureFacts& from, u32 registers) {
        for (const auto& item : from.handed) handed |= u32{1} << item.from & registers;
    };
    handedOn(first, ~u32{0});
    // The registers each function was asked about. Passing them around in a circle adds nothing.
    std::map<Address, u32> asked{{function, ~u32{0}}};
    // What waited while other functions ran comes last, because it says less.
    std::vector<SignatureFacts::Passed> pending, late;
    const auto add = [&](const SignatureFacts::Passed& item) { (item.waited ? late : pending).push_back(item); };
    std::for_each(first.passed.rbegin(), first.passed.rend(), add);
    u32 bare = 0;  // Of the arguments below: those that no callee has read yet, which would say how wide they are.
    while (!pending.empty() || !late.empty()) {
        auto& from = pending.empty() ? late : pending;
        SignatureFacts::Passed item = from.back();
        from.pop_back();
        // Arguments have no gaps, except for the registers that an unnamed one leaves out.
        if ((item.between & ~result.read) != 0)
            if (const u32 between = item.between & ~(facts(item.target).own.variadic ? item.aligned : 0) & ~result.read; between != 0) {
                result.read |= between;
                result.keeps = false;
                bare |= between;
            }
        const u32 open = item.waited ? 0 : ~u32{0};
        auto known = asked.find(item.target);
        if (known != asked.end()) item.registers &= ~known->second;
        if ((item.registers | item.used) == 0) continue;
        if (known == asked.end()) {
            if (asked.size() >= kMaxFunctions) { result.open |= item.registers & open; continue; }
            known = asked.emplace(item.target, 0).first;
        }
        known->second |= item.registers;
        const SignatureFacts next = facts(item.target);
        if (next.own.source == CalleeSignature::Source::kNone) {
            result.open |= item.registers & (next.own.foreign ? next.own.open : ~u32{0}) & open;
            continue;
        }
        const u32 added = (next.own.read & item.registers) | (next.own.passedBack & item.used);
        result.keeps &= (added & ~result.read) == 0;
        result.single = (result.single & ~(added & ~next.own.single)) | (added & next.own.single & (~result.read | bare));
        result.read |= added;
        bare &= ~added;
        result.vectors |= next.own.vectors & item.registers;
        result.open |= (next.own.variadic ? ~next.own.read : next.own.open) & item.registers & open;
        pushed(next, item.registers, item.waited);
        handedOn(next, item.registers);
        for (auto passed = next.passed.rbegin(); passed != next.passed.rend(); ++passed)
            if (passed->registers & item.registers)
                add({passed->target, passed->registers & item.registers, passed->used & item.registers, passed->between & item.registers, passed->aligned, item.waited || passed->waited});
    }
    if (first.packed) resolveParts(function, first, facts, &result);
    if (!first.handedStack.empty()) resolveStack(function, first, facts, &result);
    result.open &= ~result.read;
    for (u32 n = 0; n < 32; ++n) if (handed & result.read & ~result.vectors & u32{1} << n) {
        const u8 width = floatingWidth(function, n, facts);
        if (width > 4) result.single &= ~(u32{1} << n);
        if (width > 8) result.vectors |= u32{1} << n;
    }
    return result;
}

ResultKind resolveResultKind(Address function, const std::function<SignatureFacts(Address)>& facts) {
    std::map<Address, SignatureFacts> asked;
    return resolveResult(function, [&](Address at) -> ResultSource {
        const SignatureFacts& known = asked[at] = facts(at);
        return {known.returned, known.result ? &*known.result : nullptr};
    });
}

void expectResult(IrFunction* function, const std::vector<Varnode>& others) {
    const auto registers = abiResultRegisters(function->arch);
    if (!registers.empty()) function->declaredResult = {registers.front()};
    for (const Varnode& unit : others) if (unit.valid()) function->declaredResult.push_back(unit);
}

void bindKeptRegisters(IrFunction* function, const CallSignatureOptions& options) {
    const auto registers = abiResultRegisters(function->arch);
    if (registers.empty() || !options.effects) return;
    const Varnode integer = registers.front(), second = secondResultRegister(function->arch, function->windowsAbi),
                  floating = floatingResultRegister(argumentLayout(function->arch, function->windowsAbi, options.convention));
    std::vector<Varnode> returned = function->declaredResult;
    if (!options.prototypes || !options.prototypes(function->entry).valid()) {
        // Other registers a result could have stay out of it: they would look like arguments that are passed on.
        const ResultKind kind = options.results ? options.results(function->entry) : ResultKind::kUnknown;
        returned.clear();
        if (integerResult(kind) || kind == ResultKind::kUnknown) returned.push_back(integer);
        if (kind == ResultKind::kWide) returned.push_back(second);
        if (floatingBytes(kind) != 0 || !options.results) returned.push_back(floating);
        // Nobody passes an argument there, so it can be asked about before the result is known.
        const bool x87 = function->arch == Arch::kX86_32 || (function->arch == Arch::kX86_64 && !function->windowsAbi);
        if (x87Bytes(kind) != 0 || (x87 && !options.results)) returned.push_back(x86::x87Top());
    }
    // Whoever reads a register behind a call that leaves it alone reads what was there before, unless the callee returns
    // something there. `real(double)` on soft-float ARM can leave the upper half of its argument where the one of its
    // result is.
    const ArgumentLayout evidence = evidenceLayout(function->arch, function->windowsAbi, options.convention);
    const auto declaration = [&](Address target) { return options.prototypes ? options.prototypes(target) : UserPrototype{}; };
    CalleeRegisters callees;
    callees.effect = options.effects;
    callees.arguments = [&](Address target) {
        std::vector<Varnode> found;
        if (!options.callees || declaration(target).valid()) return found;
        const u32 read = options.callees(target).read;
        for (size_t n = 0; n < evidence.units.size(); ++n) if (read >> n & 1) found.push_back(evidence.units[n]);
        return found;
    };
    callees.results = [&](Address target) {
        const UserPrototype declared = declaration(target);
        const ResultKind kind = declared.valid() ? declaredSignature(declared, evidence, function->arch, options.typeLayouts).returned :
                                options.results ? options.results(target) : ResultKind::kNone;
        const bool any = declared.valid() && kind == ResultKind::kUnknown;
        std::vector<Varnode> found;
        if (any || integerResult(kind)) found.push_back(integer);
        if (any || kind == ResultKind::kWide) found.push_back(second);
        if (any || floatingBytes(kind) != 0) found.push_back(floating);
        return found;
    };
    bindKeptRegisters(function, returned, callees);
    // A stack check stands behind both halves of a result.
    const u64 bit = second.valid() ? keptRegisterBit(function->arch, function->windowsAbi, second) : 0;
    for (IrInsn& insn : function->insns)
        if (insn.op == MintOp::kCall && insn.checks && (bit & ~insn.kept) != 0)
            if (const CallEffect effect = options.effects(insn.a.offset, 0, bit); effect.checks) insn.kept |= effect.kept;
}

CallSignatures inferCallSignatures(IrFunction* function, const CallSignatureOptions& options, SignatureFacts* facts) {
    CallSignatures result;
    result.layout = argumentLayout(function->arch, function->windowsAbi, options.convention);
    result.layout.unnamedOnStack = options.unnamedOnStack;
    result.texts = options.texts;
    if (result.layout.word == 0) return result;
    const ArgumentLayout evidence = evidenceLayout(function->arch, function->windowsAbi, options.convention);
    const ArgumentLayout clang = function->arch == Arch::kX86_32 ? argumentLayout(function->arch, function->windowsAbi, "clang-local32") : ArgumentLayout{};
    if (facts != nullptr) facts->packed = evidence.packed;
    bindKeptRegisters(function, options);
    std::vector<u64> keptBits;
    for (const Varnode& unit : evidence.units) keptBits.push_back(keptRegisterBit(function->arch, function->windowsAbi, unit));

    struct Call { u32 block = 0; CallRegisters site; CalleeSignature callee; UserPrototype declared; const ArgumentLayout* layout = nullptr; u32 untouched = 0, used = 0, computed = 0; bool direct = false, hidden = false; };
    std::vector<Call> calls;
    {
        // As long as the callees are not known, every register can hold an argument for one that is called later.
        std::function<u64(Address)> leaves;
        if (facts != nullptr && options.effects) leaves = [&](Address target) {
            u64 arguments = 0;
            for (u64 bit : keptBits) arguments |= bit;
            return options.effects(target, arguments, 0).kept;
        };
        const auto sites = callRegisters(*function, evidence.units, leaves);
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
            call.block = block.id;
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
            if (options.takesAll && (call.callee.source == CalleeSignature::Source::kNone || call.callee.openStack) && !call.declared.valid() && insn.stackBehind == StackBehindCall::kKnown) {
                const u32 known = call.callee.stackWords;
                call.callee.takes(removedBehind(*function, block, index), true);
                call.callee.taken |= call.callee.stackWords > known;
            }
            // As long as nobody knows what the callee reads, its code does.
            u64 waits = insn.kept;
            if (facts != nullptr && call.direct && options.effects && waits != 0) {
                const CallEffect effect = options.effects(insn.a.offset, 0, waits);
                waits = effect.kept | effect.unread;
            }
            // A result this function reads, in a register the callee can leave alone: that is an argument
            // passed back. How much of a floating-point register it fills nobody says.
            for (size_t n = 0; n < keptBits.size(); ++n) {
                // Somebody behind the call reads a register that the callee does not touch. So that was not written for the call.
                if ((waits & keptBits[n]) == 0 || (call.callee.read >> n & 1)) continue;
                for (u32* mask : {&call.site.written, &call.site.copied, &call.site.untouched, &call.site.used}) *mask &= ~(u32{1} << n);
            }
            // Only a function with a known list of arguments is no reader of the others.
            if (facts != nullptr) for (const auto& [write, registers] : call.site.shared) for (u32 n = 0; n < keptBits.size(); ++n) {
                const bool listed = call.declared.valid() || call.callee.source != CalleeSignature::Source::kNone;
                const bool read = call.callee.read >> n & 1, left = (waits & keptBits[n]) != 0 || (listed && !call.callee.variadic);
                if ((registers >> n & 1) && (read || !left)) facts->shared.push_back({function->insns[write].address, insn.address, n});
            }
            const u32 back = call.callee.passedBack & call.site.used & ~call.callee.read;
            call.callee.read |= back & low(evidence.integers);
            call.hidden = back >> evidence.integers != 0;
            call.untouched = call.site.untouched;
            call.used = call.site.used;
            // Nobody else reads these. So a callee that nobody knows yet does.
            if (evidence.local && call.direct && facts != nullptr) call.computed = call.site.written & (evidence.packed ? ~low(evidence.integers) : ~u32{0});
            call.layout = &result.layout;
            if (evidence.local) {
                call.layout = &chosenLayout(call.callee, result.layout, evidence, clang);
                for (u32* mask : {&call.site.written, &call.site.copied, &call.site.untouched, &call.site.destroyed, &call.site.returned,
                                  &call.callee.read, &call.callee.single, &call.callee.vectors, &call.callee.open})
                    *mask = moved(*mask, evidence, *call.layout);
            }
            calls.push_back(std::move(call));
        }
    }

    bool floating = false, x87 = false;
    for (const IrInsn& insn : function->insns) {
        if ((insn.op != MintOp::kCall && insn.op != MintOp::kTailCall) || !insn.a.isConstant()) continue;
        const auto [target, added] = result.returned.try_emplace(insn.a.offset, ResultKind::kUnknown);
        if (added) {
            const UserPrototype declared = options.prototypes ? options.prototypes(insn.a.offset) : UserPrototype{};
            if (declared.valid()) target->second = declaredSignature(declared, evidence, function->arch, options.typeLayouts).returned;
            else if (options.results) target->second = options.results(insn.a.offset);
        }
        floating |= insn.op == MintOp::kCall && floatingBytes(target->second) != 0;
        x87 |= insn.op == MintOp::kCall && x87Bytes(target->second) != 0;
    }
    // Registers in which this function gets a parameter of its own.
    std::optional<u32> parameters;
    const auto parameter = [&](u32 n, const ArgumentLayout& layout) {
        if (!parameters) {
            const UserPrototype declared = options.prototypes ? options.prototypes(function->entry) : UserPrototype{};
            const CalleeSignature own = declared.valid() ? declaredSignature(declared, evidence, function->arch, options.typeLayouts).own :
                                        options.callees ? options.callees(function->entry) : CalleeSignature{};
            // Words on the stack follow a full set of registers.
            const u32 integers = own.stackWords != 0 ? evidence.integers : length(own.read & low(evidence.integers));
            parameters = low(integers) | low(length(own.read >> evidence.integers)) << evidence.integers;
        }
        return (moved(*parameters, evidence, layout) >> n & 1) != 0;
    };
    const auto resultOf = [&](const IrInsn& insn) {
        const auto known = insn.op == MintOp::kCall && insn.a.isConstant() ? result.returned.find(insn.a.offset) : result.returned.end();
        return known == result.returned.end() ? ResultKind::kUnknown : known->second;
    };
    // What the last call in front of an instruction returns. Not known where several ways lead there.
    const auto returnedBefore = [&](u32 blockId, u32 index) {
        for (size_t steps = 0; steps < 64; ++steps) {
            const IrBlock& block = function->blocks[blockId];
            while (index-- > block.firstInsn) {
                const IrInsn& insn = function->insns[index];
                if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) return resultOf(insn);
            }
            if (block.predecessors.size() != 1) break;
            blockId = block.predecessors.front();
            index = function->blocks[blockId].firstInsn + function->blocks[blockId].insnCount;
        }
        return ResultKind::kUnknown;
    };
    const auto holdsResult = [&](const Varnode& unit, ResultKind kind) {
        const auto registers = abiResultRegisters(function->arch);
        if (!registers.empty() && unit == registers.front()) return integerResult(kind) || kind == ResultKind::kUnknown;
        if (unit == secondResultRegister(function->arch, function->windowsAbi)) return kind == ResultKind::kWide;
        return unit == floatingResultRegister(result.layout) && floatingBytes(kind) != 0;
    };
    // On some way to an instruction `unit` holds what a call left there, and that is no result of it.
    const auto leftOver = [&](const Varnode& unit, u32 blockId, u32 index) {
        const u64 bit = keptRegisterBit(function->arch, function->windowsAbi, unit);
        std::vector<std::pair<u32, u32>> pending{{blockId, index}};
        std::set<u32> seen;
        for (size_t steps = 0; !pending.empty() && steps < 64; ++steps) {
            auto [id, at] = pending.back();
            pending.pop_back();
            const IrBlock& block = function->blocks[id];
            bool found = false;
            while (!found && at-- > block.firstInsn) {
                const IrInsn& insn = function->insns[at];
                const bool call = (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) && (insn.kept & bit) == 0;
                if (call && !holdsResult(unit, resultOf(insn))) return true;
                found = call || insn.dest.overlaps(unit);
            }
            if (!found) for (const u32 before : block.predecessors)
                if (seen.insert(before).second) pending.push_back({before, function->blocks[before].firstInsn + function->blocks[before].insnCount});
        }
        return false;
    };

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
        u32 bound = 0, between = 0, aligned = 0;
        if (!declared || (call.declared.variadic && call.callee.source != CalleeSignature::Source::kNone)) {
            const CalleeSignature& callee = call.callee;
            // Where unnamed arguments are on the stack, a register behind the named ones is none.
            const bool registers = !callee.variadic || !options.unnamedOnStack;
            const u32 written = proven[insn.address] & (registers ? ~u32{0} : callee.read);
            const bool cut = call.hidden || (layout.packed && !callee.variadic && ((written | callee.read) & ~registersOf(callee.parts.read)) >> layout.integers);
            auto entries = shownRegisters(declared ? written & ~callee.read : written, callee, layout);
            // What an earlier call left there is not a value of this function. When the callee does not read the register,
            // it is enough that one way leads there like that: a compiler sets an argument on all of them, or on none.
            const u32 unread = callee.source == CalleeSignature::Source::kCode ? ~(callee.read | callee.open) : 0;
            u32 left = call.site.destroyed & (~call.site.written | unread);
            for (u32 n = 0; n < layout.units.size(); ++n)
                if ((call.site.returned & unread) >> n & 1 && leftOver(layout.units[n], call.block, call.site.instruction)) left |= u32{1} << n;
            const auto lost = [&](const Entry& entry) { return !entry.pair && (left >> entry.unit & 1); };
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
                               callee.taken ? CallSignature::Source::kStack :
                               callee.source == CalleeSignature::Source::kNone || ((callee.open != 0 || callee.openStack) && callee.read == 0 && callee.stackWords == 0) ?
                                                                                      CallSignature::Source::kSite : CallSignature::Source::kCallee;
            signature.complete = callee.source != CalleeSignature::Source::kNone && callee.open == 0 && !callee.variadic && !dropped;
            // The same instructions can pass (word, wide) and (word, r1, word, word). Even an untouched r1
            // can be a parameter that the caller only hands on, so its absence from the header proves nothing.
            if (layout.pairs && signature.source == CallSignature::Source::kSite) {
                signature.ambiguousPair = std::any_of(entries.begin(), entries.end(), [](const Entry& entry) { return entry.pair; });
                if (signature.ambiguousPair) signature.complete = false;
            }
            UserPrototype& prototype = signature.prototype;
            if (declared) prototype = call.declared;
            else { prototype.returnType = wordType(layout); prototype.callingConvention = layout.convention; }
            signature.named = prototype.parameters.size();
            prototype.variadic = callee.variadic;
            const bool words = addParameters(entries, callee, layout, declared, &signature, [&](u32 unit) {
                if (!(left >> unit & 1)) bound |= u32{1} << unit;
            });
            if (words && !declared && callee.stackWords != 0) {
                const u64 stack = function->arch == Arch::kAArch64 ? arm64::kSp : layout.pairs ? arm32::kSp :
                                  function->arch == Arch::kRiscV32 || function->arch == Arch::kRiscV64 ? riscv::kSp : x86::kRsp;
                insn.callInputs.push_back(Varnode::reg(stack, layout.word));
            }
            if (callee.variadic && registers) unnamedCanFollow(entries, call.site, layout, &signature);
            else signature.more = callee.variadic || callee.more || !words;
            signature.goesOn = !declared && callee.openStack && registersFilled(entries, layout);
            if (facts == nullptr && !declared && signature.source == CallSignature::Source::kSite) {
                // Nothing says how many there are. A value that is not there for this call alone can be one, too.
                const u32 reached = callee.source == CalleeSignature::Source::kNone ? ~u32{0} : callee.open;
                const Varnode target = targetRegister(*function, call.site.instruction);
                othersCanFollow(entries, layout, [&](u32 n) {
                    if (!(reached >> n & 1) || (call.site.destroyed >> n & 1)) return false;
                    if (layout.units[n].overlaps(target)) return false;
                    return (!(call.site.untouched >> n & 1) || parameter(n, layout)) &&
                           (!(call.site.returned >> n & 1) || holdsResult(layout.units[n], returnedBefore(call.block, call.site.instruction)));
                }, &signature);
            }
            signature.list = callee.list && words;
            if (cut) {
                signature.more = true;
                signature.passing = false;
                signature.complete = false;
                // Not shown as arguments, but what is computed there has a reader.
                if (layout.packed) bound |= written & call.site.written & ~low(layout.integers);
            }
            if (facts != nullptr && call.direct && callee.source == CalleeSignature::Source::kNone) {
                between = bound & call.site.untouched & ~written;
                bound &= ~between;
                // shownRegisters() knows a 64-bit value by both of its halves. RISC-V32 often reads one of them for something else too.
                if (!layout.pairs && layout.word == 4)
                    for (u32 n = 1; n + 2 < layout.integers; n += 2) aligned |= u32{1} << n;
            }
            for (size_t n = 0; n < layout.units.size(); ++n)
                if ((bound >> n & 1) && std::find(insn.callInputs.begin(), insn.callInputs.end(), layout.units[n]) == insn.callInputs.end())
                    insn.callInputs.push_back(layout.units[n]);
            if (insn.callInputs.size() > kMaxCallInputs) insn.callInputs.resize(kMaxCallInputs);
            result.calls.insert_or_assign(insn.address, std::move(signature));
        }
        if (facts == nullptr) continue;
        for (u32 n = 0; n < evidence.units.size(); ++n)
            if ((call.computed >> n & 1) && insn.callInputs.size() < kMaxCallInputs && std::find(insn.callInputs.begin(), insn.callInputs.end(), evidence.units[n]) == insn.callInputs.end())
                insn.callInputs.push_back(evidence.units[n]);
        // Whatever is known about the callee, it says which parts of these registers it reads.
        const u32 whole = evidence.packed && call.direct ? call.untouched & ~low(evidence.integers) : 0;
        if (whole != 0) facts->passed.push_back({insn.a.offset, whole});
        if (declared) continue;
        const u32 rest = call.untouched & ~moved(bound, layout, evidence) & ~whole;
        if (call.direct && call.site.waited != 0 && call.callee.source != CalleeSignature::Source::kContract) facts->passed.push_back({insn.a.offset, call.site.waited, 0, 0, 0, true});
        if (rest != 0 && call.callee.source == CalleeSignature::Source::kContract && call.callee.variadic && !options.unnamedOnStack)
            facts->unnamed.push_back({insn.address, rest});
        if (rest == 0 || call.callee.source == CalleeSignature::Source::kContract) continue;
        if (call.direct) facts->passed.push_back({insn.a.offset, rest, rest & call.used & low(evidence.integers), rest & moved(between, layout, evidence), moved(aligned, layout, evidence)});
        else facts->own.open |= evidence.local ? rest & low(result.layout.integers) : rest;  // A function whose address is taken has the standard convention.
    }
    if (facts != nullptr) for (const IrInsn& insn : function->insns)
        if (insn.op == MintOp::kIntrinsic || insn.op == MintOp::kTailCall || (insn.op == MintOp::kBranchInd && !insn.targetsProven)) {
            facts->own.open = ~u32{0};
            facts->own.openStack = true;
        }

    if (!options.prototypes || !options.prototypes(function->entry).valid()) {
        const ResultKind kind = options.results ? options.results(function->entry) : ResultKind::kUnknown;
        const Varnode second = kind == ResultKind::kWide ? secondResultRegister(function->arch, function->windowsAbi) : Varnode{};
        expectResult(function, {floating ? floatingResultRegister(result.layout) : Varnode{}, second, x87 ? x86::x87Top() : Varnode{}});
        const CalleeSignature own = options.callees ? options.callees(function->entry) : CalleeSignature{};
        result.unknown = options.callees && own.source == CalleeSignature::Source::kNone;
        if (own.source != CalleeSignature::Source::kNone) {
            const auto registers = abiResultRegisters(function->arch);
            std::vector<Varnode> returned;
            if (floatingBytes(kind) != 0) returned = {floatingResultRegister(result.layout)};
            else if (x87Bytes(kind) != 0) returned = {x86::x87Top()};
            else if (!noResult(kind) && !registers.empty()) returned = {registers.front(), second};
            result.own = ownSignature(own, returned, kind, result.layout, evidence, clang);
        }
    }
    result.second = secondResult(*function);
    if (facts != nullptr) facts->second = result.second;
    return result;
}

std::optional<AbiModel> formatCall(const MemoryContract& contract, const std::string* literal, const ArgumentLayout& layout, Arch arch, ByteOrder order) {
    if (!contract.variadic || contract.arguments == 0 || layout.word == 0) return std::nullopt;
    UserPrototype prototype;
    prototype.returnType = wordType(layout);
    prototype.callingConvention = layout.convention;
    prototype.byteOrder = order;
    prototype.variadic = true;
    prototype.unnamedOnStack = layout.unnamedOnStack;
    prototype.parameters.assign(contract.arguments, {wordType(layout), {}});
    if (literal != nullptr) {
        const auto asked = formatArguments(*literal, layout.word, layout.shared, scansText(contract.symbol));
        if (!asked) return std::nullopt;
        prototype.parameters.insert(prototype.parameters.end(), asked->parameters.begin(), asked->parameters.end());
    }
    AbiModel model;
    if (!buildAbiModel(arch, prototype, &model).ok()) return std::nullopt;
    return model;
}

void readOwnSignature(const SsaFunction& body, const std::string& convention, SignatureFacts* facts, const FormatCalls& formats) {
    const ArgumentLayout standard = argumentLayout(body.arch, body.windowsAbi, convention);
    facts->result = resultEvidence(body, floatingResultRegister(standard), standard.number.valid());
    facts->result->second = facts->second;
    const ArgumentLayout layout = evidenceLayout(body.arch, body.windowsAbi, convention);
    facts->packed = layout.packed;
    InterproceduralPrototypeReport report;
    InterproceduralPrototypeOptions options;
    options.convention = layout.convention;
    options.returned = [&](Address) {
        const u8 bytes = std::max(facts->result->floating, facts->result->floatingMoved);
        if (facts->result->x87 != 0) return ResultKind::kX87Double;
        // Where nothing says that a number comes back, the code that reads what is left in its register knows how wide it is.
        return bytes == 16 ? ResultKind::kVector : bytes == 4 || bytes == 0 ? ResultKind::kFloat : layout.packed ? ResultKind::kDouble : ResultKind::kUnknown;
    };
    options.handed = true;
    options.formats = formats;
    for (const auto& item : facts->shared) if (item.unit < layout.units.size()) options.shared.push_back({item.write, item.call, layout.units[item.unit].offset});
    if (layout.word == 0 || !inferInterproceduralPrototypes({&body}, {}, {}, &report, options).ok() || report.functions.empty()) return;
    const auto found = std::find_if(report.functions.begin(), report.functions.end(), [&](const auto& item) { return item.entry == body.entry; });
    if (found == report.functions.end()) return;
    CalleeSignature& own = facts->own;
    own.source = CalleeSignature::Source::kCode;
    own.variadic = found->variadic;
    own.stackWords = std::min(found->stackWords, kMaxStackWords);
    own.more = found->stackKept || found->stackWords > kMaxStackWords;
    own.list = found->stackList && !own.variadic && (body.arch == Arch::kX86_32 || formats.unnamedOnStack) && found->stackWords <= kMaxStackWords;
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
    own.keeps = (own.read != 0 || found->parts.read != 0) && own.read == kept && (found->parts.read == 0 || found->partsKept);
    // C has a named parameter in front of the others, whether the function looks at it or not.
    if (own.variadic && layout.integers != 0 && (own.read & low(layout.integers)) == 0) own.read |= 1;
    if (layout.packed) {
        own.parts = found->parts;
        own.read |= registersOf(own.parts.read);
        own.passedBack |= found->passedBack >> found->parameters.size() << layout.integers;
        facts->handedParts = found->handedParts;
    }
    for (const auto& item : found->handedStack) facts->handedStack.push_back({item.target, item.word});
    for (const auto& item : found->pushed) {
        // The integer registers come first.
        if (item.position >= layout.integers) continue;
        if (item.target == kNoAddress) own.open |= u32{1} << item.position;
        else facts->pushed.push_back({item.target, u32{1} << item.position, item.word});
    }
    for (const auto& item : facts->unnamed)
        if (!std::binary_search(found->formatted.begin(), found->formatted.end(), item.call)) own.open |= item.registers;
    own.open &= ~own.read;
    const auto unit = [&](u64 storage) {
        for (u32 n = layout.integers; n < layout.units.size(); ++n) if (layout.units[n].offset == storage) return n;
        return u32{32};
    };
    for (const auto& item : found->handed)
        if (const u32 from = unit(item.from), to = unit(item.to); from < 32 && to < 32) facts->handed.push_back({item.target, from, to, item.over, item.whole, item.most});
}

}  // namespace mint
