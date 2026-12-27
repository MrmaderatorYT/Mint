#include "mint/session.h"

#include <algorithm>
#include <iterator>
#include <memory>

#include "mint/analysis/address_entries.h"
#include "mint/analysis/library_contracts.h"
#include "mint/decompile/c_emitter.h"
#include "mint/ir/ir_simplify.h"
#include "mint/loader/image_text.h"
#include "mint/ssa/ssa_builder.h"

namespace mint {
namespace {
/// Bytes that are no instruction put reads into the text that nobody performs. The call in front of
/// them does not return, so all that follows it goes.
bool stopAtUndecodable(IrFunction* function) {
    for (const IrBlock& block : function->blocks) {
        const u32 end = block.firstInsn + block.insnCount;
        u32 after = end;
        for (u32 index = block.firstInsn; index < end; ++index) {
            const IrInsn& insn = function->insns[index];
            if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd) after = index + 1;
            if (insn.op != MintOp::kIntrinsic || insn.intrinsicId != 0) continue;
            if (after == end || !block.successors.empty()) return false;
            for (index = after; index < end; ++index) {
                const Address address = function->insns[index].address;
                function->insns[index] = {};
                function->insns[index].op = MintOp::kTrap;
                function->insns[index].address = address;
            }
        }
    }
    return true;
}
}  // namespace
/// Which scratch registers a call leaves alone. A function outside of the image can destroy them all,
/// and so can one that is called through the linkage table: another library can replace it.
CallEffect Session::callEffect(Address target, u64 always, u64 ifCheck, Lifter* lifter) {
    return resolveCallEffect(target, always, ifCheck, [&](Address address) -> RegisterEffects {
        const auto known = registerEffects_.find(address);
        if (known != registerEffects_.end()) return known->second;
        if (cancel_.load(std::memory_order_relaxed)) return {};
        RegisterEffects& result = registerEffects_[address];
        const Function* function = image_.pltStubs().count(address) == 0 ? analyzer_.functionAt(image_.canonicalAddress(address)) : nullptr;
        if (const auto code = function != nullptr ? liftedBody(*function, lifter) : nullptr; code != nullptr) {
            RegisterEffects known = registerEffects(*code);
            if (function->incomplete || function->undecodableSites != 0) {
                // Code is missing, but what it needs up to there is certain.
                result.needed = known.needed;
                result.passed = std::move(known.passed);
            } else {
                result = std::move(known);
            }
        } else if (const UserPrototype declared = declarationAt(address); declared.valid()) {
            const bool windows = image_.format() == ImageFormat::kPe64;
            const ArgumentLayout layout = argumentLayout(image_.arch(), windows, image_.defaultCallingConvention());
            const SignatureFacts facts = declaredSignature(declared, layout, image_.arch(),
                [this](const std::string& type, DataTypeLayout* out) { return program_.types().resolve(type, out); });
            for (size_t n = 0; n < layout.units.size(); ++n) if (facts.own.read >> n & 1) result.needed |= keptRegisterBit(image_.arch(), windows, layout.units[n]);
        }
        return result;
    });
}
/// What the code of one function says about its arguments. Nothing for a function outside of the image.
SignatureFacts Session::signatureFacts(Address target, Lifter* lifter) {
    const auto known = signatureFacts_.find(target);
    if (known != signatureFacts_.end()) return known->second;
    SignatureFacts& result = signatureFacts_[target];
    Address entry = image_.canonicalAddress(target);
    CallSignatureOptions options;
    options.convention = image_.defaultCallingConvention();
    options.prototypes = [this](Address address) { return declarationAt(address); };
    options.typeLayouts = [this](const std::string& type, DataTypeLayout* layout) { return program_.types().resolve(type, layout); };
    options.unnamedOnStack = unnamedOnStack();
    const bool windows = image_.format() == ImageFormat::kPe64;
    const ArgumentLayout evidence = evidenceLayout(image_.arch(), windows, options.convention);
    // Only the functions of the file itself get arguments in the registers that the compiler can choose.
    if (evidence.local) {
        result.own.foreign = true;
        result.own.open = (u32{1} << argumentLayout(image_.arch(), windows, options.convention).integers) - 1;
    }
    if (const UserPrototype declared = declarationAt(target); declared.valid())
        if (SignatureFacts known = declaredSignature(declared, evidence, image_.arch(), options.typeLayouts); known.own.source != CalleeSignature::Source::kNone) result = std::move(known);
    if (const auto stub = image_.pltStubs().find(target); stub != image_.pltStubs().end()) {
        // A call through the image's own linkage table. Another library can replace the
        // function, but not what its callers pass to it.
        const ElfSymbol* symbol = image_.findSymbol(stub->second);
        if (symbol == nullptr || symbol->undefined || symbol->value == 0) return result;
        entry = image_.canonicalAddress(symbol->value);
    }
    const Function* function = analyzer_.functionAt(entry);
    if (function == nullptr) return result;
    result.own.foreign = false;
    result.own.open = 0;
    const auto code = liftedBody(*function, lifter);
    if (code == nullptr) return result;
    IrFunction ir = *code;
    if (function->undecodableSites != 0 && !stopAtUndecodable(&ir)) return result;
    ArgumentLayout layout = argumentLayout(ir.arch, ir.windowsAbi, options.convention);
    layout.unnamedOnStack = options.unnamedOnStack;
    if (const UserPrototype declared = declarationAt(entry); declared.valid())
        return result = declaredSignature(declared, evidenceLayout(ir.arch, ir.windowsAbi, options.convention), ir.arch, options.typeLayouts);
    const auto contracts = importContracts();
    options.callees = [&](Address address) {
        const auto contract = contracts(address, false);
        return contract ? contractSignature(*contract, layout).own : CalleeSignature{};
    };
    options.effects = [this, lifter](Address address, u64 always, u64 ifCheck) { return callEffect(address, always, ifCheck, lifter); };
    SignatureFacts facts;
    bindCallInputs(&ir, options.prototypes, options.typeLayouts);
    inferCallSignatures(&ir, options, &facts);
    SsaFunction body;
    if (!simplifyIr(&ir).ok() || !buildSsa(ir, &body).ok() || !body.verify().empty()) return result;
    FormatCalls formats;
    formats.arguments = [&](Address address, const Address* format) -> std::optional<AbiModel> {
        const auto contract = contracts(address, false);
        if (!contract) return std::nullopt;
        const std::string literal = format != nullptr ? formatText(*format) : std::string();
        return formatCall(*contract, format != nullptr ? &literal : nullptr, layout, body.arch, body.byteOrder);
    };
    formats.fixedWord = [this](Address address, u8 bytes, u64* value) { return fixedWord(image_, address, bytes, value); };
    formats.unnamedOnStack = unnamedOnStack();
    readOwnSignature(body, options.convention, &facts, formats);
    if (function->incomplete || function->undecodableSites != 0) {
        facts.own.open = ~facts.own.read;
        facts.own.openStack = true;
        facts.result->open = true;
    }
    if (function->removalKnown) {
        facts.own.takes(function->removedArguments, windows);
        if (windows && function->removedArguments != 0) facts.handedStack.clear();
    }
    // Nobody looks into an import. On Windows one that takes its arguments off the stack takes all of them.
    if (windows && image_.arch() == Arch::kX86_32)
        for (auto& item : facts.handedStack) if (item.target != kNoAddress && analyzer_.functionAt(item.target) == nullptr)
            if (const i64 removed = removedArguments(item.target); removed > 0 && removed % 4 == 0) item.taken = static_cast<u32>(removed / 4);
    return result = std::move(facts);
}

/// Apple's convention for AArch64.
bool Session::unnamedOnStack() const { return image_.format() == ImageFormat::kMachO64 && image_.arch() == Arch::kAArch64; }

/// A text of any length, for an argument that has to be one.
std::string Session::formatText(Address address) const { return canHoldText(address) ? byteTextAt(image_.memory(), address, 0).literal : std::string(); }

CallSignatureOptions Session::callSignatures() {
    // Scoped to one decompilation: the bound counts the functions a text rests on, whether somebody
    // happened to look at them before or not.
    struct Work {
        Lifter lifter;
        MemoryContractResolver contracts;
        ArgumentLayout layout;
        std::vector<Address> asked;  // In order.
        std::map<Address, SignatureFacts> facts;
        std::map<Address, CalleeSignature> signatures;
        std::map<Address, ResultKind> results;
    };
    constexpr size_t kMaxFunctions = 2048;
    auto work = std::make_shared<Work>();
    CallSignatureOptions options;
    options.convention = image_.defaultCallingConvention();
    options.takesAll = image_.format() == ImageFormat::kPe64;
    options.unnamedOnStack = unnamedOnStack();
    options.texts = [this](Address address) { return formatText(address); };
    work->contracts = importContracts();
    work->layout = argumentLayout(image_.arch(), image_.format() == ImageFormat::kPe64, options.convention);
    const auto answer = [this, work = work.get()](auto& answers, Address target, const auto& resolve) {
        if (const auto known = answers.find(target); known != answers.end()) {
            std::vector<Address> all;
            std::set_union(work->asked.begin(), work->asked.end(), known->second.asked.begin(), known->second.asked.end(), std::back_inserter(all));
            if (all.size() <= kMaxFunctions) { work->asked = std::move(all); return known->second.answer; }
        }
        std::vector<Address> asked;
        bool whole = true;  // Nothing has kept it from what it wanted to know.
        const auto result = resolve(target, [&](Address address) -> SignatureFacts {
            if (cancel_.load(std::memory_order_relaxed)) { whole = false; return {}; }
            if (const auto at = std::lower_bound(work->asked.begin(), work->asked.end(), address); at == work->asked.end() || *at != address) {
                if (work->asked.size() >= kMaxFunctions) { whole = false; return {}; }
                work->asked.insert(at, address);
            }
            asked.push_back(address);
            const auto [known, added] = work->facts.try_emplace(address);
            if (!added) return known->second;
            const auto contract = work->contracts(address, false);
            return known->second = contract ? contractSignature(*contract, work->layout) : signatureFacts(address, &work->lifter);
        });
        std::sort(asked.begin(), asked.end());
        asked.erase(std::unique(asked.begin(), asked.end()), asked.end());
        constexpr size_t kMaxAsked = 250000;
        if (!whole || asked.size() > kMaxAsked || answers.count(target) != 0) return result;
        if (calleeAnswers_.asked + asked.size() > kMaxAsked) calleeAnswers_ = {};
        calleeAnswers_.asked += asked.size();
        answers[target] = {result, std::move(asked)};
        return result;
    };
    options.callees = [this, work, answer](Address target) -> CalleeSignature {
        const auto [entry, added] = work->signatures.try_emplace(target);
        return added ? entry->second = answer(calleeAnswers_.signatures, target, resolveCalleeSignature) : entry->second;
    };
    options.effects = [this, work](Address target, u64 always, u64 ifCheck) { return callEffect(target, always, ifCheck, &work->lifter); };
    options.results = [this, work, answer](Address target) -> ResultKind {
        const auto [entry, added] = work->results.try_emplace(target);
        return added ? entry->second = answer(calleeAnswers_.results, target, resolveResultKind) : entry->second;
    };
    return options;
}
}  // namespace mint
