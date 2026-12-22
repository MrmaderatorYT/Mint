// Compares inferred call signatures with the storage of the declared types (ABI-03).
//
// usage: mint_signature_inference_test image prototypes
// Each line of `prototypes` is one of
//   T <type declaration>
//   F <symbol> <TAB> <prototype>
// Prints one line per function: symbol, positions found, positions declared. An inferred position that the
// declaration does not use, or one that is wider than it, is an error. The image is only read.
#include <algorithm>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>

#include "mint/analysis/abi_model.h"
#include "mint/analysis/interprocedural_prototypes.h"
#include "mint/ir/registers.h"
#include "mint/session.h"

using namespace mint;
namespace {
struct Position { bool floating, stack; u64 at; bool operator<(const Position& o) const { return std::tie(floating, stack, at) < std::tie(o.floating, o.stack, o.at); } };
/// Declared bytes of every argument position.
std::map<Position, unsigned> declared(const AbiModel& model, unsigned word) {
    std::map<Position, unsigned> result;
    for (const auto& value : model.parameters) for (const auto& piece : value.pieces) {
        const unsigned width = value.indirect ? word : piece.width;
        if (piece.storage.isRegister() && piece.storage.valid()) { auto& bytes = result[{piece.floating, false, piece.storage.offset}]; bytes = std::max<unsigned>(bytes, width); continue; }
        for (u64 at = u64(piece.stackOffset) / word * word; at < u64(piece.stackOffset) + width; at += word)
            result[{false, true, at}] = std::min<unsigned>(word, unsigned(u64(piece.stackOffset) + width - at));
    }
    for (const auto& piece : model.hiddenResult)
        if (piece.kind == AbiStorageKind::kRegister) result[{false, false, piece.storage.offset}] = word; else result[{false, true, u64(piece.stackOffset)}] = word;
    return result;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    Session session;
    if (!session.openPath(argv[1]).ok() || !session.analyze().ok()) { std::cerr << "cannot analyze " << argv[1] << "\n"; return 1; }
    const std::string text = session.interproceduralText();
    const auto& report = session.prototypeEvidence();
    if (report.functions.empty()) { std::cerr << text << "\n"; return 1; }
    const unsigned word = session.image().pointerSize();
    DataTypeManager types(static_cast<u8>(word));
    std::ifstream input(argv[2]);
    unsigned errors = 0;
    if (!report.converged) { std::cerr << "no fixed point\n"; ++errors; }
    for (std::string line; std::getline(input, line);) {
        if (line.rfind("T ", 0) == 0) { if (!types.define(line.substr(2)).ok()) { std::cerr << "type: " << line << "\n"; return 1; } continue; }
        const size_t tab = line.find('\t');
        const std::string name = line.substr(2, tab - 2);
        const auto fail = [&](const std::string& why) { std::cerr << name << ": " << why << "\n"; ++errors; };
        UserPrototype prototype;
        AbiModel model;
        const Status parsed = parseUserPrototype(line.substr(tab + 1), &prototype);
        if (!parsed.ok()) { fail(parsed.toString()); continue; }
        prototype.byteOrder = session.image().memory().byteOrder();
        const auto function = std::find_if(report.functions.begin(), report.functions.end(), [&](const auto& f) { return session.displayNameAt(f.entry) == name; });
        if (function == report.functions.end()) { fail("not analyzed"); continue; }
        const Arch arch = function->architecture;
        if (prototype.callingConvention.empty()) prototype.callingConvention = session.image().defaultCallingConvention();
        if (prototype.callingConvention.empty() && arch == Arch::kX86_64 && session.image().format() == ImageFormat::kPe64) prototype.callingConvention = "windows64";
        if (prototype.callingConvention.empty()) (void)defaultAbiConvention(arch, &prototype.callingConvention);
        const Status built = buildAbiModel(arch, prototype, &model, [&](const std::string& type, DataTypeLayout* layout) { return types.resolve(type, layout); });
        if (!built.ok()) { fail(built.toString()); continue; }
        const auto truth = declared(model, word);
        std::vector<AbiSlotLayout> slots, floating;
        (void)abiArgumentSlots(arch, prototype.callingConvention, &slots);
        (void)abiFloatingSlots(arch, prototype.callingConvention, &floating);
        slots.insert(slots.end(), floating.begin(), floating.end());
        if (std::getenv("MINT_SHOW")) for (const auto& [position, bytes] : truth) std::cerr << name << " declares " << position.floating << position.stack << ' ' << position.at << ':' << bytes << "\n";
        size_t found = 0, exact = 0;
        for (size_t n = 0; n < function->parameters.size(); ++n) {
            const auto& parameter = function->parameters[n];
            if (!parameter.width && !parameter.pointer) continue;
            const auto& slot = slots.at(n);
            const std::string place = (slot.floating ? "floating " : "") + std::string(parameter.stack ? "stack +" : "register ") + std::to_string(slot.offset);
            const auto match = truth.find({slot.floating, parameter.stack, slot.offset});
            if (match == truth.end()) { fail("invented parameter in " + place + ": " + parameter.provenance.front()); continue; }
            ++found;
            exact += parameter.width == match->second;
            // RV64 passes 32-bit integers sign-extended, so a body may read all of the register.
            if (parameter.width > std::max(match->second, arch == Arch::kRiscV64 ? 8u : 4u) && !(parameter.floating && parameter.width <= 8 && match->second == 4)) fail(place + " is " + std::to_string(parameter.width) + " bytes, declared " + std::to_string(match->second));
        }
        // Results. Only what a caller reads is a fact about the declaration.
        const bool floats = !model.result.pieces.empty() && model.result.pieces[0].floating;
        const bool returns = !model.result.pieces.empty() || !model.hiddenResult.empty();
        std::string result = "-";
        if (function->floatingResult.width) { result = "f" + std::to_string(function->floatingResult.width * 8); if (!floats) fail("invented floating result"); }
        else if (function->result.binding == PrototypeBindingState::kProven) { result = "i" + std::to_string(function->result.width * 8); if (floats || !returns) fail("invented integer result"); }
        if (function->secondResult.width) { result += "+" + std::to_string(function->secondResult.width * 8); if (model.result.pieces.size() < 2) fail("invented second result register"); }
        if (function->indirectResult) { result += "@x8"; if (model.hiddenResult.empty()) fail("invented indirect result"); }
        if (prototype.variadic != function->variadic && arch != Arch::kX86_32) fail(prototype.variadic ? "the variadic body is not recognized" : "invented variadic body");
        std::cout << name << ' ' << found << ' ' << truth.size() << ' ' << exact << ' ' << result << "\n";
    }
    size_t proven = 0, open = 0;
    std::map<std::string, size_t> reasons;
    for (const auto& call : report.calls) for (const auto& argument : call.arguments) {
        if (call.targets.size() != 1) continue;
        const auto callee = std::find_if(report.functions.begin(), report.functions.end(), [&](const auto& f) { return f.entry == call.targets[0]; });
        if (callee == report.functions.end() || argument.slot >= callee->parameters.size() || !callee->parameters[argument.slot].width) continue;
        if (argument.state == PrototypeBindingState::kProven) ++proven; else { ++open; ++reasons[argument.reason]; }
    }
    std::cout << "calls " << proven << ' ' << proven + open << "\n";
    for (const auto& reason : reasons) std::cout << "open " << reason.second << ' ' << reason.first << "\n";
    return errors ? 1 : 0;
}
