// The recovered layouts of compiled C against the offsets its compiler wrote down (TYPE-04).
//
// usage: mint_compiled_layouts IMAGE
//   wrong   function  what
//   strict  function               The convention model does not apply to it, so it only knows its own accesses.
//   wide    function  field        One access over several members.
//   facts   functions  modelled  layouts of declared objects  fields that are a member  a part of one  several  shown by other functions  fields that had to be there  arguments handed on without a look
// IMAGE is fixtures/compiled_layouts.c for one target. It is only read.
#include <set>
#include <sstream>

#include "compiled_program.h"
#include "mint/ir/interprocedural_types.h"

using namespace mint;
namespace {
struct Member { i64 offset; u16 size, kind, target; };
struct Declared { i64 size = 0; std::vector<Member> members; };
struct Place { u16 type; i64 shift; bool operator==(const Place& other) const { return type == other.type && shift == other.shift; } };
enum : u16 { kPointer = 5, kReal = 8 };  // Classes of the compiler.

struct Truth {
    std::map<u16, Declared> types;
    std::map<std::string, std::map<unsigned, Place>> arguments;
    std::map<std::string, Place> results;
    std::map<std::string, std::map<unsigned, std::vector<Member>>> shown;  // By function and argument.
    std::map<std::string, std::map<std::string, std::vector<Member>>> given;  // By function and callee.
    std::map<std::string, std::set<unsigned>> varies;

    bool read(const ElfImage& image) {
        for (const ElfSymbol& symbol : image.symbols()) {
            const size_t split = symbol.name.find("__");
            if (symbol.undefined || split == std::string::npos) continue;
            const std::string word = symbol.name.substr(0, split), rest = symbol.name.substr(split + 2);
            const auto number = [&](size_t n) { u64 value = 0; for (unsigned k = 0; k < 2; ++k) { u8 byte = 0; if (!image.memory().read(symbol.value + n * 2 + k, &byte, 1)) return u16{0xffff}; value |= u64{byte} << (8 * k); } return static_cast<u16>(value); };
            const auto rows = [&](size_t from) { std::vector<Member> out; for (size_t n = from; out.size() < 64 && number(n * 4) != 0xffff; ++n) out.push_back({number(n * 4), number(n * 4 + 1), number(n * 4 + 2), number(n * 4 + 3)}); return out; };
            const auto position = [&] { return static_cast<unsigned>(word.back() - '0'); };
            if (word == "layout") types[number(0)] = {number(1), rows(1)};
            else if (word == "gives") results[rest] = {number(0), number(1)};
            else if (word.compare(0, 6, "takes_") == 0) arguments[rest][position()] = {number(0), number(1)};
            else if (word.compare(0, 6, "shows_") == 0) shown[rest][position()] = rows(0);
            else if (word.compare(0, 7, "varies_") == 0) varies[rest].insert(position());
            else if (word == "result") { const size_t next = rest.find("__"); given[rest.substr(next + 2)][rest.substr(0, next)] = rows(0); }
        }
        return types.size() >= 9 && arguments.size() >= 20 && !results.empty() && !shown.empty() && !given.empty() && !varies.empty();
    }
};

struct Counts { size_t modelled = 0, layouts = 0, exact = 0, part = 0, wide = 0, foreign = 0, expected = 0, passed = 0; };

class Check {
public:
    Check(const fixture::CompiledProgram& program, const Truth& truth, Counts* counts) : program_(program), truth_(truth), counts_(*counts) {}
    bool good = true;

    void function(Address entry, const fixture::CompiledBody& body) {
        name_ = body.name;
        const SsaFunction& ssa = *body.ssa;
        MemoryAnalysisOptions model = program_.options;
        std::map<Address, MemoryBody> bodies;
        model.bodies = &bodies;
        MemoryAnalysis memory;
        InterproceduralTypeOptions options;
        options.bodies = &bodies; options.model = model; options.callers = [&](Address at) { return program_.analyzer.everyCallerOf(at); };
        TypeRecovery types;
        if (!analyzeMemory(ssa, &memory, model).ok() || !recoverInterproceduralTypes(ssa, &types, &memory, program_.options.functions, options).ok()) return wrong("no type recovery");
        if (types.interproceduralLimited) wrong("a small function reaches a limit");
        if (!memory.convention) { std::cout << "strict\t" << name_ << '\n'; return; }
        ++counts_.modelled;
        const auto places = typed(ssa, memory);
        for (const RecoveredStruct& layout : types.structs) if (const auto found = places.find(layout.base); found != places.end()) compare(entry, layout, found->second);
        const auto arguments = truth_.shown.find(name_);
        if (arguments != truth_.shown.end()) for (const auto& item : arguments->second) if (const auto* at = declared(item.first)) {
            const SsaId value = memory.parameters.at(item.first);
            // No instruction names it, so there is nothing to show here. Its callers do show it.
            const bool passed = value == kNoValue && std::any_of(memory.inputs.begin(), memory.inputs.end(), [&](const MemoryCallInputs& call) { return std::count(call.passed.begin(), call.passed.end(), item.first) != 0; });
            if (passed) ++counts_.passed; else shows(types, memory, value, item.second, at->shift, "argument " + std::to_string(item.first));
        }
        const auto varies = truth_.varies.find(name_);
        if (varies != truth_.varies.end()) for (const unsigned n : varies->second) {
            const SsaId base = memory.parameters.at(n);
            if (std::find(types.conflictingLayouts.begin(), types.conflictingLayouts.end(), base) == types.conflictingLayouts.end()) wrong("the variants behind argument " + std::to_string(n) + " are not seen: " + text(types, base));
            ++counts_.expected;
        }
        const auto given = truth_.given.find(name_);
        if (given != truth_.given.end()) for (const auto& item : given->second) {
            const auto call = std::find_if(memory.inputs.begin(), memory.inputs.end(), [&](const MemoryCallInputs& input) { const auto callee = program_.bodies.find(input.target); return callee != program_.bodies.end() && callee->second.name == item.first; });
            const Place place = truth_.results.at(item.first);
            if (call == memory.inputs.end() || call->result == kNoValue) wrong("no result of " + item.first); else shows(types, memory, call->result, item.second, place.shift, "the result of " + item.first);
        }
    }

private:
    const fixture::CompiledProgram& program_; const Truth& truth_; Counts& counts_;
    std::string name_;

    void wrong(const std::string& what) { std::cout << "wrong\t" << name_ << '\t' << what << '\n'; good = false; }
    const Place* declared(unsigned position) const {
        const auto function = truth_.arguments.find(name_);
        if (function == truth_.arguments.end()) return nullptr;
        const auto found = function->second.find(position);
        return found == function->second.end() ? nullptr : &found->second;
    }
    // Which object a value points to, from the declarations of functions and members.
    std::map<SsaId, Place> typed(const SsaFunction& ssa, const MemoryAnalysis& memory) const {
        std::map<SsaId, Place> out;
        const auto behind = [&](SsaId id) -> std::optional<Place> {
            if (id >= memory.values.size()) return {};
            const MemoryAddress& at = memory.values[id];
            const auto found = out.find(at.kind == MemoryBaseKind::kSymbolic ? at.base : id);
            if (found == out.end()) return {};
            return Place{found->second.type, found->second.shift + (at.kind == MemoryBaseKind::kSymbolic ? at.offset : 0)};
        };
        for (unsigned n = 0; n < memory.parameters.size(); ++n) if (const Place* place = declared(n); place && memory.parameters[n] != kNoValue) out[memory.parameters[n]] = *place;
        for (const MemoryCallInputs& call : memory.inputs) {
            const auto callee = program_.bodies.find(call.target);
            if (callee == program_.bodies.end() || call.result == kNoValue || memory.values[call.result].base != call.result) continue;
            if (const auto result = truth_.results.find(callee->second.name); result != truth_.results.end()) out[call.result] = result->second;
        }
        for (size_t before = out.size() + 1; before != out.size();) {
            before = out.size();
            for (const MemoryAccess& access : memory.accesses) {
                const SsaId value = access.store ? kNoValue : ssa.insns[access.instruction].dest;
                if (value == kNoValue || out.count(value) || access.address.kind != MemoryBaseKind::kSymbolic) continue;
                const auto object = out.find(access.address.base);
                if (object == out.end()) continue;
                for (const Member& member : truth_.types.at(object->second.type).members) if (member.target && member.offset == access.address.offset + object->second.shift && member.size == access.width) out[value] = {member.target, 0};
            }
            for (const SsaPhi& phi : ssa.phis) {
                if (phi.dead || out.count(phi.dest) || phi.args.empty()) continue;
                const auto first = behind(phi.args[0]);
                if (first && std::all_of(phi.args.begin(), phi.args.end(), [&](SsaId id) { const auto other = behind(id); return other && *other == *first; })) out[phi.dest] = *first;
            }
        }
        return out;
    }
    static std::string text(i64 offset, unsigned width) { return std::to_string(offset) + ":" + std::to_string(width); }
    static std::string text(const TypeRecovery& types, SsaId base) {
        std::string out = "v" + std::to_string(base) + " {";
        for (const RecoveredStruct& layout : types.structs) if (layout.base == base) for (const RecoveredField& field : layout.fields) out += " " + text(field.offset, field.width);
        return out + " }";
    }
    void compare(Address entry, const RecoveredStruct& layout, const Place& place) {
        const Declared& type = truth_.types.at(place.type);
        ++counts_.layouts;
        if (layout.size && (place.shift || static_cast<i64>(layout.size) != type.size)) wrong("the size of the object behind v" + std::to_string(layout.base));
        for (const RecoveredField& field : layout.fields) {
            const i64 at = field.offset + place.shift, end = at + field.width;
            const std::string label = "v" + std::to_string(layout.base) + " " + text(field.offset, field.width);
            const Member *exact = nullptr, *around = nullptr;
            size_t inside = 0;
            for (const Member& member : type.members) {
                const i64 to = member.offset + member.size;
                // Two members of a union can lie at the same place.
                if (member.offset == at && to == end && (exact == nullptr || (member.kind == kReal) == (field.type.kind == RecoveredTypeKind::kFloat))) exact = &member;
                if (member.offset <= at && end <= to) around = &member;
                inside += member.offset >= at && to <= end;
            }
            counts_.foreign += std::any_of(field.origins.begin(), field.origins.end(), [&](const auto& origin) { return origin.function != entry; });
            if (exact != nullptr) {
                ++counts_.exact;
                const RecoveredTypeKind kind = field.type.kind;
                if ((kind == RecoveredTypeKind::kPointer && exact->kind != kPointer) || (kind == RecoveredTypeKind::kFloat && exact->kind != kReal)) wrong(label + ": another kind of member");
            } else if (around != nullptr) ++counts_.part;
            else if (inside > 1) { ++counts_.wide; std::cout << "wide\t" << name_ << '\t' << label << '\n'; }
            else wrong(label + ": no member");
        }
    }
    void shows(const TypeRecovery& types, const MemoryAnalysis& memory, SsaId value, const std::vector<Member>& members, i64 shift, const std::string& label) {
        if (value >= memory.values.size()) return wrong(label + " is not known");
        const MemoryAddress& fact = memory.values[value];
        const bool moved = fact.kind == MemoryBaseKind::kSymbolic;
        const SsaId base = moved ? fact.base : value;
        const auto layout = std::find_if(types.structs.begin(), types.structs.end(), [&](const RecoveredStruct& item) { return item.base == base; });
        for (const Member& member : members) {
            const i64 from = member.offset - shift + (moved ? fact.offset : 0), end = from + member.size;
            i64 at = from;
            // The machine can touch a member in parts, one behind the other.
            if (layout != types.structs.end()) for (const RecoveredField& field : layout->fields) if (field.offset <= at && field.offset + field.width > at) at = field.offset + field.width;
            if (at < end) wrong(label + " does not show " + text(from, member.size) + ": " + text(types, base));
            ++counts_.expected;
        }
    }
};
}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) { std::cerr << "usage: mint_compiled_layouts IMAGE\n"; return 2; }
    fixture::CompiledProgram program;
    Truth truth;
    if (!program.open(argv[1], "sum_item")) return 2;
    if (!truth.read(program.image)) { std::cerr << "no tables\n"; return 2; }
    Counts counts;
    Check check(program, truth, &counts);
    size_t functions = 0;
    for (const auto& item : truth.arguments) if (std::none_of(program.bodies.begin(), program.bodies.end(), [&](const auto& body) { return body.second.name == item.first; })) { std::cout << "wrong\t" << item.first << "\tno such function\n"; check.good = false; }
    for (const auto& item : program.bodies) if (truth.arguments.count(item.second.name)) { ++functions; check.function(item.first, item.second); }
    std::cout << "facts\t" << functions << '\t' << counts.modelled << '\t' << counts.layouts << '\t' << counts.exact << '\t' << counts.part << '\t' << counts.wide << '\t' << counts.foreign << '\t' << counts.expected << '\t' << counts.passed << '\n';
    return check.good ? 0 : 1;
}
