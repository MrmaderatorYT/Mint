// AArch64 guarded jump tables: every accepted case set must be proved, and every
// unproved one must leave the function incomplete.
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <sstream>

#include "mint/analysis/guarded_switch.h"
#include "mint/analysis/jump_table_recovery.h"
#include "mint/ir/lifter.h"
#include "mint/ir/normalize.h"
#include "mint/ir/registers.h"
#include "mint/session.h"
#include "mint/ssa/ssa_builder.h"
#include "program_fresh_oracle.h"

using namespace mint;
namespace {

unsigned checks = 0, failures = 0;
bool check(bool condition, const std::string& label) {
    ++checks;
    if (!condition) { ++failures; std::cerr << "FAIL arm64 switch: " << label << '\n'; }
    return condition;
}
void require(bool condition, const std::string& label) {
    if (!check(condition, label)) std::exit(1);
}
void okay(const Status& status, const std::string& label) {
    require(status.ok(), label + ": " + status.toString());
}
template <class T> void put(std::vector<u8>& bytes, size_t offset, const T& value) {
    require(offset + sizeof(value) <= bytes.size(), "fixture write is bounded");
    std::memcpy(bytes.data() + offset, &value, sizeof(value));
}
ByteView view(const std::vector<u8>& bytes) { return ByteView(bytes.data(), bytes.size()); }

enum class Variant {
    // Accepted.
    kNormal, kByteTable, kInvertedGuard, kSignedWord, kCopiedIndex, kExtendedIndex, kLowerThan, kSpacedGuard, kRotatedLoop, kHoistedBase,
    // Accepted with labels of the guarded value, not of the table slot.
    kShiftedIndex,
    // Not proved. Where the table lies in read-only data, its entries are possible targets.
    kNoGuard, kBypass, kWrongEdge, kSignedGuard, kUnknownHigh, kOtherRegister,
    kWritable, kShortTable, kRelocated, kExternalTarget, kMisalignedTarget, kOtherFunction, kTooMany, kHalfRotated,
    // A guarded table whose function is not closed: edges are candidates only.
    kUnknownCaseExit, kReenter, kOpaqueCase,
    // One case ends with a call through a pointer that the caller has passed. That leaves nothing open.
    kPointerCaseExit,
};
const char* name(Variant v) {
    static const char* const names[] = {"normal", "byte table", "inverted guard", "signed word", "copied index",
        "extended index", "lower-than guard", "distant guard", "rotated loop", "hoisted base", "shifted index", "no guard", "bypassed guard",
        "wrong guard edge", "signed guard", "unknown high bits", "other register guarded", "writable table",
        "short table", "relocated table", "external target", "misaligned target", "other function target",
        "too many entries", "loop entry without a guard", "unknown case exit", "re-entered dispatcher", "opaque case",
        "call through a pointer"};
    return names[static_cast<unsigned>(v)];
}

constexpr Address kEntry = 0x1000, kDefault = 0x1080, kCaseA = 0x10a0, kCaseB = 0x10b0, kSpare = 0x10c0,
                  kNeighbour = 0x1100, kTable = 0x2000;
struct Fixture { std::vector<u8> bytes; Address branch = 0, guard = 0, load = 0, shift = 0; };

Fixture fixture(Variant variant) {
    Fixture result;
    auto& bytes = result.bytes;
    bytes.resize(0xa00);
    const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    elf::Ehdr header{};
    std::memcpy(header.ident, ident, sizeof(ident));
    header.type = elf::kEtDyn; header.machine = 183; header.version = 1; header.entry = kEntry;
    header.phoff = sizeof(header); header.ehsize = sizeof(header);
    header.phentsize = sizeof(elf::Phdr); header.phnum = 2;
    header.shoff = 0x600; header.shentsize = sizeof(elf::Shdr);
    header.shnum = variant == Variant::kRelocated ? 4 : 3; header.shstrndx = 2;
    put(bytes, 0, header);
    elf::Phdr code{};
    code.type = elf::kPtLoad; code.flags = elf::kPfR | elf::kPfX; code.offset = 0x200;
    code.vaddr = kEntry; code.filesz = code.memsz = 0x200; code.align = 1;
    elf::Phdr data{};
    data.type = elf::kPtLoad; data.flags = elf::kPfR | (variant == Variant::kWritable ? elf::kPfW : 0);
    data.offset = 0x500; data.vaddr = kTable; data.memsz = 0x20; data.align = 1;
    data.filesz = variant == Variant::kShortTable ? 4 : 0x20;
    put(bytes, sizeof(header), code);
    put(bytes, sizeof(header) + sizeof(code), data);
    elf::Shdr symbols{};
    symbols.type = 2; symbols.offset = 0x800; symbols.size = 3 * sizeof(elf::Sym); symbols.link = 2;
    symbols.info = 1; symbols.entsize = sizeof(elf::Sym);
    elf::Shdr strings{};
    strings.type = 3; strings.offset = 0x8c0; strings.size = 0x20;
    put(bytes, 0x600 + sizeof(elf::Shdr), symbols);
    put(bytes, 0x600 + 2 * sizeof(elf::Shdr), strings);
    std::memcpy(bytes.data() + 0x8c0, "\0dispatch\0neighbour\0", 20);
    elf::Sym owner{};
    owner.name = 1; owner.info = 0x12; owner.shndx = 1; owner.value = kEntry; owner.size = 0x100;
    elf::Sym neighbour = owner;
    neighbour.name = 10; neighbour.value = kNeighbour; neighbour.size = 8;
    put(bytes, 0x800 + sizeof(elf::Sym), owner);
    put(bytes, 0x800 + 2 * sizeof(elf::Sym), neighbour);
    if (variant == Variant::kRelocated) {
        elf::Shdr relocations{};
        relocations.type = 4; relocations.offset = 0x900; relocations.size = sizeof(elf::Rela);
        relocations.link = 1; relocations.entsize = sizeof(elf::Rela);
        put(bytes, 0x600 + 3 * sizeof(elf::Shdr), relocations);
        elf::Rela fixup{};
        // R_AARCH64_RELATIVE one slot before the table still covers its first entries.
        fixup.offset = kTable - 4; fixup.info = 1027; fixup.addend = kCaseA;
        put(bytes, 0x900, fixup);
    }

    Address pc = kEntry;
    const auto place = [&](Address at, u32 word) { put(bytes, at - kEntry + 0x200, word); };
    const auto emit = [&](u32 word) { const Address at = pc; place(at, word); pc += 4; return at; };
    const auto conditional = [](Address from, Address to, u32 cc) {
        return 0x54000000u | ((u32((to - from) >> 2) & 0x7ffff) << 5) | cc;
    };
    const auto adr = [](Address from, Address to, u32 reg) {
        const u32 delta = u32(to - from);
        return 0x10000000u | ((delta & 3) << 29) | (((delta >> 2) & 0x7ffff) << 5) | reg;
    };
    const auto jump = [](Address from, Address to) { return 0x14000000u | (u32((to - from) >> 2) & 0x3ffffff); };
    for (Address at = kEntry; at < kEntry + 0x200; at += 4) place(at, 0xd4200000u);  // brk #0

    const bool copied = variant == Variant::kCopiedIndex, extended = variant == Variant::kExtendedIndex;
    Address bypass = 0;
    if (variant == Variant::kBypass) bypass = emit(0);
    const u32 guarded = copied ? 0 : 8;
    if (!copied && variant != Variant::kUnknownHigh) emit(0x2a0003e8u);  // mov w8, w0
    const u32 bound = variant == Variant::kTooMany ? 256 : variant == Variant::kLowerThan ? 3 : 2;
    result.guard = pc;
    emit(0x7100001fu | (bound << 10) | ((variant == Variant::kOtherRegister ? 7 : guarded) << 5));
    if (variant == Variant::kInvertedGuard) {
        const Address branch = emit(0);
        emit(jump(pc, kDefault));
        place(branch, conditional(branch, pc, 9));  // b.ls dispatch
    } else if (variant != Variant::kNoGuard) {
        const u32 cc = variant == Variant::kWrongEdge ? 9 : variant == Variant::kSignedGuard ? 12 :
                       variant == Variant::kLowerThan ? 2 : 8;
        emit(conditional(pc, kDefault, cc));
    }
    if (variant == Variant::kHoistedBase) emit(adr(pc, kTable, 9));
    if (variant == Variant::kHalfRotated) emit(0x2a0103e8u);  // mov w8, w1 after the guard
    const Address dispatch = pc;
    if (variant == Variant::kSpacedGuard) {
        // The guard ends up in another block, further away than any fixed window.
        const Address skip = emit(0);
        for (unsigned n = 0; n < 6; ++n) emit(0x11000442u);  // add w2, w2, #1
        place(skip, 0xb4000000u | (u32((pc - skip) >> 2) << 5) | 3);  // cbz x3
        emit(0x7100009fu | (1u << 10));  // cmp w4, #1 is unrelated
    }
    if (variant == Variant::kShiftedIndex) result.shift = emit(0x11000508u);  // add w8, w8, #1 after the guard
    if (copied) emit(0x2a0003e8u);                             // mov w8, w0
    const bool words = variant == Variant::kSignedWord;
    if (variant != Variant::kHoistedBase) emit(adr(pc, kTable, 9));
    emit(adr(pc, words ? kTable : kCaseA, 10));
    result.load = emit(variant == Variant::kByteTable ? 0x3868692bu :  // ldrb w11, [x9, x8]
                       words ? 0xb8a8792bu :                         // ldrsw x11, [x9, x8, lsl #2]
                       extended ? 0x7868592bu :                      // ldrh w11, [x9, w8, uxtw #1]
                                  0x7868792bu);                      // ldrh w11, [x9, x8, lsl #1]
    emit(0x8b0b014au | ((words ? 0u : 2u) << 10));                     // add x10, x10, x11{, lsl #2}
    result.branch = emit(0xd61f0140u);                                 // br x10
    if (bypass) place(bypass, 0xb4000000u | (u32((dispatch - bypass) >> 2) << 5) | 1);  // cbz x1

    for (Address at : {kDefault, kCaseA, kCaseB, kSpare, kNeighbour}) {
        place(at, 0x52800000u | (u32(at & 0xfff) << 5));  // mov w0, #at
        place(at + 4, 0xd65f03c0u);
    }
    if (variant == Variant::kReenter) {
        place(kCaseB, 0x12800008u);  // mov w8, #-1
        place(kCaseB + 4, jump(kCaseB + 4, dispatch));
    }
    if (variant == Variant::kRotatedLoop || variant == Variant::kHalfRotated || variant == Variant::kHoistedBase) {
        // The case reads the next index and tests it again before the back edge.
        place(kCaseB, 0x38401428u);      // ldrb w8, [x1], #1
        place(kCaseB + 4, 0x7100091fu);  // cmp w8, #2
        place(kCaseB + 8, conditional(kCaseB + 8, dispatch, 9));
        place(kCaseB + 12, jump(kCaseB + 12, kDefault));
    }
    if (variant == Variant::kOpaqueCase) {
        place(kCaseB, 0x4ea10c00u);  // sqadd v0.4s: the lifter reports unknown register effects
        place(kCaseB + 4, jump(kCaseB + 4, result.guard));
    }
    if (variant == Variant::kUnknownCaseExit) {
        place(kCaseB, 0xca010042u);      // eor x2, x2, x1
        place(kCaseB + 4, 0xd61f0040u);  // br x2
    }
    if (variant == Variant::kPointerCaseExit) place(kCaseB, 0xd61f0040u);  // br x2
    for (unsigned n = 0; n < 3; ++n) {
        Address target = n == 1 ? kCaseB : kCaseA;
        if (n == 2 && variant == Variant::kExternalTarget) target = 0x1400;
        if (n == 2 && variant == Variant::kOtherFunction) target = kNeighbour;
        if (variant == Variant::kByteTable) put<u8>(bytes, 0x500 + n, u8((target - kCaseA) >> 2));
        else if (words) put<u32>(bytes, 0x500 + 4 * n, u32(target - kTable));
        else put<u16>(bytes, 0x500 + 2 * n, u16((target - kCaseA) >> 2));
    }
    if (variant == Variant::kMisalignedTarget) {
        // Byte-scaled entries can name an address that is no instruction.
        place(result.load + 4, 0x8b0b014au);
        put<u16>(bytes, 0x502, 0x10);
        put<u16>(bytes, 0x504, 0x12);
    }
    return result;
}

CodeAnalyzer::Options analysisOptions() {
    CodeAnalyzer::Options options;
    options.linearSweepFallback = false;
    return options;
}
const Function& entryFunction(const CodeAnalyzer& analyzer) {
    const auto* function = analyzer.functionAt(kEntry);
    require(function != nullptr, "entry function discovered");
    return *function;
}
const ResolvedIndirectJump* edgesAt(const Function& function, Address branch) {
    for (const auto& jump : function.resolvedIndirectJumps) if (jump.branch == branch) return &jump;
    return nullptr;
}
/// A proved switch. Cases without a proof are marked as an open list.
const ResolvedIndirectJump* switchAt(const Function& function, Address branch) {
    const auto* jump = edgesAt(function, branch);
    return jump && !jump->switchCases.empty() && !jump->openEnded ? jump : nullptr;
}
SsaFunction ssaOf(const ElfImage& image, const Function& function, IrFunction* ir,
                  std::vector<SsaRegisterRead>* registers = nullptr) {
    Lifter lifter;
    SsaFunction ssa;
    okay(lifter.open(Arch::kAArch64), "open lifter");
    okay(lifter.liftFunction(function, image.memory(), ir), "lift switch");
    require(ir->verify().empty(), "switch IR verifies");
    normalizeRegisterAccesses(ir);
    okay(buildSsa(*ir, &ssa, nullptr, registers), "build switch SSA");
    require(ssa.verify().empty(), "switch SSA verifies");
    return ssa;
}

void accepted() {
    for (Variant variant : {Variant::kNormal, Variant::kByteTable, Variant::kInvertedGuard, Variant::kSignedWord,
                            Variant::kCopiedIndex, Variant::kExtendedIndex, Variant::kLowerThan, Variant::kSpacedGuard,
                            Variant::kRotatedLoop, Variant::kHoistedBase}) {
        const std::string label = name(variant);
        const auto input = fixture(variant);
        ElfImage image;
        okay(image.load(view(input.bytes)), "load " + label);
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, analysisOptions()), "analyze " + label);
        const auto& function = entryFunction(analyzer);
        const auto* jump = switchAt(function, input.branch);
        if (!check(!function.incomplete && jump, label + ": proved cases complete the function")) continue;
        check(jump->targets == std::vector<Address>({kCaseA, kCaseB}), label + ": edges are the unique targets");
        check(jump->switchCases.size() == 3 && jump->switchCases[0].target == kCaseA &&
              jump->switchCases[1].target == kCaseB && jump->switchCases[2].target == kCaseA &&
              jump->switchCases[2].value == 2, label + ": each index keeps its own target");
        check(jump->table == kTable && jump->selectorAddress == input.load &&
              // A joined index is bounded as a whole register, not only as w8.
              jump->selectorWidth == (variant == Variant::kRotatedLoop || variant == Variant::kHoistedBase ? 8 : 4) &&
              jump->selectorRegister == arm64::kXn(8), label + ": selector is the load index");
        IrFunction ir;
        const auto ssa = ssaOf(image, function, &ir);
        const auto branch = std::find_if(ssa.insns.begin(), ssa.insns.end(),
            [&](const auto& insn) { return insn.op == MintOp::kBranchInd && insn.address == input.branch; });
        check(branch != ssa.insns.end() && branch->switchCases.size() == 3 && branch->use[1] != kNoValue,
              label + ": SSA carries the cases and the captured index");
        bool dependency = false;
        for (const auto& report : analyzer.indirectFlowReports())
            for (const auto& site : report.second.sites) if (site.address == input.branch)
                for (const auto& range : site.dependencies) dependency |= range.start == kTable;
        check(dependency, label + ": table bytes are a recorded dependency");
    }
}

/// `w8 <= 2` is tested, then `w8 + 1` selects the slot. The labels name the tested
/// value, and the index is captured where that value is still in the register.
void shifted() {
    const auto input = fixture(Variant::kShiftedIndex);
    ElfImage image;
    okay(image.load(view(input.bytes)), "load shifted index");
    CodeAnalyzer analyzer;
    okay(analyzer.analyze(image, analysisOptions()), "analyze shifted index");
    const auto& function = entryFunction(analyzer);
    const auto* jump = switchAt(function, input.branch);
    if (!check(!function.incomplete && jump, "shifted index: proved cases complete the function")) return;
    // Slots 1, 2 and 3 hold B, A and A. Slot 0 is never selected.
    check(jump->switchCases.size() == 3 && jump->switchCases[0].value == 0 && jump->switchCases[0].target == kCaseB &&
          jump->switchCases[1].target == kCaseA && jump->switchCases[2].value == 2 &&
          jump->switchCases[2].target == kCaseA, "shifted index: labels follow the tested value");
    check(jump->table == kTable + 2, "shifted index: the first slot read is slot 1");
    check(jump->selectorAddress == input.shift && jump->selectorRegister == arm64::kXn(8),
          "shifted index: captured before the register changes");
}

void rejected() {
    for (Variant variant : {Variant::kNoGuard, Variant::kBypass, Variant::kWrongEdge,
                            Variant::kSignedGuard, Variant::kUnknownHigh, Variant::kOtherRegister, Variant::kWritable,
                            Variant::kShortTable, Variant::kRelocated, Variant::kExternalTarget,
                            Variant::kMisalignedTarget, Variant::kOtherFunction, Variant::kTooMany, Variant::kHalfRotated}) {
        const std::string label = name(variant);
        const auto input = fixture(variant);
        ElfImage image;
        okay(image.load(view(input.bytes)), "load " + label);
        if (variant == Variant::kRelocated) require(image.relocations().size() == 1, "fixture has a relocation");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, analysisOptions()), "analyze " + label);
        const auto& function = entryFunction(analyzer);
        check(function.incomplete, label + ": function stays incomplete");
        const auto* edges = edgesAt(function, input.branch);
        if (variant != Variant::kWritable && variant != Variant::kRelocated && variant != Variant::kExternalTarget &&
            variant != Variant::kMisalignedTarget && variant != Variant::kOtherFunction) {
            // Nothing says that the empty half words behind the three entries are none. The last ones can fill the space in
            // front of the end.
            check(edges && edges->openEnded && !edges->targetsProven && edges->targets == std::vector<Address>({kCaseA, kCaseB}) &&
                  edges->switchCases.size() == (variant == Variant::kShortTable ? 2 : 9), label + ": the cases are not claimed as proved");
            continue;
        }
        check(!edges, label + ": no edge is published");
        IrFunction ir;
        ssaOf(image, function, &ir);
        JumpTableRecovery late;
        okay(recoverJumpTables(image, ir, &late), "late recovery");
        check(late.tables.empty(), label + ": late recovery adds no edge either");
    }
}

void openFunction() {
    for (Variant variant : {Variant::kUnknownCaseExit, Variant::kReenter, Variant::kOpaqueCase}) {
        const std::string label = name(variant);
        const auto input = fixture(variant);
        ElfImage image;
        okay(image.load(view(input.bytes)), "load " + label);
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, analysisOptions()), "analyze " + label);
        const auto& function = entryFunction(analyzer);
        const auto* edges = edgesAt(function, input.branch);
        check(function.incomplete, label + ": function stays incomplete");
        check(edges && edges->targets == std::vector<Address>({kCaseA, kCaseB}), label + ": case bodies are discovered");
        check(edges && edges->openEnded && !edges->targetsProven && edges->switchCases.size() == 3, label + ": the cases are not claimed as proved");
        bool complete = false;
        for (const auto& report : analyzer.indirectFlowReports()) for (const auto& site : report.second.sites)
            complete |= site.address == input.branch && site.complete;
        check(!complete, label + ": evidence says partial");
        CodeAnalyzer restored;
        okay(restored.restore(image, analysisOptions(), analyzer.snapshot()), "restore " + label);
        const auto* again = edgesAt(entryFunction(restored), input.branch);
        check(entryFunction(restored).incomplete && edges && again && again->targets == edges->targets && again->openEnded &&
              again->switchCases.size() == edges->switchCases.size(),
              label + ": restore keeps candidate edges and the incomplete status");
        check(!analyzer.discardedSwitchProposals(), label + ": the derived cache stays usable");
    }
}

void calledThroughPointer() {
    const std::string label = name(Variant::kPointerCaseExit);
    const auto input = fixture(Variant::kPointerCaseExit);
    ElfImage image;
    okay(image.load(view(input.bytes)), "load " + label);
    CodeAnalyzer analyzed, restored;
    okay(analyzed.analyze(image, analysisOptions()), "analyze " + label);
    okay(restored.restore(image, analysisOptions(), analyzed.snapshot()), "restore " + label);
    for (const CodeAnalyzer* analyzer : {&analyzed, &restored}) {
        const auto& function = entryFunction(*analyzer);
        const auto* edges = edgesAt(function, input.branch);
        check(!function.incomplete && edges && edges->targetsProven && edges->switchCases.size() == 3 &&
              analyzer->leavesThroughPointer(function.entry, kCaseB), label + ": the switch is proved and the function whole");
    }
}

void limits() {
    const auto input = fixture(Variant::kNormal);
    ElfImage image;
    okay(image.load(view(input.bytes)), "load limits fixture");
    CodeAnalyzer analyzer;
    okay(analyzer.analyze(image, analysisOptions()), "analyze limits fixture");
    IrFunction ir;
    std::vector<SsaRegisterRead> registers;
    const auto ssa = ssaOf(image, entryFunction(analyzer), &ir, &registers);
    std::vector<GuardedSwitch> found;
    okay(recoverGuardedSwitches(image, ssa, registers, &found), "prove with default limits");
    check(found.size() == 1, "the closed graph re-proves its own switch");
    okay(recoverGuardedSwitches(image, ssa, {}, &found), "search without register reads");
    check(found.empty(), "a table whose index is in no register is not reported");
    for (unsigned cap = 0; cap < 4; ++cap) {
        GuardedSwitchOptions options;
        if (cap == 0) options.maxSites = 0;
        else if (cap == 1) options.maxBlocks = 1;
        else if (cap == 2) options.maxInstructions = 1;
        else options.maxWork = 8;
        found.clear();
        check(!recoverGuardedSwitches(image, ssa, registers, &found, options).ok() && found.empty(),
              "limit " + std::to_string(cap) + " returns no switch");
    }
    for (size_t budget = 1; budget < 40; ++budget) {
        auto options = analysisOptions();
        options.maxInstructions = budget;
        CodeAnalyzer bounded;
        okay(bounded.analyze(image, options), "bounded discovery");
        const auto* function = bounded.functionAt(kEntry);
        if (!function || function->incomplete) continue;
        check(bounded.code().find(kCaseA + 4) && bounded.code().find(kCaseB + 4) && bounded.code().find(kDefault + 4),
              "budget " + std::to_string(budget) + " completes only with every case decoded");
    }
}

void restoreProof() {
    const auto input = fixture(Variant::kNormal);
    ElfImage image;
    okay(image.load(view(input.bytes)), "load restore fixture");
    CodeAnalyzer analyzer;
    okay(analyzer.analyze(image, analysisOptions()), "analyze restore fixture");
    auto saved = analyzer.snapshot();
    for (auto& function : saved.functions) for (auto& jump : function.resolvedIndirectJumps) {
        jump.switchCases = {{0, kSpare}};
        jump.selectorRegister = 0;
    }
    CodeAnalyzer restored;
    okay(restored.restore(image, analysisOptions(), saved), "restore ignores stale labels");
    const auto* jump = switchAt(entryFunction(restored), input.branch);
    check(jump && jump->switchCases.size() == 3 && jump->switchCases[0].target == kCaseA,
          "restored labels come from the image");
    const u16 entry = u16((kSpare - kCaseA) >> 2);
    okay(image.applyPatch(kTable, ByteView(reinterpret_cast<const u8*>(&entry), 2)), "patch table");
    CodeAnalyzer stale;
    check(!stale.restore(image, analysisOptions(), saved).ok(), "changed table bytes invalidate the snapshot");
}

class TemporaryDirectory {
    std::string path_;
public:
    TemporaryDirectory() {
        auto path = (std::filesystem::temp_directory_path() / "mint-arm64-switch-XXXXXX").string();
        if (::mkdtemp(path.data())) path_ = path;
        require(!path_.empty(), "create private fixture directory");
    }
    ~TemporaryDirectory() { std::error_code error; std::filesystem::remove_all(path_, error); }
    std::string file(const std::string& leaf) const { return path_ + "/" + leaf; }
};
void open(Session& session, const std::string& source, const std::string& project) {
    okay(session.openPath(source), "open Session");
    okay(session.attachProject(project), "attach Program");
    okay(session.analyze(), "analyze or restore Program");
}
std::string snapshot(Session& session) {
    std::ostringstream out;
    for (const auto& function : session.analyzer().functions()) {
        out << "function " << function.entry << ' ' << function.incomplete << '\n';
        for (const auto& jump : function.resolvedIndirectJumps) {
            out << jump.branch << ' ' << jump.table << ' ' << jump.selectorAddress << '\n';
            for (auto target : jump.targets) out << target << ' ';
            for (const auto& item : jump.switchCases) out << item.value << ':' << item.target << ' ';
        }
        out << session.irTextFor(function.entry) << session.decompiledCFor(function.entry)
            << session.cfgTextFor(function.entry);
    }
    return out.str();
}

void lifecycle() {
    TemporaryDirectory temporary;
    const auto source = temporary.file("switch.elf"), project = temporary.file("program.mint");
    const auto input = fixture(Variant::kNormal);
    {
        std::ofstream output(source, std::ios::binary);
        output.write(reinterpret_cast<const char*>(input.bytes.data()), std::streamsize(input.bytes.size()));
        require(output.good(), "write fixture");
    }
    Session session;
    open(session, source, project);
    const auto initial = snapshot(session);
    const auto c = session.decompiledCFor(kEntry);
    check(c.find("proven table indices") != std::string::npos && c.find("case 2ULL:") != std::string::npos,
          "pseudo-C switches on the index");
    const auto fresh = [&](const std::string& label) {
        okay(testing::matchesFreshAnalysis(session, project,
             [&](Session& oracle) { return oracle.openPath(source); }, snapshot), label + " vs fresh analysis");
    };
    struct Edit { const char* label; Address address; const char* bytes; bool proved; };
    const Edit edits[] = {
        {"permuted cases", kTable, "04 00 00 00", true},
        {"retargeted case", kTable, "08 00", true},
        {"external target", kTable + 4, "00 40", false},
        {"narrowed guard", input.guard + 1, "05", true},
        {"flipped condition", input.guard + 4, "69", false},
        {"clobbered index", kEntry, "e8 03 01 aa", false},  // mov x8, x1: high bits unknown
    };
    for (const Edit& edit : edits) {
        const std::string label = edit.label;
        okay(session.editAnnotation(edit.address, "patch", edit.bytes), label);
        const auto edited = snapshot(session);
        const auto& function = entryFunction(session.analyzer());
        check(edited != initial, label + ": views change");
        check(function.incomplete != edit.proved && !!switchAt(function, input.branch) == edit.proved,
              label + ": status follows the proof");
        fresh(label);
        okay(session.undoEdit(false), "undo " + label);
        check(snapshot(session) == initial, label + ": undo restores the switch");
        fresh("undo " + label);
        okay(session.undoEdit(true), "redo " + label);
        check(snapshot(session) == edited, label + ": redo repeats the result");
        {
            Session reopened;
            open(reopened, source, project);
            check(snapshot(reopened) == edited, label + ": reopen matches");
        }
        okay(session.undoEdit(false), "return to baseline");
    }
}

/// Real compiler output: every table must be proved and close its function.
void compilerFixture(const std::string& path) {
    Session session;
    okay(session.openPath(path), "open compiler switch");
    okay(session.analyze(), "analyze compiler switch");
    const struct { const char* symbol; size_t cases; long tables; } expected[] = {
        {"dense", 13, 1}, {"offset", 17, 1}, {"loop", 16, 1}, {"nested", 16, 2}};
    for (const auto& item : expected) {
        const std::string label = path.substr(path.rfind('/') + 1) + " " + item.symbol;
        const auto* symbol = session.image().findSymbol(item.symbol);
        require(symbol != nullptr, label + " symbol");
        const auto* function = session.analyzer().functionAt(symbol->value);
        require(function != nullptr, label + " function");
        const auto found = std::count_if(function->resolvedIndirectJumps.begin(), function->resolvedIndirectJumps.end(),
            [&](const auto& jump) { return jump.switchCases.size() == item.cases; });
        check(!function->incomplete && found == item.tables, label + " is complete with its case map");
        check(session.decompiledCFor(symbol->value).find("proven table indices") != std::string::npos,
              label + " decompiles to an indexed switch");
    }
}
}  // namespace

int main(int argc, char** argv) {
    accepted();
    shifted();
    rejected();
    openFunction();
    calledThroughPointer();
    limits();
    restoreProof();
    lifecycle();
    for (int n = 1; n < argc; ++n) compilerFixture(argv[n]);
    std::cout << checks << " arm64 switch checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
