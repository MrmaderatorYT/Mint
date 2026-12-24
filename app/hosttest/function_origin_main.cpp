// Entry-origin contracts for CFG-01.
//
// Every case is a pair: the shape that must split or stay must also be shown not
// to split when the distinguishing byte is removed. The fixtures are minimal
// ELF64/AArch64 images because the prologue vocabulary the split relies on is
// AArch64's, and a fixed-width instruction stream keeps the fixture addressable
// by hand. Nothing here runs the target.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#include "mint/analysis/code_analyzer.h"
#include "mint/base/mapped_file.h"

using namespace mint;

namespace {

unsigned checks = 0;
void require(bool condition, const std::string& label) {
    ++checks;
    if (!condition) {
        std::cerr << "function origin: " << label << '\n';
        std::exit(1);
    }
}
void okay(const Status& status, const std::string& label) {
    require(status.ok(), label + ": " + status.toString());
}

// Instruction words used by the fixtures.
constexpr u32 kFramePush = 0xa9bf7bfd;  // stp x29, x30, [sp, #-16]!
constexpr u32 kMovX0One = 0xd2800020;   // mov x0, #1
constexpr u32 kMovX0Two = 0xd2800040;   // mov x0, #2
constexpr u32 kMovX0Seven = 0xd28000e0; // mov x0, #7
constexpr u32 kNop = 0xd503201f;        // nop
constexpr u32 kRet = 0xd65f03c0;        // ret
constexpr u32 kMovzX0TwoThousand = 0xd2820410; // movz x0, #0x1020
constexpr u32 kBrX0 = 0xd61f0200;       // br x0
constexpr u32 kBranch(Address from, Address to) {
    return 0x14000000u | (static_cast<u32>((to - from) / 4) & 0x03ffffffu);
}
constexpr u32 kCall(Address from, Address to) {
    return 0x94000000u | (static_cast<u32>((to - from) / 4) & 0x03ffffffu);
}

enum class Variant {
    kFallthroughSplit,     // second function only reachable by fall-through
    kFallthroughMerged,    // same layout, second body not prologue-shaped
    kFallthroughClaimed,   // same layout, an authoritative symbol owns the range
    kJumpTableIsland,      // island behind a jump table, nothing falls into it
    kJumpTableSwallowed,   // same layout, island not prologue-shaped
    kJumpedEntry,          // prologue entry reached by a direct branch
    kCalledEntry,          // prologue entry reached by a direct call
    kCalledEntryHopped,    // same layout, direct branch instead of a call
    kEndingCall,           // prologue entry behind a call that does not return
    kReturningCall,        // same layout, the called function returns
    kGapCandidate,         // prologue in a gap after `ret`, reached by nothing
    kGapData               // data after `ret`, reached by nothing
};

std::vector<u8> fixture(Variant variant) {
    const bool withSymbols = variant == Variant::kFallthroughClaimed;
    std::vector<u8> bytes(0x600, 0);
    const u8 ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    std::memcpy(bytes.data(), ident, sizeof(ident));
    auto header = reinterpret_cast<elf::Ehdr*>(bytes.data());
    header->type = elf::kEtExec;
    header->machine = elf::kEmAArch64;
    header->version = 1;
    header->entry = 0x1000;
    header->ehsize = sizeof(elf::Ehdr);
    header->phoff = sizeof(elf::Ehdr);
    header->phentsize = sizeof(elf::Phdr);
    header->phnum = 1;
    header->shoff = 0x400;
    header->shentsize = sizeof(elf::Shdr);
    header->shnum = withSymbols ? 4 : 2; // null, text, [symtab, strtab]

    // One executable segment and one executable section over the same bytes, so
    // the linear sweep has a section to walk and the section table stays valid.
    const auto text = [&](size_t size) {
        auto ph = reinterpret_cast<elf::Phdr*>(bytes.data() + sizeof(elf::Ehdr));
        ph->type = elf::kPtLoad;
        ph->flags = elf::kPfR | elf::kPfX;
        ph->offset = 0x200;
        ph->vaddr = 0x1000;
        ph->filesz = ph->memsz = size;
        ph->align = 0x100;
        // Index 0 stays the reserved null entry.
        auto sh = reinterpret_cast<elf::Shdr*>(bytes.data() + 0x440);
        sh->type = elf::kShtProgBits;
        sh->flags = elf::kShfAlloc | elf::kShfExecInstr;
        sh->addr = 0x1000;
        sh->offset = 0x200;
        sh->size = size;
        sh->addralign = 4;
    };
    size_t cursor = 0x200;
    const auto put = [&](u32 word) {
        std::memcpy(bytes.data() + cursor, &word, sizeof(word));
        cursor += sizeof(word);
    };

    switch (variant) {
        case Variant::kFallthroughSplit:
        case Variant::kFallthroughMerged:
        case Variant::kFallthroughClaimed:
            put(kFramePush);
            put(kMovX0One);
            put(kNop); // falls off its end into the next entry
            put(variant == Variant::kFallthroughMerged ? kMovX0Two : kFramePush);
            put(kMovX0Two);
            put(kRet);
            break;
        case Variant::kJumpTableIsland:
        case Variant::kJumpTableSwallowed:
            put(kMovzX0TwoThousand);
            put(kBrX0);
            for (int n = 0; n < 6; ++n) put(kNop); // gap up to the case body
            put(kMovX0Seven);
            put(kNop);
            put(kNop);
            put(kNop); // case body falls off its end into the island
            put(variant == Variant::kJumpTableIsland ? kFramePush : kMovX0Two);
            put(kMovX0Two);
            put(kRet);
            break;
        case Variant::kJumpedEntry:
            // The jump target is the prologue itself, so the body decodes it as a
            // member before any entry exists there: shared code.
            put(kFramePush);
            put(kBranch(0x1004, 0x1010));
            put(kNop);
            put(kNop);
            put(kFramePush); // 0x1010
            put(kMovX0Two);
            put(kRet);
            break;
        case Variant::kCalledEntry:
        case Variant::kCalledEntryHopped:
            // `ret` before the target keeps the callee out of the caller's body, so
            // the two cases differ only in how the target is reached.
            put(kFramePush);
            put(variant == Variant::kCalledEntry ? kCall(0x1004, 0x1014)
                                                 : kBranch(0x1004, 0x1014));
            put(kRet);
            put(kNop); // 0x100c, unreached filler
            put(kFramePush); // 0x1014
            put(kMovX0Two);
            put(kRet);
            break;
        case Variant::kEndingCall:
        case Variant::kReturningCall:
            put(kFramePush);
            put(kCall(0x1004, 0x1018));
            put(kFramePush); // 0x1008
            put(kMovX0Two);
            put(kRet);
            put(kNop);
            put(kFramePush); // 0x1018
            put(variant == Variant::kEndingCall ? kBranch(0x101c, 0x101c) : kRet);
            break;
        case Variant::kGapCandidate:
        case Variant::kGapData:
            put(kFramePush);
            put(kRet);
            put(kNop);
            put(kNop); // 0x1008, 0x100c: unreached data, never prologue-shaped
            if (variant == Variant::kGapCandidate) {
                put(kFramePush);
                put(kMovX0Two);
                put(kRet);
            } else {
                // "MINTDATA": decodes to valid but prologue-free instructions.
                const u8 data[] = {'M', 'I', 'N', 'T', 'D', 'A', 'T', 'A', 0, 0, 0, 0};
                std::memcpy(bytes.data() + cursor, data, sizeof(data));
                cursor += sizeof(data);
            }
            break;
    }
    text(cursor - 0x200);
    if (withSymbols) {
        // A full symbol table claiming the whole fixture. The interior prologue is
        // then a block of the same function, not an absorbed neighbour.
        auto symtab = reinterpret_cast<elf::Shdr*>(bytes.data() + 0x480);
        symtab->type = elf::kShtSymTab;
        symtab->offset = 0x500;
        symtab->size = 2 * sizeof(elf::Sym);
        symtab->link = 3;
        symtab->info = 1;
        symtab->entsize = sizeof(elf::Sym);
        symtab->addralign = 8;
        auto strtab = reinterpret_cast<elf::Shdr*>(bytes.data() + 0x4c0);
        strtab->type = elf::kShtStrTab;
        strtab->offset = 0x540;
        strtab->size = 15;
        strtab->addralign = 1;
        const char name[] = "\0split_claimed";
        std::memcpy(bytes.data() + 0x540, name, sizeof(name));
        auto symbol = reinterpret_cast<elf::Sym*>(bytes.data() + 0x500 + sizeof(elf::Sym));
        symbol->name = 1;
        symbol->info = 0x12; // STB_GLOBAL, STT_FUNC
        symbol->shndx = 1;
        symbol->value = 0x1000;
        symbol->size = cursor - 0x200;
    }
    return bytes;
}

CodeAnalyzer::Options options() {
    CodeAnalyzer::Options result;
    return result; // sweep and followCalls both on: the shipped defaults
}

const Function* owned(const CodeAnalyzer& analyzer, Address address) {
    return analyzer.functionAt(address);
}

/// Whole-body membership test, not just the entry.
bool owns(const Function& function, Address address) {
    return std::binary_search(function.instructions.begin(), function.instructions.end(),
                              address);
}

/// The exits and the grade of an entry are not saved, so a restored analysis has to find the same ones.
void sameWhenRestored(const ElfImage& image, const CodeAnalyzer& analyzer, const std::string& label) {
    CodeAnalyzer restored;
    okay(restored.restore(image, options(), analyzer.snapshot()), "restore " + label);
    require(restored.functions().size() == analyzer.functions().size(), label + ": the restored analysis has the same functions");
    for (const Function& function : analyzer.functions()) {
        const Function* other = owned(restored, function.entry);
        require(other != nullptr && other->exitedTo == function.exitedTo, label + ": a restored function has the same exits");
        require(other->entryEvidence == function.entryEvidence, label + ": a restored entry has the same grade");
    }
}

std::string headlessFunctions(const std::string& binary, const std::string& path) {
    const std::string command = "\"" + binary + "\" \"" + path + "\" functions 2>/dev/null";
    FILE* pipe = ::popen(command.c_str(), "r");
    require(pipe != nullptr, "run headless functions listing");
    std::string output;
    char buffer[512];
    while (std::fgets(buffer, sizeof(buffer), pipe) != nullptr) output += buffer;
    require(::pclose(pipe) == 0, "headless functions listing exits cleanly");
    return output;
}

/// The first tab-separated row naming `address`, or empty.
std::string rowFor(const std::string& listing, Address address) {
    char tag[32];
    std::snprintf(tag, sizeof(tag), "0x%llx", static_cast<unsigned long long>(address));
    size_t at = listing.find(tag);
    while (at != std::string::npos && at != 0 && listing[at - 1] != '\n') {
        at = listing.find(tag, at + 1);
    }
    if (at == std::string::npos) return {};
    const size_t end = std::min(listing.find('\n', at), listing.size());
    return listing.substr(at, end - at);
}

}  // namespace

int main(int argc, char** argv) {
    require(argc >= 2, "headless binary path argument");
    const std::string headless = argv[1];

    // --- fall-through: a second prologue is not swallowed to complete a CFG.
    {
        const auto bytes = fixture(Variant::kFallthroughSplit);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load fall-through split fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze fall-through split");
        const Function* first = owned(analyzer, 0x1000);
        const Function* second = owned(analyzer, 0x100c);
        require(first != nullptr && second != nullptr, "both fall-through entries are functions");
        require(!owns(*first, 0x100c), "the first body stops at the second entry");
        require(first->exitedTo == std::vector<Address>{0x100c},
                "the first body records the fall-off exit instead of absorbing it");
        require(second->entryEvidence == EntryEvidence::kTailExit,
                "the second entry is graded a tail exit, not a free-standing function");
        require(first->entryEvidence == EntryEvidence::kProven,
                "the exit stays a property of the target, the exiting entry remains proven");
        sameWhenRestored(image, analyzer, "fall-through split");
    }
    // Negative: an authoritative symbol that already claims the range wins over
    // the heuristic, so the interior prologue stays a block of that function.
    {
        const auto bytes = fixture(Variant::kFallthroughClaimed);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load symbol-claimed fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze symbol-claimed fall-through");
        require(analyzer.functions().size() == 1, "a claimed extent is not split by heuristics");
        const Function* only = owned(analyzer, 0x1000);
        require(only != nullptr && owns(*only, 0x100c), "the claimed body keeps the prologue bytes");
        require(only->origin != FunctionOrigin::kLinearSweep &&
                    only->name == "split_claimed",
                "the claim comes from the authoritative symbol, not a heuristic");
        require(only->exitedTo.empty(), "an interior block is not reported as an exit");
    }
    // Negative: the same fall-through without a prologue does not split.
    {
        const auto bytes = fixture(Variant::kFallthroughMerged);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load fall-through merged fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze fall-through merged");
        require(analyzer.functions().size() == 1, "a non-prologue neighbour is not split out");
        const Function* first = owned(analyzer, 0x1000);
        require(first != nullptr && owns(*first, 0x100c), "the merged body owns the neighbour bytes");
        require(first->exitedTo.empty(), "a merge records no exit");
    }

    // --- island behind a jump table: not swallowed by the preceding block.
    {
        const auto bytes = fixture(Variant::kJumpTableIsland);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load jump-table island fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze jump-table island");
        const Function* island = owned(analyzer, 0x1030);
        require(island != nullptr, "the island behind the dispatcher is its own function");
        const Function* dispatcher = owned(analyzer, 0x1000);
        require(dispatcher != nullptr && !owns(*dispatcher, 0x1030),
                "the block before the island does not keep its bytes");
        require(island->entryEvidence == EntryEvidence::kTailExit,
                "the island is graded from the fall-through, not from the jump table");
        sameWhenRestored(image, analyzer, "jump-table island");
    }
    // Negative: without the prologue the island stays in the preceding block.
    {
        const auto bytes = fixture(Variant::kJumpTableSwallowed);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load swallowed island fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze swallowed island");
        require(owned(analyzer, 0x1030) == nullptr, "no function starts at the unproven island");
        const Function* dispatcher = owned(analyzer, 0x1000);
        require(dispatcher != nullptr && owns(*dispatcher, 0x1030),
                "the unproven island stays swallowed by the preceding block");
    }

    // --- a proved call target is a proved entry, a branch alone is not.
    {
        const auto bytes = fixture(Variant::kCalledEntry);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load call-target fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze call target");
        const Function* callee = owned(analyzer, 0x1014);
        require(callee != nullptr, "the call target is a function");
        require(callee->entryEvidence == EntryEvidence::kProven,
                "an exact direct call target stays a proved entry");
        require(callee->origin == FunctionOrigin::kCallTarget, "the call origin is preserved");
    }
    // Negative: the same target reached by a branch only is not proved.
    {
        const auto bytes = fixture(Variant::kCalledEntryHopped);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load branch-only fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze branch-only neighbour");
        require(owned(analyzer, 0x1014) == nullptr,
                "a branch into an unproved neighbour does not make it a function");
        const Function* caller = owned(analyzer, 0x1000);
        require(caller != nullptr && owns(*caller, 0x1014),
                "the branch target stays inside the branching body");
    }
    // A branch *into a prologue that the body itself decoded* is shared code: the
    // body keeps it and the entry is graded shared, not split out.
    {
        const auto bytes = fixture(Variant::kJumpedEntry);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load shared-entry fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze shared entry");
        const Function* shared = owned(analyzer, 0x1010);
        require(shared != nullptr && shared->entryEvidence == EntryEvidence::kShared,
                "a jumped-to prologue inside a decoded body is graded shared");
        const Function* owner = owned(analyzer, 0x1000);
        require(owner != nullptr && owns(*owner, 0x1010),
                "shared code still belongs to the branching body");
        require(owner->exitedTo.empty(), "a shared neighbour is not also an exit");
        sameWhenRestored(image, analyzer, "shared entry");
    }

    // --- code behind a call runs only when the call comes back.
    for (const Variant variant : {Variant::kEndingCall, Variant::kReturningCall}) {
        const bool returns = variant == Variant::kReturningCall;
        const auto bytes = fixture(variant);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load last-call fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze last call");
        const Function* caller = owned(analyzer, 0x1000);
        const Function* behind = owned(analyzer, 0x1008);
        const Function* callee = owned(analyzer, 0x1018);
        require(caller != nullptr && behind != nullptr && callee != nullptr, "all three functions are found");
        require(callee->noReturn != returns, "only the endless loop does not return");
        require(caller->exitedTo == (returns ? std::vector<Address>{0x1008} : std::vector<Address>{}),
                "a call that does not return is no exit into the next function");
        require(behind->entryEvidence == (returns ? EntryEvidence::kTailExit : EntryEvidence::kCandidate),
                "the entry behind the call is graded by whether the call returns");
        sameWhenRestored(image, analyzer, "last call");
    }

    // --- an unproved root never prints as a plain function.
    std::string listing;
    {
        const auto bytes = fixture(Variant::kGapCandidate);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load gap candidate fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze gap candidate");
        const Function* candidate = owned(analyzer, 0x1010);
        require(candidate != nullptr, "a prologue in an unreached gap is seeded");
        require(candidate->entryEvidence == EntryEvidence::kCandidate,
                "the seeded root is graded an unproven candidate");
        require(candidate->origin == FunctionOrigin::kLinearSweep,
                "the seeded root is unproven by origin too");
        require(analyzer.functions().size() == 2, "the seed does not disturb the real entry");

        auto temporary = (std::filesystem::temp_directory_path() / "mint-origin-XXXXXX").string();
        require(::mkdtemp(temporary.data()) != nullptr, "create fixture directory");
        const std::string path = temporary + "/candidate.elf";
        {
            std::ofstream output(path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(bytes.data()),
                         static_cast<std::streamsize>(bytes.size()));
            require(!output.fail(), "write candidate fixture");
        }
        listing = headlessFunctions(headless, path);
        std::filesystem::remove_all(temporary);

        const std::string row = rowFor(listing, 0x1010);
        require(!row.empty(), "the candidate appears in the function listing");
        require(row.find("\tcandidate") != std::string::npos,
                "the candidate row carries its evidence: " + row);
        require(row.find("\tproven") == std::string::npos,
                "the candidate row is not printed as a proved function");
        const std::string provenRow = rowFor(listing, 0x1000);
        require(provenRow.find("\tproven") != std::string::npos,
                "the real entry still prints as proved: " + provenRow);
    }

    // Negative: the same gap without a prologue stays undecoded data.
    {
        const auto bytes = fixture(Variant::kGapData);
        ElfImage image;
        okay(image.load({bytes.data(), bytes.size()}), "load gap data fixture");
        CodeAnalyzer analyzer;
        okay(analyzer.analyze(image, options()), "analyze gap data");
        require(analyzer.code().find(0x1010) == nullptr, "data after ret is never decoded");
        require(owned(analyzer, 0x1010) == nullptr, "data after ret is never a function");
        require(analyzer.functions().size() == 1, "data after ret does not add a function");
    }

    // The five states are all distinct names, so "unproven" is reportable.
    require(std::string(entryEvidenceName(EntryEvidence::kProven)) == "proven" &&
                std::string(entryEvidenceName(EntryEvidence::kCandidate)) == "candidate" &&
                std::string(entryEvidenceName(EntryEvidence::kShared)) == "shared" &&
                std::string(entryEvidenceName(EntryEvidence::kTailExit)) == "tail-exit" &&
                std::string(entryEvidenceName(EntryEvidence::kLooksLikeData)) == "data?",
            "all five entry states have distinct names");

    std::cout << "Function origin contracts: " << checks << " checks\n";
    return 0;
}
