// Which imports of an image have a library contract, and the reviewed tables behind that.
// usage: mint_library_contracts rows | mint_library_contracts IMAGE
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
#include <vector>

#include "mint/analysis/library_contracts.h"

using namespace mint;

namespace {
std::string described(const std::shared_ptr<const MemoryContract>& contract) {
    if (!contract) return "-";
    if (contract->returnsTwice) return "returns-twice";
    return contract->set + " r" + std::to_string(contract->revision) + " " + contract->symbol + (contract->version.empty() ? "" : "@" + contract->version);
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) { std::cerr << "usage: mint_library_contracts rows | mint_library_contracts IMAGE\n"; return 2; }
    if (std::string(argv[1]) == "rows") {
        const char* const results[] = {"unknown", "nothing", "word", "float", "double", "eight bytes"};
        for (const LibraryContractRow& row : libraryContractRows())
            std::cout << "row\t" << row.set << "\t" << row.library << "\t" << row.version << "\t" << row.symbol << "\t" << results[static_cast<unsigned>(row.returns)] << "\n";
        for (const std::string& name : librariesWithoutRuntimeExports()) std::cout << "without\t" << name << "\n";
        return 0;
    }
    std::ifstream input(argv[1], std::ios::binary);
    const std::vector<u8> file{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    ElfImage image;
    const Status status = image.load(ByteView(file.data(), file.size()));
    if (!status.ok()) { std::cerr << status.toString() << "\n"; return 1; }
    std::set<Address> slots;
    for (const auto& relocation : image.relocations()) if (!relocation.symbolName.empty()) slots.insert(relocation.offset);
    const auto contracts = libraryContracts(image);
    for (const Address slot : slots) {
        const auto name = image.sourceName(image.relocationAt(slot)->symbolName);
        // Only a slot that nobody but the loader writes stands for the import.
        ImportBinding binding;
        std::cout << (image.importBehind(slot, &binding) ? "slot\t" : "variable\t") << name << "\t" << described(contracts(slot, true)) << "\n";
    }
    for (const auto& stub : image.pltStubs()) std::cout << "stub\t" << image.sourceName(stub.second) << "\t" << described(contracts(stub.first, false)) << "\n";
    // PE has no list of stubs: every place that jumps through a slot is one.
    if (image.format() == ImageFormat::kPe64)
        for (const MemorySegment& segment : image.memory().segments())
            for (Address at = segment.start; segment.executable() && at < segment.start + segment.data.size(); ++at) {
                ImportBinding binding;
                if (image.importedCallee(at, &binding)) std::cout << "stub\t" << binding.name << "\t" << described(contracts(at, false)) << "\n";
            }
    // The address of a slot is not the address of a function, and the other way round.
    for (const Address slot : slots) if (contracts(slot, false)) std::cout << "slot taken for a function\n";
    for (const auto& stub : image.pltStubs()) if (contracts(stub.first, true)) std::cout << "function taken for a slot\n";
    // An edited slot is no longer what the loader fills in.
    for (const Address slot : slots) {
        if (!contracts(slot, true)) continue;
        ElfImage edited;
        if (!edited.load(ByteView(file.data(), file.size())).ok()) return 1;
        const std::vector<u8> bytes(edited.pointerSize(), 0x5a);
        if (!edited.applyPatch(slot, ByteView(bytes.data(), bytes.size())).ok()) { std::cout << "edited\t" << image.relocationAt(slot)->symbolName << "\trefused\n"; continue; }
        std::cout << "edited\t" << image.sourceName(image.relocationAt(slot)->symbolName) << "\t" << described(libraryContracts(edited)(slot, true)) << "\n";
    }
}
