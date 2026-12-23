// Prints what the loaders record about one container, one fact per line, tab separated.
//
// container_matrix_test.py compares the lines with what the LLVM readers say about the same file.
// The image is only read.
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <set>
#include <sstream>

#include "mint/analysis/unwind_roots.h"
#include "mint/loader/elf_image.h"

using namespace mint;

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    std::ifstream input(argv[1], std::ios::binary);
    std::vector<u8> bytes((std::istreambuf_iterator<char>(input)), {});
    ElfImage image;
    Status status = argc > 2 ? image.loadMachOSlice(ByteView(bytes.data(), bytes.size()), std::string(argv[2]) == "arm64" ? Arch::kAArch64 : Arch::kX86_64)
                             : image.load(ByteView(bytes.data(), bytes.size()));
    if (!status.ok()) { std::cout << "rejected\t" << status.toString() << "\n"; return 0; }
    static const char* const kSources[] = {"rela", "rel", "android", "relr", "rebase", "bind"};
    std::cout << std::hex;
    std::cout << "image\t" << image.formatName() << "\t" << archName(image.arch()) << "\t" << image.entryPoint() << "\t"
              << (image.isPositionIndependent() ? "pic" : "fixed") << "\t" << (image.isStripped() ? "stripped" : "symbols") << "\n";
    for (const auto& segment : image.memory().segments())
        std::cout << "segment\t" << segment.start << "\t" << segment.size << "\t" << segment.data.size() << "\t" << segment.flags << "\n";
    for (const auto& name : image.neededLibraries()) std::cout << "needed\t" << name << "\n";
    for (const auto& symbol : image.symbols())
        std::cout << "symbol\t" << symbol.value << "\t" << (symbol.undefined ? "undefined" : "defined") << "\t" << unsigned(symbol.type) << "\t"
                  << (symbol.fromDynsym ? "dynamic" : "static") << "\t" << symbol.name << "\n";
    for (const auto& relocation : image.relocations()) {
        Address value = 0;
        const bool resolved = image.resolvePointer(relocation.offset, &value);
        std::cout << "relocation\t" << relocation.offset << "\t" << relocation.type << "\t" << kSources[unsigned(relocation.source)] << "\t"
                  << static_cast<u64>(relocation.addend) << "\t" << relocation.symbolName << "\t";
        if (resolved) std::cout << value; else std::cout << "-";
        std::cout << "\n";
    }
    for (const auto& forwarder : image.exportForwarders()) std::cout << "forwarder\t" << forwarder.first << "\t" << forwarder.second << "\n";
    for (const auto& stub : image.pltStubs()) std::cout << "stub\t" << stub.first << "\t" << stub.second << "\n";
    std::set<Address> slots;
    for (const auto& relocation : image.relocations()) slots.insert(relocation.offset);
    for (const Address slot : slots) {
        ImportBinding import;
        if (image.importAt(slot, &import))
            std::cout << "import\t" << import.slot << "\t" << import.library << "\t" << import.version << "\t" << import.name << "\n";
    }
    for (const auto& stub : image.pltStubs()) {
        ImportBinding import;
        if (image.importedCallee(stub.first, &import)) std::cout << "callee\t" << stub.first << "\t" << import.slot << "\t" << import.name << "\n";
    }
    for (Address address : image.initializers()) std::cout << "init\t" << address << "\n";
    for (Address address : image.finalizers()) std::cout << "fini\t" << address << "\n";
    for (const auto& function : image.runtimeFunctions())
        std::cout << "range\t" << function.start << "\t" << function.end << "\t" << function.source << "\t" << (function.unwindValidated ? "valid" : "-") << "\t"
                  << (function.handler == kNoAddress ? 0 : function.handler) << "\t" << (function.chainedStart == kNoAddress ? 0 : function.chainedStart) << "\n";
    std::vector<std::string> notes;
    for (const auto& frame : collectUnwindFrames(image, 1000000, &notes)) std::cout << "frame\t" << frame.entry << "\t" << frame.end << "\n";
    for (const auto& root : collectUnwindRoots(image, 1000000, &notes)) std::cout << "root\t" << root.entry << "\n";
    for (const auto& record : image.peCodeViewRecords()) {
        std::cout << "codeview\t";
        for (u8 byte : record.guid) std::cout << std::setw(2) << std::setfill('0') << unsigned(byte);
        std::cout << "\t" << record.age << "\t" << record.path << "\n";
    }
    for (const auto& text : image.warnings()) std::cout << "warning\t" << text << "\n";
    for (const auto& text : notes) std::cout << "note\t" << text << "\n";
    return 0;
}
