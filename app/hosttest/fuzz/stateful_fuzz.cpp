// Stateful fuzz target for edit sequences on a persistent Program.
//
// Each input is a command stream over the public edit surface, interleaving
// edits, undo and redo. The invariants are the ones the UI relies on:
//   * a rejected edit changes neither the live state nor the file;
//   * every accepted state is on disk and parses back to the same annotation;
//   * undo walks every accepted edit back to the empty project;
//   * redo then reproduces the pre-unwind state exactly, on disk too.
//
// The encoding is field aligned, so mutating one field moves one command
// argument instead of reshuffling the stream:
//   [op:1][kind:1][address:8][valueLen:2][value bytes] repeated.
//
// Seed corpus: fuzz/corpus/stateful. Declared limits: see fuzz/driver.py.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "fuzz_common.h"
#include "mint/analysis/program.h"

namespace {
using namespace mint;

// Everything except the read-only `source` identity, which open() binds.
constexpr const char* kKinds[] = {"name", "comment", "bookmark", "data", "prototype", "patch", "function", "locals"};
constexpr std::size_t kMaxSteps = 24;

std::string valueFor(const std::string& kind, const std::string& raw) {
    // Values are mostly free text; a few kinds only accept a fixed vocabulary at
    // its head, so prefix one for them and keep the mutation in the tail.
    switch (raw.size() % 6) {
        case 0: return "";
        case 1: return kind == "prototype" ? "int f(long)" : kind == "data" ? "int" : kind == "name" ? "user_name" : "text";
        case 2: return kind == "function" ? "code" : kind == "data" ? "unsigned char" : "0";
        case 3: return kind == "name" ? "fn" + raw : raw;
        case 4: return kind == "patch" ? "90" + raw : raw + kind;
        default: return raw;
    }
}

std::string serialize(const std::vector<ProgramAnnotation>& annotations) {
    std::string out;
    for (const auto& annotation : annotations)
        out += std::to_string(annotation.address) + ':' + annotation.kind + '=' + annotation.value + '\n';
    return out;
}

void stateful(const std::uint8_t* data, std::size_t size) {
    fuzz::TempFile file{ByteView()};
    file.discard();
    Program program;
    if (!program.open(file.path()).ok()) fuzz::fail("open an empty project");
    const auto empty = serialize(program.annotations());
    std::size_t at = 0;
    std::size_t accepted = 0;
    std::ptrdiff_t depth = 0;

    for (std::size_t step = 0; step < kMaxSteps && at < size && accepted < 32; ++step) {
        const auto op = fuzz::take(data, size, &at) % 3;
        const auto kind = kKinds[fuzz::take(data, size, &at) % (sizeof kKinds / sizeof *kKinds)];
        Address address = fuzz::number(data, size, &at, 0);
        const auto wanted = fuzz::number(data, size, &at, 64);
        const std::string raw = fuzz::token(data, size, &at, wanted);
        const auto before = serialize(program.annotations());
        const auto beforeBytes = file.read();

        Status status;
        if (op == 0) status = program.edit(address, kind, valueFor(kind, raw));
        else if (op == 1) status = program.undo();
        else status = program.redo();
        const auto after = serialize(program.annotations());

        if (!status.ok()) {
            // Atomic rejection: identical live state and identical file bytes.
            fuzz::check(after == before, "rejected command leaves the state unchanged");
            fuzz::check(file.read() == beforeBytes, "rejected command leaves the file unchanged");
            continue;
        }
        // A successful edit that changes nothing is not pushed on the undo
        // stack, so depth must follow the state, not the command count.
        if (after != before) {
            ++accepted;
            depth += op == 1 ? -1 : 1;
        }
        // The live state is durable, and it is the only state the file holds.
        Program reread;
        fuzz::check(reread.open(file.path()).ok(), "after a command the project reopens");
        fuzz::check(serialize(reread.annotations()) == after, "the file holds exactly the live state");
    }

    if (accepted == 0) {
        fuzz::check(serialize(program.annotations()) == empty, "no accepted command leaves the empty project");
        return;
    }
    const auto beforeUnwind = serialize(program.annotations());
    for (std::ptrdiff_t step = 0; step < depth; ++step) {
        fuzz::check(program.undo().ok(), "every applied edit is undoable");
        Program reread;
        fuzz::check(reread.open(file.path()).ok(), "the undone project reopens");
        fuzz::check(serialize(reread.annotations()) == serialize(program.annotations()), "undo is durable");
    }
    fuzz::check(serialize(program.annotations()) == empty, "undoing every applied edit returns to the empty project");
    fuzz::check(!program.undo().ok(), "the undo stack is exhausted at the empty project");
    for (std::ptrdiff_t step = 0; step < depth; ++step) fuzz::check(program.redo().ok(), "every undone edit is redoable");
    fuzz::check(serialize(program.annotations()) == beforeUnwind, "redo restores the pre-unwind state");
    Program reread;
    fuzz::check(reread.open(file.path()).ok(), "the redone project reopens");
    fuzz::check(serialize(reread.annotations()) == beforeUnwind, "redo is durable");
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    stateful(data, size);
    return 0;
}
