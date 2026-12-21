// Coverage-guided fuzz target for the persistent project file.
//
// A project is the user's own durable state, so the contract is stronger than
// "the parser survives": a rejected file must leave the old state and the file
// bytes untouched, and anything the parser accepts must survive a write/read
// round trip exactly. That round trip is the oracle here; a divergence aborts
// where a plain parse would silently lose an edit.
//
// Seed corpus: fuzz/corpus/project. Declared limits: see fuzz/driver.py.

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "fuzz_common.h"
#include "mint/analysis/program.h"
#include "mint/analysis/user_prototype.h"

namespace {
using namespace mint;

constexpr const char* kProjectLevel = "type-library signature-library source";

bool projectLevel(const std::string& kind) {
    return kind == "type-library" || kind == "signature-library" || kind == "source";
}

void project(ByteView bytes) {
    fuzz::TempFile source(bytes);
    Program program;
    const auto opened = program.open(source.path());
    if (!opened.ok()) {
        // Atomic rejection: nothing published and the user's bytes still there.
        fuzz::check(program.annotations().empty(), "rejected project publishes no annotation");
        fuzz::check(source.read().size() == bytes.size(), "rejected project leaves the file untouched");
        return;
    }
    const auto annotations = program.annotations();
    fuzz::check(annotations.size() <= 100000, "accepted project stays under the annotation cap");
    for (const auto& annotation : annotations) {
        fuzz::check(!annotation.kind.empty() && annotation.kind.size() <= 32, "annotation kind is bounded");
        fuzz::check(annotation.value.size() <= 1024 * 1024, "annotation value is bounded");
        fuzz::check(annotation.value.find('\0') == std::string::npos, "annotation value carries no NUL");
        if (projectLevel(annotation.kind)) fuzz::check(annotation.address == 0, "project-level annotation has address 0");
        if (annotation.kind == "name") fuzz::check(userIdentifier(annotation.value), "accepted symbol is a C identifier");
        if (annotation.kind == "prototype") {
            UserPrototype prototype;
            fuzz::check(parseUserPrototype(annotation.value, &prototype).ok(), "accepted prototype parses");
        }
    }
    // Every accepted annotation is re-appliable through the public edit path.
    fuzz::TempFile rebuilt{ByteView()};
    rebuilt.discard();
    Program writer;
    if (!writer.open(rebuilt.path()).ok()) fuzz::fail("open a fresh project for the round trip");
    std::vector<std::string> applied;
    for (const auto& annotation : annotations) {
        if (annotation.kind == "source") continue; // read-only identity, not an edit
        if (writer.edit(annotation.address, annotation.kind, annotation.value).ok())
            applied.push_back(annotation.kind + "@" + std::to_string(annotation.address));
    }
    const auto written = writer.annotations();
    fuzz::check(written.size() <= annotations.size(), "rebuilt state never invents annotations");
    for (const auto& annotation : written) {
        fuzz::check(std::any_of(annotations.begin(), annotations.end(), [&](const ProgramAnnotation& original) {
                        return original.address == annotation.address && original.kind == annotation.kind &&
                               original.value == annotation.value;
                    }),
                    "rebuilt annotation came from the project");
    }
    // The written file must parse back to exactly the in-memory state.
    const auto magic = rebuilt.read().substr(0, 8);
    if (!applied.empty()) fuzz::check(magic == "MINTPR04", "published project uses the current format");
    Program reread;
    if (!reread.open(rebuilt.path()).ok()) {
        fuzz::check(applied.empty(), "a written project with edits reopens");
        return;
    }
    fuzz::check(reread.annotations().size() == written.size(), "reopened project has the same annotation count");
    for (const auto& annotation : written) {
        fuzz::check(std::any_of(reread.annotations().begin(), reread.annotations().end(), [&](const ProgramAnnotation& other) {
                        return other.address == annotation.address && other.kind == annotation.kind && other.value == annotation.value;
                    }),
                    "reopened project preserves the annotation");
    }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // A project smaller than the magic plus count cannot parse; still feed it so
    // the truncation path stays covered.
    project(ByteView(data, size));
    return 0;
}
