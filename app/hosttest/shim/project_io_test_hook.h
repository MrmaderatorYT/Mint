#pragma once

#include <cstddef>
#include <functional>
#include <sys/types.h>

namespace mint::testing {

/// Fault injection for the file phases that no stored record covers itself:
/// importing a Project over a live session and exporting a patched copy.
///
/// Both phases already publish by an atomic rename/link, so the interesting
/// half is what a caller can still lose *around* it — a short or failed copy, a
/// publication that never happens, and a publication that happened but was
/// never acknowledged. Compiled into the host test engine only
/// (MINT_HOST_TEST_PROJECT_IO).
struct ProjectIoHooks {
    /// Runs once the imported Project file is committed and adopted, before the
    /// image is rebuilt from it and the analysis republished. `false` refuses
    /// the import, mirroring a failed analysis of a project that was already
    /// written.
    std::function<bool(const char* stage)> beforeImportCommit;

    /// Export payload copy. A positive short count is a legal short write; a
    /// negative count fails with `errno`.
    ssize_t (*write)(int, const void*, size_t) = nullptr;
    int (*sync)(int) = nullptr;
    /// Publication of a finished export: (temporary, destination), i.e. link(2).
    int (*publish)(const char*, const char*) = nullptr;
    /// After a successful publication, before the caller is told.
    void (*afterPublish)() = nullptr;
};

void setProjectIoHooks(ProjectIoHooks hooks);
const ProjectIoHooks& projectIoHooks();

}  // namespace mint::testing
