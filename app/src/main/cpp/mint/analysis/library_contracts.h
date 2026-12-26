#pragma once

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "mint/analysis/user_prototype.h"
#include "mint/ir/memory_contract.h"
#include "mint/loader/elf_image.h"

namespace mint {

/// The memory effect of the function an import is bound to, or null.
///
/// The name alone decides nothing. The container has to name the library and, where the
/// format has them, the symbol version, and both have to be in a reviewed table. An ELF
/// import without a version names no library; it qualifies only for the C++ runtime and
/// the Android log, and only when every library the loader would search first is known
/// not to export the name.
///
/// The one exception widens: a name that belongs to a function which can return twice
/// gives a contract with `returnsTwice`, whoever provides it.
std::shared_ptr<const MemoryContract> libraryContract(const ElfImage& image, const ImportBinding& binding);

/// Resolver over the imports of `image`, which has to outlive it. An edited, contested or
/// locally defined slot has no contract.
MemoryContractResolver libraryContracts(const ElfImage& image);

/// One row of the reviewed tables, for listings and tests.
struct LibraryContractRow {
    std::string set;      ///< MemoryContract::set.
    std::string library;  ///< Library name as the container records it.
    std::string version;  ///< Required symbol version, or a pattern such as "GLIBC_2.*". Empty for none.
    std::string symbol;
    MemoryContract::Returns returns = MemoryContract::Returns::kUnknown;
};
std::vector<LibraryContractRow> libraryContractRows();
/// Platform libraries reviewed not to export a C++ runtime or log function.
std::vector<std::string> librariesWithoutRuntimeExports();

/// The unnamed arguments that a format asks for.
struct FormatArguments {
    std::vector<UserParameter> parameters;  ///< As the types they travel in.
    std::vector<size_t> texts;              ///< The positions of those that are texts.
    bool operator==(const FormatArguments& other) const;
};
/// No value: `literal` is no text in quotes, not all of one, or has a conversion that not every library reads the
/// same way. With `scans` the arguments are all addresses.
std::optional<FormatArguments> formatArguments(const std::string& literal, u8 word, bool windows, bool scans);
/// sscanf and its relatives get addresses where printf gets values.
bool scansText(const std::string& function);

}  // namespace mint
