#pragma once
#include <cstddef>
#include <string>

namespace mint {

// Why a plugin-produced fact was refused by the host verification.
//
// A trusted native plugin has no debugger attached and no return channel wider
// than an int, so a silently discarded decode, IR fragment, type or edit leaves
// its author guessing. These notes are the host's whole answer: bounded in
// count and length, safe to call from the decode/lift hot path (the string is
// only built on the failure path), and copied out for the diagnostics view.
void notePluginRejection(const char* area, const std::string& reason);
/// `area: reason` per refused fact, oldest first, at most 32 entries.
std::string pluginRejectionText();
/// Total refusals since the process started, including evicted entries.
std::size_t pluginRejectionCount();
void clearPluginRejections();

} // namespace mint
