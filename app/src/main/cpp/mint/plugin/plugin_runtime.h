#pragma once
#include <memory>
#include <string>
#include "mint/base/status.h"
#include "mint/plugin/sdk.h"
#include "mint/plugin/architecture_sdk.h"
namespace mint {
class Session;
// Serialized with Session. No automatic discovery/loading: a Project may name
// the libraries that were live in it, but only an explicit load brings them
// back. Commands are synchronous; command-only libraries close with their
// manager/Session, decoder libraries remain pinned for process life.
//
// Loading has two steps, because native code is trusted, not contained:
//   load(path,false) is a *preview*. The library is opened, its hooks are
//   validated and the rights it would get are generated from them, but nothing
//   is registered and no command becomes callable.
//   load(path,true) is the explicit trust grant. It registers the hooks and
//   keeps the same generated permission record with them.
// A preview is forgettable and a trusted command/pass/observer plugin is
// revocable through unload(). An architecture decoder/lifter has no revocation
// point once its callback is published, so it stays pinned and says so.
class PluginManager {
public:
    PluginManager();~PluginManager();
    PluginManager(PluginManager&&) noexcept;PluginManager& operator=(PluginManager&&) noexcept;
    PluginManager(const PluginManager&)=delete;
    Status load(const std::string& path,bool trustNativeCode,int descriptor=-1);
    /// Revokes one loaded plugin. Command/pass/observer registrations are removed
    /// and the library is closed; a preview of the same id/path is forgotten.
    /// Pinned decoder/lifter libraries report why they cannot go yet.
    Status unload(const std::string& id);
    /// Binds the crash record to a Project. Libraries loaded for it are named in
    /// `<project>.plugins`; a record left "live" by a killed process is reported
    /// by recoveryText() and rewritten so the death is reported once.
    void bindProject(const std::string& projectPath);
    /// Marks the bound record clean; called from the Session destructor.
    void noteCleanExit();
    /// Why the previous owner of this Project must not reload its plugins
    /// automatically, and how to opt in. Empty when nothing was skipped.
    std::string recoveryText() const;
    /// Host-side reasons plugin-produced decodes, IR, types and edits were refused.
    std::string diagnosticsText() const;
    Status registerBuiltin(const MintPluginV1* descriptor);
    Status registerBuiltinArchitecture(const MintArchitecturePluginV1* descriptor);
    Status registerBuiltinExtension(const MintPluginExtensionV2* descriptor);
    /// Trust mode, generated permissions and what is registered, previewed or pinned.
    std::string commandsText() const;
    Status run(Session&,const std::string& command,const std::string& arguments,bool allowEdits,std::string* output);
    Status runAnalyzer(Session&,const std::string& pass,const std::string& arguments,bool allowEdits,std::string* output);
    Status dispatchEvent(Session&,const MintPluginEventV2&,std::string* output);
private:
    struct Impl;std::unique_ptr<Impl> impl_;
};
} // namespace mint
