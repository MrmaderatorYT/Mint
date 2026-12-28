# C SDK contract

The [five external projects](../../examples/sdk/README.md) demonstrate command, analysis pass,
decoder, lifter and ABI registration. The [command header](../../app/src/main/cpp/mint/plugin/sdk.h) and
[architecture header](../../app/src/main/cpp/mint/plugin/architecture_sdk.h) define the C layouts.
Compile for the ABI of the Mint process that will load the module. The SDK is synchronous.
The [trust model](security-model.md) also applies during preview. Opening a native library may
run its constructors. A preview calls metadata accessors but registers no hooks.

## Compatibility

Commands export `mint_plugin_v1`. Passes and observers export `mint_plugin_extension_v2`.
Both receive the ABI1 host table. A decoder exports `mint_architecture_plugin_v1` or the ABI2
`mint_architecture_plugin_v2` with a nested ABI1 decoder table and ABI2 semantics. The ABI2
architecture entry takes precedence when both architecture symbols exist.

Each versioned descriptor must expose a readable version and size prefix, followed by the complete
declared layout. Mint requires the exact version and byte size for that layout, including nested
decoder and semantic records. Reserved fields are zero. The plugin supplies valid, immutable
descriptors, NUL-terminated strings and readable arrays for their declared lengths. Native pointers
cannot be made safe by a size check.

A module that requires specific host features can also export `mint_plugin_requirements_v1`.
Mint checks the inclusive host version range, exact host, function and event sizes and every required
feature bit before requesting any hook table. The current host version is 1. Existing ABI1 and ABI2
modules without this export retain their original layouts and per-table checks. Older hosts may
ignore an optional symbol. Check the host version and size in each hook and honor errors from
optional operations.

```c
#include "mint/plugin/sdk.h"

MINT_PLUGIN_EXPORT const MintPluginRequirementsV1* mint_plugin_requirements_v1(void) {
    static const MintPluginRequirementsV1 requirements = {
        1, sizeof(MintPluginRequirementsV1), 1, 1,
        sizeof(MintPluginHostV1), sizeof(MintPluginFunctionV1),
        sizeof(MintPluginEventV2), MINT_PLUGIN_FEATURE_CHECKPOINT
    };
    return &requirements;
}
```

A library with commands and an extension uses distinct IDs. Incompatibility of any selected table
rejects the whole library before commands, passes, observers, decoders or lifters become callable.
Unloading either ID revokes the command and extension group together. Published decoder and
lifter callbacks keep the library pinned until process exit. A project reopen never reactivates a
command library automatically.

## Data and execution

- The plugin owns immutable descriptors and live callback contexts. Command and extension
  contexts survive through unload. Decoder and lifter contexts survive for the process lifetime.
  The host copies registration metadata and register layouts. No allocator ownership crosses C.
- The host table, opaque host context, event, arguments, decoder input and output views expire on
  return. All caller-provided output buffers remain with the caller. A host error string is borrowed
  until another host call or return. No borrowed pointer may be retained or used on a worker.
- Serialize access to a Session. Host APIs run only on the thread invoking the hook. Concurrent or
  recursive attempts to run, register or unload through an active manager fail immediately.
  Lifecycle notifications produced inside a hook do not reenter observers. Calls for one
  architecture are serialized and recursive decode or lift is refused before locking. Different
  Sessions and architecture IDs can run concurrently. The plugin synchronizes shared state.
- Commands and passes can edit only with the explicit edit grant. Observers are read-only.
  Accepted edits are independent Program transactions. They remain undoable after a later failure
  or cancellation. The host does not roll back a whole invocation.
- A hook receives at most 1,000 data operations. One read takes up to 65,536 bytes. A text query
  returns up to 1 MiB. Query with a null output and zero capacity for the size excluding NUL.
  Allocate that size plus one. Too little space returns an error and the required size without
  a partial copy. Accumulated output is limited to 1 MiB per invocation or event.

## Stop and error handling

Use `mint_plugin_checkpoint(host)` periodically in long loops and return on any nonzero result.
Polling uses the ABI1 query entry and does not consume the data-operation budget. Cancellation
returns `MINT_PLUGIN_CANCELLED` from host callbacks. Mint checks the Session stop request before
and after each hook, including when the plugin ignores the callback result. A cancelled command
or pass reports `kCancelled` and the next Session invocation can run. Architecture hooks cover
one instruction. During cancellable analysis Mint checks the active stop request around those
callbacks. Native code must return or poll voluntarily. There is no in-process preemption.

Ordinary C success is zero. A failed host operation on the invoking thread is sticky for the current hook. Later data
operations fail and the hook cannot report success by ignoring the earlier error. A nonzero
hook code without a host error is included in the failure message. A C++ exception is a contract
violation. Mint catches throwing hooks and records a diagnostic. Invalid native memory access
can still terminate the process. See the [host test results](../../quality/roadmap/evidence/SDK-01/report.md).
