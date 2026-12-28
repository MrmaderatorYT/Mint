# SDK-01 · Native C plugin contract

The [C SDK contract](../../../../docs/production/c-sdk.md) covers trusted, synchronous C modules.
The command host retains ABI1. The lifecycle and analysis extensions retain ABI2. Decoder ABI1
and semantic ABI2 retain their layouts. The optional `mint_plugin_requirements_v1` metadata
accessor advertises a host version range, required sizes and required features. A module without
that accessor follows the legacy descriptor checks.

## What was verified

| Area | Test and outcome |
| --- | --- |
| Negotiation | [sdk_contract](../../../../app/hosttest/sdk_contract_main.cpp) loads a [C fixture](../../../../app/hosttest/fixtures/sdk_contract.c) with eight incompatible requirement variants. Preview and trusted loading both refuse each before requesting any command or pass table. The counters record zero hook calls. |
| Atomic registration | A short command descriptor, a bad extension following a good command and a second library with a missing nested decoder table are refused without publishing any hook. Metadata is read only after its version and size check. |
| Lifetime | The compatible library provides a command, pass and observer under two IDs. Both unload orders revoke all three hooks. Only one registration owns the shared library handle. The on-disk Program recovery test in [plugin_sdk](../../../../app/hosttest/plugin_main.cpp) retains an accepted edit after a simulated process exit and does not reload the plugin. |
| Threading | Calls through a worker's borrowed API fail before touching output or Session state. Nested invocation and unload while a callback runs fail immediately. A recursive decoder returns without acquiring its own mutex twice. |
| Cancellation | A pre-cancelled Session starts neither command nor pass. The next invocation succeeds. A separate thread requests cancellation inside a pass. Polling and a subsequent edit both return cancellation, the Program revision stays unchanged and the host reports cancellation despite the hook returning zero. Polling 1,100 times does not consume the 1,000 data-operation limit. |
| Errors | A zero-length read preserves its buffer. A short text buffer reports the required size without a partial copy. The host retains the error if a hook ignores it. A nonzero command code is reported. Throwing callbacks remain covered by the legacy tests. |
| Architecture | [architecture_sdk](../../../../app/hosttest/architecture_sdk_main.cpp) rejects malformed nested records before publication, checks cancellation before decode, verifies copied ABI metadata and keeps registered decoder callbacks valid after manager destruction. |

## Reproduction

Release host build with repository-owned synthetic inputs and locally built fixture libraries only.

```sh
cmake --build build/fast --target mint_plugin_test mint_sdk_contract_test mint_architecture_sdk_test -j 2
ctest --test-dir build/fast -V -R '^(plugin_sdk|architecture_sdk|sdk_contract)$'
```

[Results](results.txt) cover 98 command and recovery checks, 96 contract checks and 145
architecture checks. All three suites passed.

## Scope

Preview opens the native library and can run constructors and metadata accessors. The compatibility
gate applies before hook registration and invocation. Trusted callbacks must cooperate with
cancellation and return control to Mint. Host validation assumes the descriptor memory is readable.
No process isolation, ABI portability between architectures, forced interruption or device
qualification is claimed here. Independent external-project CI belongs to SDK-02.
