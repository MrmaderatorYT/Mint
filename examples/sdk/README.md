# Build a C plugin outside Mint

Each directory below is a separate CMake project. Copy its two files and the public headers to a
working directory. The plugin needs a C11 compiler for the same platform and CPU as the Mint host,
CMake 3.22 or later and the system C library. It has no link dependency on Mint.

| Project | Export and observable behavior |
| --- | --- |
| [command](command/command.c) | ABI1 command `names/first` prints the current name of the first discovered function. |
| [pass](pass/pass.c) | ABI2 pass `labels/rename` renames that function with an explicit edit grant. It requests the checkpoint feature. |
| [decoder](decoder/decoder.c) | Toy architecture 201 decodes `00` as idle and `ff` as return. It supplies no lifter. |
| [lifter](lifter/lifter.c) | Toy architecture 202 decodes `10 2a ff` and lifts a constant assignment to its accumulator followed by return. |
| [abi](abi/abi.c) | Toy architecture 203 returns its first parameter with `aa`. Register offsets 8 and 24 carry the arguments, offset 16 the result, and offset 0 the stack pointer. |

To build the command in a new working tree, start in the Mint repository root and run

```sh
work="$(mktemp -d)"
mkdir -p "$work/include/mint/plugin"
cp app/src/main/cpp/mint/plugin/sdk.h app/src/main/cpp/mint/plugin/architecture_sdk.h "$work/include/mint/plugin/"
cp -R examples/sdk/command "$work/source"
cmake -S "$work/source" -B "$work/build" -DMINT_SDK_INCLUDE="$work/include"
cmake --build "$work/build"
cmake --install "$work/build" --prefix "$work/install"
ls "$work/install/plugins"
```

Use the installed module's absolute path when loading it. Review the
[loading and trust rules](../../docs/user/headless-and-sdk.md#plugin-sdk) and
[SDK contract](../../docs/production/c-sdk.md) first. A preview can execute native library
constructors and descriptor accessors.

## Verify the five projects

The [CI workflow](../../.github/workflows/sdk-examples.yml) runs the same test as a local host
build. The driver copies only the two public headers and the CMake and C files for each module.
It configures, builds and installs every project separately in a temporary directory, then hands
the five installed modules to the host test. Only self-contained synthetic data is analyzed.

```sh
cmake -S app/hosttest -B build/sdk-host -DMINT_HOST_SANITIZE=OFF
cmake --build build/sdk-host --target mint_sdk_examples_test --parallel 2
ctest --test-dir build/sdk-host --no-tests=error -V -R '^sdk_external_examples$'
```

Set `MINT_SDK_CC` to choose a different C compiler for the five modules. The host build does not
have to change. The toy architecture IDs are process-wide. Run the test in a fresh process each time.
