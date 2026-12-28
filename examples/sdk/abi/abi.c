#include "mint/plugin/architecture_sdk.h"
#include <string.h>

// Return the first argument. The result register is distinct from both inputs.
static int decode(void* context, uint64_t address, const uint8_t* bytes, size_t count,
                  MintArchitectureInstructionV1* out) {
    (void)context;
    (void)address;
    if (!count || bytes[0] != 0xaa || out->struct_size != sizeof(*out)) return -1;
    out->instruction_id = 1;
    out->size = 1;
    out->flow = MINT_FLOW_RETURN;
    strcpy(out->mnemonic, "return_first");
    return 0;
}

static int lift(void* context, uint64_t address, const uint8_t* bytes, size_t count, MintSemanticFragmentV2* out) {
    (void)context;
    (void)address;
    if (!count || bytes[0] != 0xaa || out->struct_size != sizeof(*out)) return -1;
    out->operation_count = 2;
    out->operations[0].op = MINT_IR_COPY;
    out->operations[0].destination = (MintSemanticValueV2){16, MINT_VALUE_REGISTER, 8, {0}};
    out->operations[0].a = (MintSemanticValueV2){8, MINT_VALUE_REGISTER, 8, {0}};
    out->operations[1].op = MINT_IR_RETURN;
    out->operations[1].a = (MintSemanticValueV2){0, MINT_VALUE_CONSTANT, 8, {0}};
    return 0;
}

MINT_ARCHITECTURE_EXPORT const MintArchitecturePluginV2* mint_architecture_plugin_v2(void) {
    static const MintArchitectureDescriptorV1 descriptor = {
        MINT_ARCHITECTURE_ABI_V1, sizeof(MintArchitectureDescriptorV1),
        203, 8, 1, 1, 1, 0, 0, "example-abi64", "Toy ABI", {0}, NULL, decode
    };
    static const MintArchitecturePluginV1 decoder = {
        MINT_ARCHITECTURE_ABI_V1, sizeof(MintArchitecturePluginV1),
        "example-convention", "Register convention", 1, &descriptor
    };
    // Byte offsets name exact pointer-width register slices. The second
    // argument deliberately lives beyond the result register.
    static const MintArchitectureRegisterV2 registers[] = {
        {0, 8, {0}, "sp"}, {8, 8, {0}, "left"}, {16, 8, {0}, "result"}, {24, 8, {0}, "right"}
    };
    static const MintArchitectureSemanticsV2 semantics = {
        MINT_ARCHITECTURE_ABI_V2, sizeof(MintArchitectureSemanticsV2), 203, 8, {0},
        32, 4, registers, 0, 16, 2, {8,24}, NULL, lift
    };
    static const MintArchitecturePluginV2 plugin = {
        MINT_ARCHITECTURE_ABI_V2, sizeof(MintArchitecturePluginV2), &decoder, 1, &semantics
    };
    return &plugin;
}
