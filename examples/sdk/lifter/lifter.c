#include "mint/plugin/architecture_sdk.h"
#include <string.h>

// Toy instructions load a byte into a 64-bit accumulator or return.
static int decode(void* context, uint64_t address, const uint8_t* bytes, size_t count,
                  MintArchitectureInstructionV1* out) {
    (void)context;
    (void)address;
    if (!count || out->struct_size != sizeof(*out)) return -1;
    if (bytes[0] != 0xff && (bytes[0] != 0x10 || count < 2)) return -1;
    out->size = bytes[0] == 0xff ? 1 : 2;
    out->instruction_id = out->size;
    out->flow = bytes[0] == 0xff ? MINT_FLOW_RETURN : MINT_FLOW_NORMAL;
    strcpy(out->mnemonic, bytes[0] == 0xff ? "ret" : "loadi");
    return 0;
}

static int lift(void* context, uint64_t address, const uint8_t* bytes, size_t count, MintSemanticFragmentV2* out) {
    (void)context;
    (void)address;
    if (!count || out->struct_size != sizeof(*out)) return -1;
    MintSemanticOperationV2* op = &out->operations[0];
    if (bytes[0] == 0xff) {
        op->op = MINT_IR_RETURN;
        op->a = (MintSemanticValueV2){0, MINT_VALUE_CONSTANT, 8, {0}};
    } else if (bytes[0] == 0x10 && count == 2) {
        op->op = MINT_IR_COPY;
        op->destination = (MintSemanticValueV2){0, MINT_VALUE_REGISTER, 8, {0}};
        op->a = (MintSemanticValueV2){bytes[1], MINT_VALUE_CONSTANT, 8, {0}};
    } else return -1;
    out->operation_count = 1;
    return 0;
}

MINT_ARCHITECTURE_EXPORT const MintArchitecturePluginV2* mint_architecture_plugin_v2(void) {
    static const MintArchitectureDescriptorV1 descriptor = {
        MINT_ARCHITECTURE_ABI_V1, sizeof(MintArchitectureDescriptorV1),
        202, 8, 1, 2, 1, 0, 0, "example-acc64", "Toy accumulator", {0}, NULL, decode
    };
    static const MintArchitecturePluginV1 decoder = {
        MINT_ARCHITECTURE_ABI_V1, sizeof(MintArchitecturePluginV1),
        "example-lifter", "Accumulator lifter", 1, &descriptor
    };
    static const MintArchitectureRegisterV2 registers[] = {{0, 8, {0}, "acc"}};
    static const MintArchitectureSemanticsV2 semantics = {
        MINT_ARCHITECTURE_ABI_V2, sizeof(MintArchitectureSemanticsV2), 202, 8, {0},
        8, 1, registers, UINT32_MAX, 0, 0, {0}, NULL, lift
    };
    static const MintArchitecturePluginV2 plugin = {
        MINT_ARCHITECTURE_ABI_V2, sizeof(MintArchitecturePluginV2), &decoder, 1, &semantics
    };
    return &plugin;
}
