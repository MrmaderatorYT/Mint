#include "mint/plugin/architecture_sdk.h"
#include <string.h>

// One byte per toy instruction. The host initializes address, size tag and target.
static int decode(void* context, uint64_t address, const uint8_t* bytes, size_t count,
                  MintArchitectureInstructionV1* instruction) {
    (void)context;
    (void)address;
    if (!count || instruction->struct_size != sizeof(*instruction)) return -1;
    if (bytes[0] != 0 && bytes[0] != 0xff) return -1;
    instruction->size = 1;
    instruction->flow = bytes[0] == 0 ? MINT_FLOW_NORMAL : MINT_FLOW_RETURN;
    instruction->instruction_id = bytes[0] == 0 ? 1 : 2;
    strcpy(instruction->mnemonic, bytes[0] == 0 ? "idle" : "ret");
    return 0;
}

MINT_ARCHITECTURE_EXPORT const MintArchitecturePluginV1* mint_architecture_plugin_v1(void) {
    static const MintArchitectureDescriptorV1 descriptor = {
        MINT_ARCHITECTURE_ABI_V1, sizeof(MintArchitectureDescriptorV1),
        201, 8, 1, 1, 1, 0, 0, "example-byte", "Toy byte instructions", {0}, NULL, decode
    };
    static const MintArchitecturePluginV1 plugin = {
        MINT_ARCHITECTURE_ABI_V1, sizeof(MintArchitecturePluginV1),
        "example-decoder", "Decoder only", 1, &descriptor
    };
    return &plugin;
}
