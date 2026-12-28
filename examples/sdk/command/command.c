#include "mint/plugin/sdk.h"
#include <string.h>

// Print the current display name. Keep the function record in caller storage.
static int first_name(const MintPluginHostV1* host, const char* arguments) {
    (void)arguments;
    if (!host || host->abi_version != MINT_PLUGIN_ABI_V1 || host->struct_size != sizeof(*host)) return -1;
    MintPluginFunctionV1 function;
    if (host->function_at(host->context, 0, &function)) return -1;
    return host->output(host->context, function.name, strlen(function.name));
}

MINT_PLUGIN_EXPORT const MintPluginV1* mint_plugin_v1(void) {
    static const MintPluginCommandV1 command = {"first", "Show the first function", first_name};
    static const MintPluginV1 table = {
        MINT_PLUGIN_ABI_V1, sizeof(MintPluginV1), "names", "Function names", 1, &command
    };
    return &table;
}
