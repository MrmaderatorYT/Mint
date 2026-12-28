#include "mint/plugin/sdk.h"

// The host checks the edit grant and commits the rename through Program history.
static int rename_first(void* context, const MintPluginHostV1* host, const char* name) {
    (void)context;
    if (!host || host->abi_version != MINT_PLUGIN_ABI_V1 || host->struct_size != sizeof(*host)) return -1;
    if (!name || !*name || mint_plugin_checkpoint(host)) return -1;
    MintPluginFunctionV1 function;
    if (host->function_at(host->context, 0, &function)) return -1;
    return host->edit(host->context, function.entry, "name", name);
}

MINT_PLUGIN_EXPORT const MintPluginRequirementsV1* mint_plugin_requirements_v1(void) {
    static const MintPluginRequirementsV1 contract = {
        MINT_PLUGIN_ABI_V1, sizeof(MintPluginRequirementsV1), 1, 1, sizeof(MintPluginHostV1),
        sizeof(MintPluginFunctionV1), sizeof(MintPluginEventV2), MINT_PLUGIN_FEATURE_CHECKPOINT
    };
    return &contract;
}

MINT_PLUGIN_EXPORT const MintPluginExtensionV2* mint_plugin_extension_v2(void) {
    static const MintPluginAnalysisPassV2 pass = {"rename", "Rename first function", rename_first};
    static const MintPluginExtensionV2 extension = {
        MINT_PLUGIN_EXTENSION_ABI_V2, sizeof(MintPluginExtensionV2), "labels", "Label functions",
        NULL, NULL, 1, &pass
    };
    return &extension;
}
