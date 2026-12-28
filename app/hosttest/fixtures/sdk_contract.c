// One Mint-owned C library with both a command and an ABI2 extension.
// The test driver can select a descriptor before loading it and count hooks.
#include "mint/plugin/sdk.h"
#include <string.h>

#ifdef MINT_TEST_BAD_ARCH
#include "mint/plugin/architecture_sdk.h"
// Valid command and extension descriptors must not be published if this
// library's semantics table has no underlying decoder table.
MINT_ARCHITECTURE_EXPORT const MintArchitecturePluginV2* mint_architecture_plugin_v2(void) {
    static const MintArchitecturePluginV2 incompatible={2,sizeof(MintArchitecturePluginV2),NULL,1,NULL};
    return &incompatible;
}
#endif

static unsigned scenario, tables, hooks;
MINT_PLUGIN_EXPORT void sdk_contract_select(unsigned n) { scenario=n; tables=hooks=0; }
MINT_PLUGIN_EXPORT unsigned sdk_contract_tables(void) { return tables; }
MINT_PLUGIN_EXPORT unsigned sdk_contract_hooks(void) { return hooks; }

MINT_PLUGIN_EXPORT const MintPluginRequirementsV1* mint_plugin_requirements_v1(void) {
    static MintPluginRequirementsV1 current;
    const MintPluginRequirementsV1 valid = {1,sizeof(current),1,2,sizeof(MintPluginHostV1),
        sizeof(MintPluginFunctionV1),sizeof(MintPluginEventV2),MINT_PLUGIN_FEATURE_CHECKPOINT};
    current=valid;
    switch (scenario) {
        case 1: current.abi_version=9; break;
        case 2: --current.struct_size; break;
        case 3: current.minimum_host_abi=2; break;
        case 4: current.maximum_host_abi=0; break;
        case 5: --current.host_size; break;
        case 6: ++current.function_size; break;
        case 7: --current.event_size; break;
        case 8: current.required_features=0x80000000u; break;
    }
    return &current;
}
static int command(const MintPluginHostV1* api,const char* args) {
    ++hooks;
    if (!strcmp(args,"poll")) {
        for (unsigned n=0;n<1100;++n) if(mint_plugin_checkpoint(api))return -1;
    }
    if (!strcmp(args,"fail")) return 42;
    return api->output(api->context,"command",7);
}
static int observe(void* context,const MintPluginHostV1* api,const MintPluginEventV2* event) {
    ++hooks;
    if (context!=&hooks || event->struct_size!=sizeof(*event) || api->allow_edits || mint_plugin_checkpoint(api))return -1;
    return api->output(api->context,"observer",8);
}
static int pass(void* context,const MintPluginHostV1* api,const char* args) {
    (void)args;
    ++hooks;
    if (context!=&hooks || mint_plugin_checkpoint(api))return -1;
    return api->output(api->context,"pass",4);
}
MINT_PLUGIN_EXPORT const MintPluginV1* mint_plugin_v1(void) {
    static const MintPluginCommandV1 commandTable={"run","Command",command};
    static const MintPluginV1 valid={1,sizeof(MintPluginV1),"contract","Contract",1,&commandTable};
    static const MintPluginV1 incompatible={1,8,0,0,0,0};
    ++tables;
    return scenario==9?&incompatible:&valid;
}
MINT_PLUGIN_EXPORT const MintPluginExtensionV2* mint_plugin_extension_v2(void) {
    static const MintPluginAnalysisPassV2 passTable={"run","Pass",pass};
    static const MintPluginExtensionV2 valid={2,sizeof(MintPluginExtensionV2),"companion","Companion",&hooks,observe,1,&passTable};
    static const MintPluginExtensionV2 incompatible={3,sizeof(MintPluginExtensionV2),0,0,0,0,0,0};
    ++tables;
    return scenario==10?&incompatible:&valid;
}
