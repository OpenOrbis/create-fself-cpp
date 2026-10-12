// Mirrors SceHeaders.h's SceModuleParam; ps4_prx.ld places this first in the RW segment.
typedef struct {
    unsigned long long Size;
    unsigned long long Magic;
    unsigned long long SdkVersion;
} ModuleParam;

__attribute__((section(".sce_module_param"), used))
ModuleParam g_ModuleParam = {
    .Size = sizeof(ModuleParam),
    .Magic = 0x4942524F, // "ORBI"
    .SdkVersion = 0x05508001,
};
