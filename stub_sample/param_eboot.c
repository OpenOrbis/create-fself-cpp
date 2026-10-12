// Mirrors SceHeaders.h's SceProcessParam; ps4_eboot.ld places this first in the RW segment.
typedef struct {
    unsigned long long Size;
    unsigned int Magic;
    unsigned int EntryCount;
    unsigned long long SdkVersion;
    void* Pointers[7];
} ProcessParam;

__attribute__((section(".sce_process_param"), used))
ProcessParam g_ProcessParam = {
    .Size = sizeof(ProcessParam),
    .Magic = 0x4942524F, // "ORBI"
    .SdkVersion = 0x05508001,
};
