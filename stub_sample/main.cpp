//
// Created by godiwik on 7/23/26.
//

typedef struct {
    int a;
} TlsIndex, OrbisKernelStat, OrbisKernelIovec, SceKernelEqueue, timespec, SceKernelUseconds, AuthInfoData, OrbisKernelBatchMapEntry, OrbisKernelSema, OrbisKernelTimespec,
OrbisQueryInfo, OrbisKernelAppInfo, SceKernelEvent, VAddr, OrbisModuleInfoForUnwind, SwVersionStruct, OrbisKernelTimezone, OrbisKernelMemoryPoolBatchEntry,
OrbisKernelMemoryPoolBlockStats, OrbisKernelUuid, OrbisVirtualQueryInfo;

#include <stdint.h>
#include <libkernel.h>
#include <libscepad.h>

extern "C" long GetStackChkGuardValue(void);

int main(int argc, char** argv) {
    GetStackChkGuardValue();

    sceKernelUtimes();

    sceKernelOpen();

    sceKernelRead();

    sceKernelWrite();

    sceKernelClose();

    for (;;) {
        scePadOpen();

        scePadGetInfo();

        scePadGetMotionSensorPosition();

        scePadClose();
    }

    return 0;
}