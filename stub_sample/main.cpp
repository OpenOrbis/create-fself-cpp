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
#include <libScePad.h>

int main(int argc, char** argv) {
    int32_t fd = 0;
    char buf[128] = { 0 };

    sceKernelUtimes();

    sceKernelOpen();

    sceKernelRead(fd, buf, sizeof(buf));

    sceKernelWrite(fd, buf, sizeof(buf));

    sceKernelClose();

    for (;;) {
        scePadOpen();

        scePadGetInfo();

        scePadGetMotionSensorPosition();

        scePadClose();
    }

    return 0;
}