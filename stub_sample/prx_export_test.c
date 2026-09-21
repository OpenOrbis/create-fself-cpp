#include <libkernel.h>

int myExportedFunction(int a, int b) {
    sceKernelOpen();
    return a + b;
}

void myExportedObject_init(void) {
}

int myExportedVariable = 42;
