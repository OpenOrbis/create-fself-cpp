#include <libkernel.h>

// The PS4 triple hides symbols by default; dllexport maps to protected visibility.
#if defined(__ORBIS__)
#define PRX_EXPORT __declspec(dllexport)
#else
#define PRX_EXPORT __attribute__((visibility("default")))
#endif

PRX_EXPORT int myExportedFunction(int a, int b) {
    sceKernelOpen();
    return a + b;
}

PRX_EXPORT void myExportedObject_init(void) {
}

PRX_EXPORT int myExportedVariable = 42;
