// Deliberately does not include libkernel.h: stool's generated header incorrectly declares
// __stack_chk_guard as a function (void __stack_chk_guard();) rather than the data object it
// actually is, which would conflict with the correct extern declaration below.
extern long __stack_chk_guard;

long GetStackChkGuardValue(void) {
    return __stack_chk_guard;
}
