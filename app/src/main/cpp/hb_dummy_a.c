/* Minimal pure-C 16KB-aligned canary library A for B2 LinkerBlockAllocator LIFO test.
 * Zero C++ STL, zero __cxa_atexit, zero .fini_array, zero side effects. */
__attribute__((visibility("default")))
int hb_dummy_a_ping(void) {
    return 0x41;
}
