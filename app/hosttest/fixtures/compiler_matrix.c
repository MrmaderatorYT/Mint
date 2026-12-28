/* QA-05. Freestanding so the same source links without a target runtime.
 * Keep exports in stripped images so their addresses have a separate oracle. */
#ifdef _WIN32
# define API __declspec(dllexport) __declspec(noinline)
#else
# define API __attribute__((visibility("default"), noinline))
#endif

API unsigned matrix_tag(void) { return 0x2437u; }
API unsigned matrix_add(unsigned a, unsigned b) { return a + b; }
API unsigned matrix_xor(unsigned a, unsigned b) { return a ^ b; }

/* A real base relocation for ASLR on PE. */
#ifdef _WIN32
__declspec(dllexport) unsigned (*matrix_pointer)(void) = matrix_tag;
#endif
