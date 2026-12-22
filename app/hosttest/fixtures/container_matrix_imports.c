/* The library container_matrix.c imports from. */
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif
EXPORT int imported_first(int a) { return a + 1; }
EXPORT int imported_second(const char *text, int a) { return a + text[0]; }
EXPORT int imported_data[4] = {1, 2, 3, 4};
