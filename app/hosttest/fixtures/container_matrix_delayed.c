/* The library container_matrix_windows.c loads on first use, and one it imports from by number only. */
__declspec(dllexport) int delayed_first(int a) { return a + 11; }
__declspec(dllexport) int delayed_second(int a) { return a + 12; }
int numbered(int a) { return a + 13; }
