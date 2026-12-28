// CodeView facts: Windows integer names, bitfields, classes with virtual tables, methods, enums, lines (DBGDATA-03).
extern "C" int _fltused = 0;
#if defined(_MSC_VER) && !defined(__clang__)
// /O2 makes memset intrinsic. Keep this freestanding definition legal without the CRT.
extern "C" void* memset(void*, int, decltype(sizeof(0)));
#pragma function(memset)
#endif
extern "C" void* memset(void* to, int value, decltype(sizeof(0)) count) {
    for (auto* at = static_cast<volatile unsigned char*>(to); count; --count) *at++ = (unsigned char)value;
    return to;
}
#define EXPORT extern "C" __declspec(dllexport)
typedef unsigned long DWORD;
struct Flags { unsigned mode : 3; unsigned ready : 1; unsigned : 4; unsigned count : 24; unsigned char kind : 2; unsigned char rest : 6; };
struct Node { Node* next; long key; Flags flags; short part[3]; wchar_t letter; bool on; double weight; };
union Value { long long whole; float parts[2]; void* pointer; };
enum class Mode : unsigned char { kOff, kOn = 7 };
#pragma pack(push, 1)
struct Packed { char tag; DWORD size; unsigned short crc; };
#pragma pack(pop)
struct Counter {
    DWORD total; Mode mode;
    int add(int step, const Node* node);
    static long make(long seed);
    virtual int visit(int);
};
struct Derived : Counter { Value value; int visit(int) override; };
struct VirtualBase : virtual Counter { int own; };
Counter global_counter;
DWORD global_table[4] = {1, 2, 3, 4};
Packed global_packed = {1, 2, 3};
static long hidden_total = 5;
int Counter::add(int step, const Node* node) {
    total += step + node->key;
    return (int)total * 3;
}
long Counter::make(long seed) { return (seed * 31) ^ 5; }
int Counter::visit(int v) { return v + 1; }
int Derived::visit(int v) { return v * (int)value.whole; }
static __forceinline DWORD mix(DWORD left, DWORD right) {
    DWORD mixed = left * 31 + right;
    return mixed ^ (mixed >> 7);
}
EXPORT DWORD walk(const Node* list, DWORD limit, float scale) {
    DWORD sum = 0;
    for (; list && limit; --limit, list = list->next)
        sum = mix(sum, list->key + list->flags.count + global_table[limit & 3]);
    hidden_total += sum;
    return sum + (DWORD)scale;
}
EXPORT int variadic(const char* format, ...) { return format[0] + global_packed.crc + (int)hidden_total; }
EXPORT VirtualBase* keep(VirtualBase* object) { return object; }
extern "C" int entry() {
    Derived d; d.total = 1; Node n{};
    return d.add(3, &n) + (int)Counter::make(4) + d.visit(2) + variadic("x", 1);
}
