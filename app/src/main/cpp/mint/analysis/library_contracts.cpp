#include "mint/analysis/library_contracts.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <map>
#include <sstream>
#include <unordered_map>

namespace mint {
namespace {

using Contract = MemoryContract;
using Result = Contract::Result;
using Returns = Contract::Returns;
using Extent = Contract::Extent;
constexpr u8 kNone = Contract::kNoArgument;

// Changes with the meaning of any entry below.
constexpr u32 kRevision = 2;
// Newest glibc release whose symbol versions were reviewed.
constexpr unsigned kReviewedGlibc = 42;

// ---- Building blocks. Positions count integer and pointer arguments from zero. ----

Contract reads(u8 arguments, Result result = Result::kScalar) {
    Contract c;
    c.arguments = arguments;
    c.result = result;
    c.returns = Returns::kWord;
    return c;
}
Contract nothing(Contract c) { c.returns = Returns::kNothing; return c; }
Contract eightBytes(Contract c) { c.returns = Returns::kEightBytes; return c; }  // `long long`.
Contract inside(Contract c, u8 argument) { c.result = Result::kInsideArgument; c.resultArgument = argument; return c; }
Contract returns(Contract c, u8 argument) { c.result = Result::kArgument; c.resultArgument = argument; c.returns = Returns::kWord; return c; }
Contract writes(Contract c, u8 argument, Extent extent = Extent::kObject, u8 length = kNone) {
    c.writes.push_back({argument, extent, 0, length});
    return c;
}
Contract writesBytes(Contract c, u8 argument, u32 bytes) { c.writes.push_back({argument, Extent::kFixed, bytes, kNone}); return c; }
Contract copies(Contract c, u8 from, u8 to) { c.copiesFrom = from; c.copiesTo = to; return c; }
Contract captures(Contract c, u16 positions) { c.captures = positions; return c; }
Contract mayFail(Contract c) { c.setsErrno = true; return c; }
// Streams, locks and system calls: also state the library keeps, and what other threads did meanwhile.
Contract library(Contract c) { c.library = c.setsErrno = true; return c; }
Contract variadic(Contract c) { c.variadic = true; return c; }
Contract fresh(u8 arguments, u8 size, u8 count = kNone) {
    Contract c = mayFail(reads(arguments, Result::kFresh));
    c.sizeArgument = size;
    c.countArgument = count;
    return c;
}
Contract stops(Contract c) { c.noReturn = true; return nothing(c); }
// Floating-point functions look at no memory of the caller.
Contract mathematics(u8 arguments, u8 bytes) {
    Contract c = mayFail(reads(0));
    c.floating = arguments;
    c.floatingBytes = bytes;
    c.returns = bytes == 4 ? Returns::kFloat : Returns::kDouble;
    return c;
}
// memcpy and the like: `length` bytes from the object of `from` to `to`, which is also the result.
Contract copy(u8 arguments, u8 to, u8 from, u8 length) {
    return returns(copies(writes(reads(arguments), to, Extent::kArgument, length), from, to), to);
}
// strcpy and the like: upward from `to`, as far as the text goes.
Contract copyText(u8 arguments, u8 to, u8 from) { return returns(copies(writes(reads(arguments), to, Extent::kUpward), from, to), to); }
Contract fill(u8 arguments, u8 to, u8 length) { return nothing(writes(reads(arguments, Result::kUnknown), to, Extent::kArgument, length)); }

// ---- Tables ----

enum Provider : u32 {
    kBionic = 1u << 0, kBionicMath = 1u << 1, kBionicLog = 1u << 2,
    kGlibc = 1u << 3, kGlibcMath = 1u << 4,
    kDarwin = 1u << 5,
    kVcRuntime = 1u << 6, kUcrt = 1u << 7,
    kGnuCxx = 1u << 8, kLlvmCxx = 1u << 9, kDarwinCxx = 1u << 10,
};
constexpr u32 kUnix = kBionic | kGlibc | kDarwin;
constexpr u32 kEveryC = kUnix | kUcrt;
constexpr u32 kCompilerC = kUnix | kVcRuntime;  // Windows keeps these next to the compiler's helpers.
constexpr u32 kMath = kBionicMath | kGlibcMath | kDarwin | kUcrt;
constexpr u32 kCxx = kGnuCxx | kLlvmCxx | kDarwinCxx;

struct Row {
    u32 providers;
    const char* symbols;
    Contract contract;
};

std::vector<Row> buildRows(u8 pointer) {
    const char* size = pointer == 8 ? "m" : "j";
    const auto withSize = [&](const char* pattern) {
        std::string text;
        for (const char* p = pattern; *p; ++p) text += *p == '#' ? std::string(size) : std::string(1, *p);
        return text;
    };
    // The names built here have to outlive the rows, which is the life of the process.
    static std::array<std::vector<std::string>, 2> storage;
    auto& names = storage[pointer == 8];
    names.clear();
    for (const char* pattern : {
             "_Znw# _Zna#", "_Znw#RKSt9nothrow_t _Zna#RKSt9nothrow_t _Znw#St11align_val_t _Zna#St11align_val_t",
             "_Znw#St11align_val_tRKSt9nothrow_t _Zna#St11align_val_tRKSt9nothrow_t",
             "_ZdlPv# _ZdaPv# _ZdlPvRKSt9nothrow_t _ZdaPvRKSt9nothrow_t _ZdlPvSt11align_val_t _ZdaPvSt11align_val_t",
             "_ZdlPv#St11align_val_t _ZdaPv#St11align_val_t _ZdlPvSt11align_val_tRKSt9nothrow_t _ZdaPvSt11align_val_tRKSt9nothrow_t"})
        names.push_back(withSize(pattern));

    // strtol and the like put a pointer into argument 0 where argument 1 points.
    const auto parses = [&](u8 arguments, Returns result) {
        Contract c = mayFail(writesBytes(reads(arguments), 1, pointer));
        c.stores = 1;
        c.returns = result;
        return c;
    };
    // posix_memalign puts the address of the new object there.
    Contract allocatesInto = mayFail(writesBytes(reads(3), 0, pointer));
    allocatesInto.storesNew = true;
    const auto releases = [](u8 arguments) { return nothing(mayFail(writes(reads(arguments, Result::kUnknown), 0))); };

    return {
        // Text and bytes, read only.
        {kEveryC, "strlen", reads(1)},
        {kEveryC, "strcmp strspn strcspn strnlen", reads(2)},
        {kEveryC, "strncmp", reads(3)},
        {kCompilerC, "memcmp", reads(3)},
        {kGlibc | kDarwin, "bcmp", reads(3)},
        {kUnix, "strcasecmp", reads(2)},
        {kUnix, "strncasecmp", reads(3)},
        {kUcrt, "_stricmp", mayFail(reads(2))},
        {kUcrt, "_strnicmp", mayFail(reads(3))},
        {kUnix, "wcslen", reads(1)},
        {kUnix, "wcscmp", reads(2)},
        {kUnix, "wcsncmp wmemcmp", reads(3)},
        {kBionic, "__strlen_chk", reads(2)},
        {kEveryC, "isalnum isalpha isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit tolower toupper abs labs", reads(1)},
        {kEveryC, "atoi atol", mayFail(reads(1))},
        {kEveryC, "atoll", eightBytes(mayFail(reads(1)))},
        {kBionic | kGlibc, "malloc_usable_size", reads(1)},
        {kDarwin, "malloc_size", reads(1)},
        // The result points into the text.
        {kCompilerC, "strchr strrchr strstr", inside(reads(2), 0)},
        {kEveryC, "strpbrk", inside(reads(2), 0)},
        {kCompilerC, "memchr", inside(reads(3), 0)},
        {kUnix, "wcschr wcsrchr wcsstr strcasestr", inside(reads(2), 0)},
        {kUnix, "wmemchr", inside(reads(3), 0)},
        {kUnix, "memmem", inside(reads(4), 0)},
        {kBionic | kGlibc, "memrchr", inside(reads(3), 0)},
        {kBionic | kGlibc, "strchrnul", inside(reads(2), 0)},
        {kGlibc, "rawmemchr", inside(reads(2), 0)},
        {kBionic, "__strchr_chk __strrchr_chk", inside(reads(3), 0)},
        {kBionic, "__memchr_chk __memrchr_chk", inside(reads(4), 0)},
        // Copies and fills.
        {kCompilerC, "memcpy memmove", copy(3, 0, 1, 2)},
        {kUnix, "__memcpy_chk __memmove_chk", copy(4, 0, 1, 2)},
        {kBionic | kGlibc, "mempcpy", inside(copy(3, 0, 1, 2), 0)},
        {kBionic | kGlibc, "__mempcpy_chk", inside(copy(4, 0, 1, 2), 0)},
        {kCompilerC, "memset", returns(fill(3, 0, 2), 0)},
        {kUnix, "__memset_chk", returns(fill(4, 0, 2), 0)},
        {kGlibc | kDarwin, "bcopy", copies(fill(3, 1, 2), 0, 1)},
        {kGlibc | kDarwin, "bzero", fill(2, 0, 1)},
        {kGlibc, "explicit_bzero", fill(2, 0, 1)},
        {kEveryC, "strcpy strcat", copyText(2, 0, 1)},
        {kEveryC, "strncpy", copy(3, 0, 1, 2)},
        {kEveryC, "strncat", copyText(3, 0, 1)},
        {kUnix, "__strcpy_chk __strcat_chk", copyText(3, 0, 1)},
        {kUnix, "__strncpy_chk", copy(4, 0, 1, 2)},
        {kUnix, "__strncat_chk", copyText(4, 0, 1)},
        {kBionic, "__strncpy_chk2", copy(5, 0, 1, 2)},
        {kUnix, "stpcpy", inside(copyText(2, 0, 1), 0)},
        {kUnix, "stpncpy", inside(copy(3, 0, 1, 2), 0)},
        {kUnix, "__stpcpy_chk", inside(copyText(3, 0, 1), 0)},
        {kUnix, "__stpncpy_chk", inside(copy(4, 0, 1, 2), 0)},
        {kBionic, "__stpncpy_chk2", inside(copy(5, 0, 1, 2), 0)},
        {kUnix, "strlcpy strlcat", copies(writes(reads(3), 0, Extent::kArgument, 2), 1, 0)},
        {kUnix, "__strlcpy_chk __strlcat_chk", copies(writes(reads(4), 0, Extent::kArgument, 2), 1, 0)},
        {kUnix, "wcscpy wcscat", copyText(2, 0, 1)},
        {kUnix, "wcsncpy wcsncat wmemcpy wmemmove", copyText(3, 0, 1)},  // Lengths in characters.
        {kUnix, "wmemset", returns(writes(reads(3), 0, Extent::kUpward), 0)},
        // Run-time ABI of 32-bit Arm. memset takes the length before the value.
        {kBionic, "__aeabi_memcpy __aeabi_memcpy4 __aeabi_memcpy8 __aeabi_memmove __aeabi_memmove4 __aeabi_memmove8", copies(fill(3, 0, 2), 1, 0)},
        {kBionic, "__aeabi_memset __aeabi_memset4 __aeabi_memset8", fill(3, 0, 1)},
        {kBionic, "__aeabi_memclr __aeabi_memclr4 __aeabi_memclr8", fill(2, 0, 1)},
        // Numbers.
        {kEveryC, "strtol strtoul", parses(3, Returns::kWord)},
        {kEveryC, "strtoll strtoull", parses(3, Returns::kEightBytes)},
        {kEveryC, "strtod", parses(2, Returns::kDouble)},
        {kEveryC, "strtof", parses(2, Returns::kFloat)},
        {kEveryC, "strtold", parses(2, Returns::kUnknown)},  // Every target has another long double.
        {kGlibc, "__isoc23_strtol __isoc23_strtoul", parses(3, Returns::kWord)},
        {kGlibc, "__isoc23_strtoll __isoc23_strtoull", parses(3, Returns::kEightBytes)},
        // Allocation. Text holds no pointers, so a copy of it is as empty as any other new object.
        {kEveryC, "malloc", fresh(1, 0)},
        {kEveryC, "calloc", fresh(2, 0, 1)},
        {kBionic | kGlibc, "memalign", fresh(2, 1)},
        {kUnix, "aligned_alloc", fresh(2, 1)},
        {kUcrt, "_aligned_malloc", fresh(2, 0)},
        {kUnix, "posix_memalign", allocatesInto},
        {kUnix, "strdup", fresh(1, kNone)},
        {kUnix, "strndup", fresh(2, kNone)},
        {kUcrt, "_strdup", fresh(1, kNone)},
        {kEveryC, "realloc", captures(mayFail(writes(reads(2, Result::kUnknown), 0)), 1)},
        {kBionic | kGlibc, "reallocarray", captures(mayFail(writes(reads(3, Result::kUnknown), 0)), 1)},
        {kEveryC, "free", releases(1)},
        {kUcrt, "_aligned_free", releases(1)},
        // The error number and process state.
        {kBionic, "__errno", reads(0, Result::kErrno)},
        {kGlibc, "__errno_location", reads(0, Result::kErrno)},
        {kDarwin, "__error", reads(0, Result::kErrno)},
        {kUcrt, "_errno", reads(0, Result::kErrno)},
        {kEveryC, "getenv", reads(1, Result::kUnknown)},
        {kEveryC, "clock", mayFail(reads(0))},
        {kUnix, "time", mayFail(writes(reads(1), 0))},
        {kUnix, "clock_gettime", mayFail(writes(reads(2), 1))},
        {kUnix, "gettimeofday", mayFail(writes(writes(reads(2), 0), 1))},
        {kUnix, "getpid", reads(0)},
        {kUnix, "pthread_self", reads(0, Result::kUnknown)},
        {kUnix, "pthread_getspecific", reads(1, Result::kUnknown)},
        {kUnix, "pthread_setspecific", captures(mayFail(reads(2)), 2)},
        {kUnix, "pthread_mutex_lock pthread_mutex_trylock pthread_mutex_unlock pthread_rwlock_rdlock pthread_rwlock_wrlock pthread_rwlock_unlock pthread_cond_signal pthread_cond_broadcast", library(writes(reads(1), 0))},
        {kUnix, "pthread_cond_wait", library(writes(writes(reads(2), 0), 1))},
        {kUnix, "close", library(reads(1))},
        {kUnix, "read", library(writes(reads(3), 1, Extent::kArgument, 2))},
        {kUnix, "write", library(reads(3))},
        // Streams.
        {kEveryC, "puts putchar", library(reads(1))},
        {kEveryC, "fflush fclose ferror feof fgetc getc ftell", library(reads(1))},
        {kEveryC, "perror clearerr rewind", nothing(library(reads(1)))},
        {kUnix, "fileno", library(reads(1))},
        {kEveryC, "fputs fputc putc ungetc", library(reads(2))},
        {kEveryC, "fseek", library(reads(3))},
        {kEveryC, "fwrite", library(reads(4))},
        {kEveryC, "fread", library(writes(reads(4), 0, Extent::kUpward))},
        {kEveryC, "fgets", library(inside(writes(reads(3), 0, Extent::kArgument, 1), 0))},
        {kEveryC, "fopen", library(reads(2, Result::kUnknown))},
        {kUnix, "printf", variadic(library(reads(1)))},
        {kUnix, "fprintf", variadic(library(reads(2)))},
        {kUnix, "sprintf", variadic(library(writes(reads(2), 0, Extent::kUpward)))},
        {kUnix, "snprintf", variadic(library(writes(reads(3), 0, Extent::kArgument, 1)))},
        {kUnix, "__sprintf_chk", variadic(library(writes(reads(4), 0, Extent::kUpward)))},
        {kUnix, "__snprintf_chk", variadic(library(writes(reads(5), 0, Extent::kArgument, 1)))},
        {kGlibc, "__printf_chk", variadic(library(reads(2)))},
        {kGlibc, "__fprintf_chk", variadic(library(reads(3)))},
        // The argument list is an object of the caller that the call uses up.
        {kUnix, "vprintf", library(writes(reads(2), 1))},
        {kUnix, "vfprintf", library(writes(reads(3), 2))},
        {kUnix, "vsprintf", library(writes(writes(reads(3), 0, Extent::kUpward), 2))},
        {kUnix, "vsnprintf", library(writes(writes(reads(4), 0, Extent::kArgument, 1), 3))},
        {kUnix, "__vsprintf_chk", library(writes(writes(reads(5), 0, Extent::kUpward), 4))},
        {kUnix, "__vsnprintf_chk", library(writes(writes(reads(6), 0, Extent::kArgument, 1), 5))},
        {kGlibc, "__vfprintf_chk", library(writes(reads(4), 3))},
        {kUnix, "sscanf", variadic(mayFail(reads(2)))},
        {kGlibc, "__isoc99_sscanf __isoc23_sscanf", variadic(mayFail(reads(2)))},
        {kUnix, "fscanf", variadic(library(reads(2)))},
        {kBionicLog, "__android_log_print", variadic(library(reads(3)))},
        {kBionicLog, "__android_log_write", library(reads(3))},
        {kBionicLog, "__android_log_vprint", library(writes(reads(4), 3))},
        {kMath, "sin cos tan asin acos atan sinh cosh tanh exp exp2 expm1 log log2 log10 log1p sqrt cbrt "
                "floor ceil trunc round rint nearbyint fabs", mathematics(1, 8)},
        {kMath, "atan2 pow hypot fmod remainder fmin fmax copysign", mathematics(2, 8)},
        {kMath, "sinf cosf tanf asinf acosf atanf sinhf coshf tanhf expf exp2f expm1f logf log2f log10f log1pf sqrtf cbrtf "
                "floorf ceilf truncf roundf rintf nearbyintf fabsf", mathematics(1, 4)},
        {kMath, "atan2f powf hypotf fmodf remainderf fminf fmaxf copysignf", mathematics(2, 4)},
        // C++ runtime. A replaced new-handler that changes program memory is not modelled.
        {kCxx, names[0].c_str(), fresh(1, 0)},
        {kCxx, names[1].c_str(), fresh(2, 0)},
        {kCxx, names[2].c_str(), fresh(3, 0)},
        {kCxx, "_ZdlPv _ZdaPv", releases(1)},
        {kCxx, names[3].c_str(), releases(2)},
        {kCxx, names[4].c_str(), releases(3)},
        {kUnix, "__cxa_atexit", captures(mayFail(reads(3)), 7)},
        {kBionic | kGlibc, "__cxa_thread_atexit_impl", captures(mayFail(reads(3)), 7)},
        {kGnuCxx | kLlvmCxx, "__cxa_thread_atexit", captures(mayFail(reads(3)), 7)},
        {kDarwin, "_tlv_atexit", nothing(captures(mayFail(reads(2)), 3))},
        {kCxx, "__cxa_allocate_exception", fresh(1, 0)},
        {kCxx, "__cxa_free_exception", releases(1)},
        {kCxx, "__cxa_throw", stops(captures(mayFail(reads(3)), 7))},
        {kCxx, "__cxa_rethrow __cxa_pure_virtual __cxa_deleted_virtual __cxa_bad_cast __cxa_bad_typeid __cxa_throw_bad_array_new_length _ZSt9terminatev", stops(mayFail(reads(0)))},
        {kCxx, "__cxa_begin_catch", captures(mayFail(reads(1, Result::kUnknown)), 1)},
        {kCxx, "__cxa_get_exception_ptr", reads(1, Result::kUnknown)},
        // Destroys the exception, which can run code of the program.
        {kCxx, "__cxa_end_catch", nothing(library(reads(0)))},
        // Waits for the thread that initializes the object, and sees what it wrote.
        {kCxx, "__cxa_guard_acquire", library(writes(reads(1), 0))},
        {kCxx, "__cxa_guard_release __cxa_guard_abort", nothing(library(writes(reads(1), 0)))},
        {kCxx, "__dynamic_cast", inside(reads(4), 0)},
    };
}

struct Library {
    Provider provider;
    const char* set;
    const char* name;     // As recorded, except that PE names compare without case.
    const char* version;  // Exact, or a prefix when it ends in '*'. Empty: the format or the library has none.
};
constexpr Library kLibraries[] = {
    {kBionic, "bionic.libc", "libc.so", "LIBC"},
    {kBionicMath, "bionic.libm", "libm.so", "LIBC"},
    {kBionicLog, "bionic.liblog", "liblog.so", ""},
    {kGlibc, "glibc.libc", "libc.so.6", "GLIBC_2.*"},
    {kGlibc, "glibc.libc", "libpthread.so.0", "GLIBC_2.*"},
    {kGlibcMath, "glibc.libm", "libm.so.6", "GLIBC_2.*"},
    {kDarwin, "darwin.libSystem.B", "/usr/lib/libSystem.B.dylib", ""},
    {kVcRuntime, "windows.vcruntime140", "vcruntime140.dll", ""},
    {kUcrt, "windows.ucrt", "ucrtbase.dll", ""},
    {kUcrt, "windows.ucrt", "api-ms-win-crt-string-l1-1-0.dll", ""},
    {kUcrt, "windows.ucrt", "api-ms-win-crt-heap-l1-1-0.dll", ""},
    {kUcrt, "windows.ucrt", "api-ms-win-crt-runtime-l1-1-0.dll", ""},
    {kUcrt, "windows.ucrt", "api-ms-win-crt-stdio-l1-1-0.dll", ""},
    {kUcrt, "windows.ucrt", "api-ms-win-crt-convert-l1-1-0.dll", ""},
    {kUcrt, "windows.ucrt", "api-ms-win-crt-math-l1-1-0.dll", ""},
    {kUcrt, "windows.ucrt", "api-ms-win-crt-time-l1-1-0.dll", ""},
    {kUcrt, "windows.ucrt", "api-ms-win-crt-environment-l1-1-0.dll", ""},
    {kGnuCxx, "gnu.libstdc++", "libstdc++.so.6", "GLIBCXX_3.4*"},
    {kGnuCxx, "gnu.libstdc++", "libstdc++.so.6", "CXXABI_1.3*"},
    {kLlvmCxx, "llvm.libc++", "libc++_shared.so", ""},
    {kLlvmCxx, "llvm.libc++", "libc++.so", ""},
    {kLlvmCxx, "llvm.libc++", "libc++.so.1", ""},
    {kLlvmCxx, "llvm.libc++", "libc++abi.so.1", ""},
    {kDarwinCxx, "darwin.libc++", "/usr/lib/libc++.1.dylib", ""},
    {kDarwinCxx, "darwin.libc++", "/usr/lib/libc++abi.dylib", ""},
};

// Added to bionic after API 23, when versions other than LIBC began.
constexpr struct { const char* symbols; const char* version; } kLaterBionic[] = {
    {"strchrnul", "LIBC_N"},
    {"__aeabi_memcpy __aeabi_memcpy4 __aeabi_memcpy8 __aeabi_memmove __aeabi_memmove4 __aeabi_memmove8 "
     "__aeabi_memset __aeabi_memset4 __aeabi_memset8 __aeabi_memclr __aeabi_memclr4 __aeabi_memclr8", "LIBC_N"},
    {"aligned_alloc", "LIBC_P"},
    {"reallocarray", "LIBC_Q"},
    {"__mempcpy_chk", "LIBC_R"},
};

// Checked against the stub libraries of NDK r28 and the exports of glibc.
constexpr const char* kWithoutRuntimeExports[] = {
    "libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so", "libandroid.so", "libEGL.so", "libGLESv1_CM.so", "libGLESv2.so",
    "libGLESv3.so", "libOpenSLES.so", "libOpenMAXAL.so", "libaaudio.so", "libamidi.so", "libbinder_ndk.so", "libcamera2ndk.so",
    "libjnigraphics.so", "libmediandk.so", "libnativewindow.so", "libneuralnetworks.so", "libsync.so", "libvulkan.so",
    "libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1", "libgcc_s.so.1", "libz.so.1",
};

std::vector<std::string> split(const char* text) {
    std::istringstream stream(text);
    std::vector<std::string> words;
    for (std::string word; stream >> word;) words.push_back(word);
    return words;
}

const std::unordered_map<std::string, std::vector<const Row*>>& table(u8 pointer) {
    struct Table {
        std::vector<Row> rows;
        std::unordered_map<std::string, std::vector<const Row*>> symbols;
        explicit Table(u8 width) : rows(buildRows(width)) {
            for (const Row& row : rows)
                for (const std::string& symbol : split(row.symbols)) symbols[symbol].push_back(&row);
        }
    };
    static const Table wide(8), narrow(4);
    return (pointer == 8 ? wide : narrow).symbols;
}

std::string bionicVersion(const std::string& symbol) {
    static const auto later = [] {
        std::map<std::string, std::string> result;
        for (const auto& group : kLaterBionic)
            for (const std::string& name : split(group.symbols)) result[name] = group.version;
        return result;
    }();
    const auto found = later.find(symbol);
    return found == later.end() ? "LIBC" : found->second;
}

bool reviewedVersion(const Library& library, const std::string& symbol, const std::string& version) {
    if (library.provider == kBionic) return version == bionicVersion(symbol);
    const std::string expected = library.version;
    if (expected.empty() || expected.back() != '*') return version == expected;
    const std::string prefix = expected.substr(0, expected.size() - 1);
    if (version.compare(0, prefix.size(), prefix) != 0) return false;
    const std::string rest = version.substr(prefix.size());
    if (library.provider != kGlibc && library.provider != kGlibcMath)
        return std::all_of(rest.begin(), rest.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) || c == '.'; });
    // GLIBC_2.<minor>[.<patch>]: a release after the last review may change a function.
    size_t digits = 0;
    unsigned minor = 0;
    while (digits < rest.size() && digits < 4 && std::isdigit(static_cast<unsigned char>(rest[digits]))) minor = minor * 10 + static_cast<unsigned>(rest[digits++] - '0');
    if (digits == 0 || minor > kReviewedGlibc) return false;
    return digits == rest.size() || (rest[digits] == '.' && digits + 1 < rest.size() &&
        std::all_of(rest.begin() + static_cast<std::ptrdiff_t>(digits) + 1, rest.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); }));
}

std::string lower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}

// The library an ELF import without a version comes from: the first needed one that exports
// the name. Every library in front of it has to be known not to, and a library that gives
// its symbols versions is not behind such an import.
const Library* providerWithoutVersion(const ElfImage& image, u32 providers) {
    for (const std::string& needed : image.neededLibraries()) {
        const auto named = [&](const Library& library) { return needed == library.name; };
        const auto exports = [&](const Library& library) { return named(library) && (library.provider & providers) != 0; };
        const auto found = std::find_if(std::begin(kLibraries), std::end(kLibraries), exports);
        if (found != std::end(kLibraries)) return found->version[0] == 0 ? &*found : nullptr;
        if (std::none_of(std::begin(kLibraries), std::end(kLibraries), named) &&
            std::none_of(std::begin(kWithoutRuntimeExports), std::end(kWithoutRuntimeExports), [&](const char* name) { return needed == name; })) return nullptr;
    }
    return nullptr;
}

// The rule compilers use to recognize such a function, plus the Windows spellings.
bool canReturnTwice(const std::string& symbol) {
    std::string name = symbol;
    if (name.compare(0, 3, "__x") == 0) name.erase(0, 3);
    else while (!name.empty() && name[0] == '_') name.erase(0, 1);
    for (const char* known : {"setjmp", "sigsetjmp", "savectx", "vfork", "getcontext", "setjmp3", "setjmpex", "intrinsic_setjmp", "intrinsic_setjmpex"})
        if (name == known) return true;
    return false;
}

}  // namespace

std::shared_ptr<const MemoryContract> libraryContract(const ElfImage& image, const ImportBinding& binding) {
    const std::string symbol = image.sourceName(binding.name);
    if (symbol.empty()) return nullptr;
    if (canReturnTwice(symbol)) {
        auto twice = std::make_shared<MemoryContract>();
        twice->set = "returns-twice";
        twice->revision = kRevision;
        twice->symbol = symbol;
        twice->returnsTwice = true;
        return twice;
    }
    const u8 pointer = image.pointerSize() == 4 ? 4 : 8;
    const auto entry = table(pointer).find(symbol);
    if (entry == table(pointer).end()) return nullptr;
    const bool elf = image.format() == ImageFormat::kElf64 || image.format() == ImageFormat::kElf32;
    const bool pe = image.format() == ImageFormat::kPe64;
    for (const Row* row : entry->second) {
        const Library* provider = nullptr;
        if (binding.library.empty()) {
            if (elf && binding.version.empty()) provider = providerWithoutVersion(image, row->providers);
        } else {
            for (const Library& library : kLibraries) {
                if ((library.provider & row->providers) == 0 || (pe ? lower(binding.library) : binding.library) != library.name) continue;
                if (reviewedVersion(library, symbol, binding.version)) { provider = &library; break; }
            }
        }
        if (provider == nullptr) continue;
        // 32-bit x86 passes these in the area the callee may overwrite.
        if (row->contract.floating != 0 && image.arch() == Arch::kX86_32) continue;
        auto result = std::make_shared<MemoryContract>(row->contract);
        result->set = provider->set;
        result->revision = kRevision;
        result->symbol = symbol;
        result->version = binding.version;
        return result;
    }
    return nullptr;
}

MemoryContractResolver libraryContracts(const ElfImage& image) {
    // One object per import: the analysis tells contracts apart by identity.
    auto known = std::make_shared<std::map<std::pair<Address, bool>, std::shared_ptr<const MemoryContract>>>();
    return [&image, known](Address address, bool slot) -> std::shared_ptr<const MemoryContract> {
        const auto [entry, added] = known->emplace(std::make_pair(address, slot), nullptr);
        if (!added) return entry->second;
        ImportBinding binding;
        if (slot ? image.importBehind(address, &binding) : image.importedCallee(address, &binding)) {
            entry->second = libraryContract(image, binding);
        } else if (!slot) {
            // Without a proven identity only a statement that widens is allowed.
            const auto stub = image.pltStubs().find(address);
            if (stub != image.pltStubs().end() && canReturnTwice(image.sourceName(stub->second))) {
                ImportBinding named;
                named.name = stub->second;
                entry->second = libraryContract(image, named);
            }
        }
        return entry->second;
    };
}

std::vector<LibraryContractRow> libraryContractRows() {
    std::vector<LibraryContractRow> rows;
    for (const Library& library : kLibraries)
        for (const auto& [symbol, entries] : table(8))
            for (const Row* row : entries)
                if ((row->providers & library.provider) != 0)
                    rows.push_back({library.set, library.name, library.provider == kBionic ? bionicVersion(symbol) : library.version, symbol, row->contract.returns});
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
        return std::tie(a.set, a.library, a.version, a.symbol) < std::tie(b.set, b.library, b.version, b.symbol);
    });
    return rows;
}

std::vector<std::string> librariesWithoutRuntimeExports() {
    return {std::begin(kWithoutRuntimeExports), std::end(kWithoutRuntimeExports)};
}

bool FormatArguments::operator==(const FormatArguments& other) const {
    return texts == other.texts && std::equal(parameters.begin(), parameters.end(), other.parameters.begin(), other.parameters.end(),
                                              [](const UserParameter& a, const UserParameter& b) { return a.type == b.type; });
}

bool scansText(const std::string& function) { return function.find("scanf") != std::string::npos; }

std::optional<FormatArguments> formatArguments(const std::string& text, u8 word, bool windows, bool scans) {
    if (text.size() < 2 || text[0] != '"' || text.back() != '"') return std::nullopt;
    FormatArguments found;
    const auto add = [&](const char* type) { found.parameters.push_back({type, {}, false, true}); };
    const char* const address = word == 4 ? "uint32_t" : "uint64_t";
    const size_t end = text.size() - 1;
    const auto one = [&](size_t at, const char* of) { return at < end && std::strchr(of, text[at]) != nullptr; };
    for (size_t at = 1; at < end; ++at) {
        if (text[at] != '%' || one(++at, "%")) continue;
        const char* integer = "uint32_t";
        bool precise = false, skipped = false;
        for (; one(at, "-+ #'0123456789.*"); ++at) {
            if (text[at] != '*') continue;
            if (scans) skipped = true; else add("uint32_t");
        }
        if (one(at, "$")) return std::nullopt;  // The conversions choose their arguments themselves.
        if (text.compare(at, 3, "I64") == 0) { integer = "uint64_t"; at += 3; }
        else if (text.compare(at, 3, "I32") == 0) at += 3;
        for (; one(at, "hljztLq"); ++at) {
            if (one(at, "jqL") || (one(at, "l") && at > 1 && text[at - 1] == 'l')) integer = "uint64_t";
            else if (one(at, "zt") || (one(at, "l") && !windows)) integer = address;
            precise |= text[at] == 'L';
        }
        if (scans && one(at, "[")) {
            at += one(at + 1, "^") ? 2 : 1;  // A bracket right behind it belongs to the set.
            for (++at; at < end && text[at] != ']'; ++at) {}
            if (at >= end) return std::nullopt;
        } else if (one(at, "aAeEfFgG")) {
            if (!scans && precise) return std::nullopt;
            integer = "double";
        } else if (one(at, "cC")) integer = "uint32_t";
        else if (one(at, "sSpn")) {
            integer = address;
            if (!scans && text[at] == 's' && text[at - 1] != 'l') found.texts.push_back(found.parameters.size());
        }
        else if (!scans && one(at, "m")) continue;  // The text of the last error.
        else if (!one(at, "bBdiouxX")) return std::nullopt;
        if (!skipped) add(scans ? address : integer);
    }
    return found;
}

}  // namespace mint
