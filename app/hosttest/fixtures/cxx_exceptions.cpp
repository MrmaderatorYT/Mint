// Freestanding linked ELF fixture: no platform headers or C++ runtime needed.
// Undefined __cxa_* / personality/typeinfo imports are intentionally retained.
extern "C" void exception_fixture_sink(int);
struct FixtureError { int code; };
struct Cleanup {
    int value;
    __attribute__((noinline)) ~Cleanup() { exception_fixture_sink(value); }
};
__attribute__((noinline, visibility("hidden"))) static void throw_error(int value) {
    if (value == 1) throw FixtureError{value};
    if (value == 2) throw value;
}
extern "C" __attribute__((noinline, visibility("default"))) int exception_fixture(int value) {
    Cleanup cleanup{value};
    try { throw_error(value); return 3; }
    catch (const FixtureError& error) { return error.code + 4; }
    catch (int error) { return error + 5; }
    catch (...) { return 6; }
}

// `noexcept` with `-funwind-tables`: the function gets an EH frame but no LSDA.
// It calls sequentially and must gain no exception edge, while still not being
// reported as "cannot throw".
extern "C" __attribute__((noinline, visibility("default"))) int
exception_fixture_noexcept(int value) noexcept {
    exception_fixture_sink(value);
    return value * 2;
}

// The jump table is reachable only through the landing pad (BLK-07): the walk that decodes handlers has to
// follow its cases, otherwise the saved analysis disagrees with the function it describes.
extern "C" __attribute__((noinline, visibility("default"))) int exception_fixture_switch(int value) {
    try { throw_error(value); return 3; }
    catch (int error) {
        switch (error) {
            case 0: exception_fixture_sink(value + 1); return 90;   case 1: return value * 3;
            case 2: exception_fixture_sink(value ^ 9); exception_fixture_sink(31); return 64;
            case 3: return value / 5;   case 4: exception_fixture_sink(value * 7); return value - 38;
            case 5: exception_fixture_sink(61); break;   case 6: return value | 26;   case 7: return 41 - value;
            // AArch64 compilers build a table only from thirteen cases on.
            case 8: exception_fixture_sink(value - 3); return value + 12;   case 9: return value % 7;   case 10: return value << 3;
            case 11: exception_fixture_sink(79); return ~value;   case 12: return value * value;   case 13: return value & 21;
        }
        return 1;
    }
}
