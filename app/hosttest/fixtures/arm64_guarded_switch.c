// Freestanding Clang jump tables: byte and halfword entries, a biased index,
// a table inside a loop and a table reached from another table's case.
extern void sink(int);
#define EXPORT __attribute__((visibility("default"), noinline))

EXPORT int dense(unsigned x) {
    switch (x) {
        case 0: sink(3); return 11;   case 1: sink(9); return 7;    case 2: sink(100); return 100;
        case 3: sink(1); sink(2); return 5;                         case 4: sink(77); return 6;
        case 5: sink(42); return 42;  case 6: sink(6); return 8;    case 7: sink(61); return 81;
        case 8: sink(62); return 82;  case 9: sink(63); return 83;  case 10: sink(64); return 84;
        case 11: sink(3); return 11;  case 12: sink(66); return 86; default: return -1;
    }
}
EXPORT int offset(int x) {
    int r = 0;
    switch (x) {
        case 65: sink(3); sink(3); r = 5; break;  case 66: sink(10); r = 6; break;  case 67: sink(17); sink(9); r = 9; break;
        case 68: sink(24); r = 14; break;  case 70: sink(31); sink(15); r = 21; break;  case 71: sink(38); r = 30; break;
        case 72: sink(45); sink(21); r = 41; break;  case 73: sink(52); r = 54; break;  case 74: sink(59); sink(27); r = 69; break;
        case 75: sink(66); r = 86; break;  case 76: sink(73); sink(33); r = 105; break;  case 77: sink(80); r = 126; break;
        case 78: sink(87); sink(39); r = 149; break;  case 79: sink(94); r = 174; break;  case 80: sink(101); sink(45); r = 201; break;
        case 81: sink(108); r = 230; break;
        default: sink(0);
    }
    sink(r);
    return r;
}
EXPORT int loop(const unsigned char* p) {
    int a = 0;
    for (;;) switch (*p++) {
        case 0: return a;
        case 1: sink(a + 1); a ^= 2; break;  case 2: sink(a + 6); a ^= 13; break;  case 3: sink(a + 11); a ^= 24; break;
        case 4: sink(a + 16); a ^= 35; break;  case 5: sink(a + 21); a ^= 46; break;  case 6: sink(a + 26); a ^= 57; break;
        case 7: sink(a + 31); a ^= 68; break;  case 8: sink(a + 36); a ^= 79; break;  case 9: sink(a + 41); a ^= 90; break;
        case 10: sink(a + 46); a ^= 101; break;  case 11: sink(a + 51); a ^= 112; break;  case 12: sink(a + 56); a ^= 123; break;
        case 13: sink(a + 61); a ^= 134; break;  case 14: sink(a + 66); a ^= 145; break;  case 15: sink(a + 71); a ^= 156; break;
        default: a = ~a;
    }
}
EXPORT int nested(unsigned x, unsigned y) {
    switch (x) {
        case 0: sink(1); break;  case 1: sink(12); break;  case 2: sink(23); break;
        case 3: sink(34); break;  case 4: sink(45); break;  case 5: sink(56); break;
        case 6: sink(67); break;  case 7: sink(78); break;  case 8: sink(89); break;
        case 9: sink(100); break;  case 10: sink(111); break;  case 11: sink(122); break;
        case 12: sink(133); break;  case 13: sink(144); break;  case 14: sink(155); break;
        case 15:
            switch (y) {
                case 0: sink(201); sink(1); break;  case 1: sink(212); sink(2); break;  case 2: sink(223); sink(3); break;
                case 3: sink(234); sink(4); break;  case 4: sink(245); sink(5); break;  case 5: sink(256); sink(6); break;
                case 6: sink(267); sink(7); break;  case 7: sink(278); sink(8); break;  case 8: sink(289); sink(9); break;
                case 9: sink(300); sink(10); break;  case 10: sink(311); sink(11); break;  case 11: sink(322); sink(12); break;
                case 12: sink(333); sink(13); break;  case 13: sink(344); sink(14); break;  case 14: sink(355); sink(15); break;
                case 15: sink(366); sink(16); break;
                default: sink(500); sink(17);
            }
            break;
        default: return -1;
    }
    return 0;
}
