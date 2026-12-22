// Virtual tables of every shape the Itanium ABI builds: secondary bases, virtual bases, thunks (DBGDATA-04).
struct Top { virtual ~Top(); virtual int top(); virtual Top* clone(); long t; };
struct Left : virtual Top { int top() override; virtual int left(); long l; };
struct Right : virtual Top { virtual int right(); Right* clone() override; long r; };
struct Diamond : Left, Right { int right() override; int top() override; Diamond* clone() override; virtual int own(); long d; };
struct Other { virtual int other(); virtual int pure() = 0; long o; };
struct Plain { virtual int plain(); long p; };
struct Multiple : Plain, Other { int other() override; int pure() override; long m; };
struct Deep : Multiple, Diamond { int own() override; int pure() override; Deep* clone() override; long z; };
struct Hidden : private Plain, virtual Other { int pure() override; long h; };
Top::~Top() {}
int Top::top() { return 1; }
Top* Top::clone() { return this; }
int Left::top() { return 2; }
int Left::left() { return 3; }
int Right::right() { return 4; }
Right* Right::clone() { return this; }
int Diamond::right() { return 5; }
int Diamond::top() { return 6; }
Diamond* Diamond::clone() { return this; }
int Diamond::own() { return 7; }
int Other::other() { return 8; }
int Plain::plain() { return 9; }
int Multiple::other() { return 10; }
int Multiple::pure() { return 11; }
int Deep::own() { return 12; }
int Deep::pure() { return 13; }
Deep* Deep::clone() { return this; }
int Hidden::pure() { return 14; }
Deep deep;
Hidden hidden;
void operator delete(void*) noexcept {}
void operator delete(void*, decltype(sizeof(0))) noexcept {}
extern "C" int __cxa_atexit(void*, void*, void*) { return 0; }
extern "C" int __aeabi_atexit(void*, void*, void*) { return 0; }
extern "C" void __cxa_pure_virtual() {}
