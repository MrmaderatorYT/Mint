// Compiled evidence for layouts that cross calls (TYPE-04). The tables next to the functions are the truth, and
// the compiler fills in the offsets of its target. mint_compiled_layouts reads them from the image and compares
// them with what the type recovery says about the machine code.
#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#define FUNCTION EXPORT __attribute__((noinline))  // Without a name nothing says which function it is.
#else
#define EXPORT __attribute__((visibility("default")))
#define FUNCTION __attribute__((noinline, visibility("hidden")))
#endif

void *malloc(size_t size);
void outside_show(void *object, uint32_t size);  // Code nothing is known about.

typedef struct Item { struct Item *next; uint32_t value; uint16_t kind; uint8_t flag, level; void *data; uint64_t stamp; } Item;
typedef struct Link { struct Link *before, *after; } Link;
typedef struct List { Item *head, *tail; uint32_t count, limit; } List;
typedef struct Point { float x, y; double weight; uint32_t color; } Point;
typedef struct Shape { uint32_t kind, edges; union { double radius; struct { uint32_t low, high; } sides; } u; Point *center; } Shape;
typedef struct Owner { uint32_t id, state; Item item; Link link; Point where; uint32_t total; } Owner;
typedef struct Tree { struct Tree *left, *right; int32_t weight; uint32_t depth; } Tree;
typedef struct Row { Item items[3]; uint32_t used; } Row;
typedef struct Ops { uint32_t (*run)(Item *item, uint32_t flags); void (*stop)(void); uint32_t flags; } Ops;

// Offset, size, class of the C type, and what a pointer points to.
enum { ID_None, ID_Item, ID_Link, ID_List, ID_Point, ID_Shape, ID_Owner, ID_Tree, ID_Row, ID_Ops };
#define M(type, member) {offsetof(type, member), sizeof(((type *)0)->member), __builtin_classify_type(((type *)0)->member), ID_None}
#define P(type, member, to) {offsetof(type, member), sizeof(((type *)0)->member), __builtin_classify_type(((type *)0)->member), ID_##to}
#define END {0xffff, 0, 0, 0}
#define LAYOUT(type, ...) EXPORT const uint16_t layout__##type[][4] = {{ID_##type, sizeof(type), 0, 0}, __VA_ARGS__, END};
#define ITEM(type, at) P(type, at next, Item), M(type, at value), M(type, at kind), M(type, at flag), M(type, at level), M(type, at data), M(type, at stamp)
#define LINK(type, at) P(type, at before, Link), P(type, at after, Link)
#define POINT(type, at) M(type, at x), M(type, at y), M(type, at weight), M(type, at color)
LAYOUT(Item, ITEM(Item, ))
LAYOUT(Link, LINK(Link, ))
LAYOUT(List, P(List, head, Item), P(List, tail, Item), M(List, count), M(List, limit))
LAYOUT(Point, POINT(Point, ))
LAYOUT(Shape, M(Shape, kind), M(Shape, edges), M(Shape, u.radius), M(Shape, u.sides.low), M(Shape, u.sides.high), P(Shape, center, Point))
LAYOUT(Owner, M(Owner, id), M(Owner, state), ITEM(Owner, item.), LINK(Owner, link.), POINT(Owner, where.), M(Owner, total))
LAYOUT(Tree, P(Tree, left, Tree), P(Tree, right, Tree), M(Tree, weight), M(Tree, depth))
LAYOUT(Row, ITEM(Row, items[0].), ITEM(Row, items[1].), ITEM(Row, items[2].), M(Row, used))
LAYOUT(Ops, M(Ops, run), M(Ops, stop), M(Ops, flags))

// The object behind an argument or a result, and where in it the pointer stands.
#define TAKES(function, n, type, member) EXPORT const uint16_t takes_##n##__##function[2] = {ID_##type, offsetof(type, member)};
#define GIVES(function, type, member) EXPORT const uint16_t gives__##function[2] = {ID_##type, offsetof(type, member)};
// Members that have to be visible behind an argument, or behind what `callee` returns in this function.
#define SHOWS(function, n, ...) EXPORT const uint16_t shows_##n##__##function[][4] = {__VA_ARGS__, END};
#define RESULT(function, callee, ...) EXPORT const uint16_t result__##callee##__##function[][4] = {__VA_ARGS__, END};
// Accesses that contradict each other: no layout, and none that joins both.
#define VARIES(function, n) EXPORT const uint16_t varies_##n##__##function[1] = {1};

// ---- Arguments: what a function does itself, and what it leaves to others ----

FUNCTION uint32_t sum_item(const Item *item) { return item->value * 3 + item->kind; }
TAKES(sum_item, 0, Item, next) SHOWS(sum_item, 0, M(Item, value), M(Item, kind))
FUNCTION uint32_t stamp_item(Item *item, uint32_t now) { item->stamp += now; return sum_item(item) ^ item->flag; }
TAKES(stamp_item, 0, Item, next) SHOWS(stamp_item, 0, M(Item, value), M(Item, kind), M(Item, flag), M(Item, stamp))
FUNCTION uint32_t pass_item(Item *item, uint32_t now) { return stamp_item(item, now + 1) + 1; }
TAKES(pass_item, 0, Item, next) SHOWS(pass_item, 0, M(Item, value), M(Item, kind), M(Item, flag), M(Item, stamp))
FUNCTION uint32_t hand_over(uint32_t now, Item *item) { return stamp_item(item, now); }
TAKES(hand_over, 1, Item, next) SHOWS(hand_over, 1, M(Item, value), M(Item, kind), M(Item, flag), M(Item, stamp))
FUNCTION void join_items(Item *a, Item *b) { a->next = b; b->level = (uint8_t)(a->level + 1); }
TAKES(join_items, 0, Item, next) TAKES(join_items, 1, Item, next) SHOWS(join_items, 0, M(Item, next), M(Item, level))
FUNCTION uint32_t swap_join(Item *a, Item *b) { join_items(b, a); return a->value - b->value; }
TAKES(swap_join, 0, Item, next) TAKES(swap_join, 1, Item, next)
SHOWS(swap_join, 0, M(Item, level), M(Item, value)) SHOWS(swap_join, 1, M(Item, next), M(Item, level), M(Item, value))
FUNCTION uint32_t shown_item(Item *item) { outside_show(item, sizeof *item); return item->value + item->kind; }
TAKES(shown_item, 0, Item, next) SHOWS(shown_item, 0, M(Item, value), M(Item, kind))
// The own frame is no object of the callee's callers.
FUNCTION uint32_t local_item(uint32_t seed) { Item item; item.value = seed; item.kind = (uint16_t)(seed >> 2); outside_show(&item, sizeof item); return sum_item(&item); }

// ---- Callers: only what all of them show ----

FUNCTION void mark_item(Item *item) { item->level = 7; item->flag ^= 1; }
TAKES(mark_item, 0, Item, next) SHOWS(mark_item, 0, M(Item, level), M(Item, flag), M(Item, value), M(Item, kind))
FUNCTION uint32_t mark_first(Item *item) { item->value += 1; mark_item(item); return item->kind; }
TAKES(mark_first, 0, Item, next) SHOWS(mark_first, 0, M(Item, level), M(Item, flag), M(Item, value), M(Item, kind))
FUNCTION uint32_t mark_other(Item *item, uint32_t by) { item->value ^= by; item->stamp = by; mark_item(item); return item->kind + by; }
TAKES(mark_other, 0, Item, next) SHOWS(mark_other, 0, M(Item, level), M(Item, flag), M(Item, value), M(Item, kind), M(Item, stamp))

// ---- Results ----

FUNCTION Item *make_item(uint32_t value, Item *next) {
    Item *item = malloc(sizeof *item);
    if (item == 0) return 0;
    item->next = next; item->value = value; item->kind = (uint16_t)(value >> 3); item->flag = value & 1; item->level = (uint8_t)(value >> 7); item->data = item; item->stamp = value * 5ull;
    return item;
}
TAKES(make_item, 1, Item, next) GIVES(make_item, Item, next)
FUNCTION uint32_t grow(List *list, uint32_t value) {
    Item *item = make_item(value, list->head);
    if (item == 0) return 0;
    list->head = item; list->count++;
    return item->value;
}
TAKES(grow, 0, List, head) SHOWS(grow, 0, M(List, head), M(List, count)) RESULT(grow, make_item, M(Item, next), M(Item, value), M(Item, kind), M(Item, flag), M(Item, level))
FUNCTION Item *first(const List *list) { Item *item = list->head; item->flag |= 2; item->kind++; return item; }
TAKES(first, 0, List, head) GIVES(first, Item, next)
FUNCTION uint32_t first_value(const List *list) { return first(list)->value + list->limit; }
TAKES(first_value, 0, List, head) SHOWS(first_value, 0, M(List, head), M(List, limit)) RESULT(first_value, first, M(Item, value), M(Item, flag), M(Item, kind))
FUNCTION Item *first_again(const List *list) { return first(list); }
TAKES(first_again, 0, List, head) GIVES(first_again, Item, next)
FUNCTION uint32_t first_level(const List *list) { return first_again(list)->level + list->count; }
TAKES(first_level, 0, List, head) SHOWS(first_level, 0, M(List, head), M(List, count)) RESULT(first_level, first_again, M(Item, level), M(Item, flag), M(Item, kind))

// ---- Pointers into an object ----

FUNCTION uint32_t owner_sum(Owner *owner) { return sum_item(&owner->item) + owner->id; }
TAKES(owner_sum, 0, Owner, id) SHOWS(owner_sum, 0, M(Owner, id), M(Owner, item.value), M(Owner, item.kind))
FUNCTION Item *item_of(Owner *owner) { owner->state++; return &owner->item; }
TAKES(item_of, 0, Owner, id) GIVES(item_of, Owner, item)
FUNCTION uint32_t owner_value(Owner *owner) { Item *item = item_of(owner); return item->value + owner->id; }
TAKES(owner_value, 0, Owner, id) SHOWS(owner_value, 0, M(Owner, id), M(Owner, state), M(Owner, item.value))
FUNCTION Owner *owner_of(Link *link) { Owner *owner = (Owner *)((char *)link - offsetof(Owner, link)); owner->state ^= 0x10004u; return owner; }
TAKES(owner_of, 0, Owner, link) GIVES(owner_of, Owner, id)
FUNCTION uint32_t link_total(Link *link) { Owner *owner = owner_of(link); return owner->id + owner->total; }
TAKES(link_total, 0, Owner, link) SHOWS(link_total, 0, M(Owner, id), M(Owner, state), M(Owner, total))
FUNCTION uint32_t unlink_owner(Link *link) { link->before->after = link->after; link->after->before = link->before; return link_total(link); }
TAKES(unlink_owner, 0, Owner, link) SHOWS(unlink_owner, 0, M(Owner, link.before), M(Owner, link.after), M(Owner, id), M(Owner, state), M(Owner, total))
FUNCTION uint32_t third(const Row *row) { return sum_item(&row->items[2]) + row->items[0].flag; }
TAKES(third, 0, Row, items) SHOWS(third, 0, M(Row, items[0].flag), M(Row, items[2].value), M(Row, items[2].kind))
FUNCTION uint32_t row_total(const Row *row) { uint32_t sum = 0; for (uint32_t n = 0; n < row->used; ++n) sum += sum_item(&row->items[n]); return sum; }
TAKES(row_total, 0, Row, items)

// ---- Loops and recursion ----

FUNCTION uint32_t total(const List *list) { uint32_t sum = 0; for (const Item *item = list->head; item != 0; item = item->next) sum += sum_item(item); return sum + list->count; }
TAKES(total, 0, List, head) SHOWS(total, 0, M(List, head), M(List, count))
FUNCTION uint32_t deep(const List *list) { return list->head->next->value + list->tail->kind + list->limit; }
TAKES(deep, 0, List, head) SHOWS(deep, 0, M(List, head), M(List, tail), M(List, limit))
FUNCTION int32_t weigh(const Tree *tree) { if (tree == 0) return 0; return weigh(tree->left) + weigh(tree->right) * 3 + tree->weight; }
TAKES(weigh, 0, Tree, left) SHOWS(weigh, 0, M(Tree, left), M(Tree, right), M(Tree, weight))
FUNCTION uint32_t pong(Tree *tree, uint32_t n);
FUNCTION uint32_t ping(Tree *tree, uint32_t n) { tree->depth += n; return n ? pong(tree, n - 1) * 3 : n; }
FUNCTION uint32_t pong(Tree *tree, uint32_t n) { tree->weight ^= (int32_t)n; return n ? ping(tree, n - 1) + 5 : 3; }
TAKES(ping, 0, Tree, left) SHOWS(ping, 0, M(Tree, depth), M(Tree, weight)) TAKES(pong, 0, Tree, left) SHOWS(pong, 0, M(Tree, depth), M(Tree, weight))

// ---- Kinds and variants ----

FUNCTION double norm(const Point *point) { return ((double)(point->x * point->y) + 1.5) * point->weight; }
TAKES(norm, 0, Point, x) SHOWS(norm, 0, M(Point, x), M(Point, y), M(Point, weight))
FUNCTION double owner_norm(const Owner *owner) { return norm(&owner->where) + owner->total; }
TAKES(owner_norm, 0, Owner, id) SHOWS(owner_norm, 0, M(Owner, where.x), M(Owner, where.y), M(Owner, where.weight), M(Owner, total))
FUNCTION double center_norm(const Shape *shape) { return norm(shape->center) + shape->edges; }
TAKES(center_norm, 0, Shape, kind) SHOWS(center_norm, 0, M(Shape, center), M(Shape, edges))
FUNCTION double round_shape(const Shape *shape) { return shape->u.radius * 2.5 + 1.0; }
TAKES(round_shape, 0, Shape, kind)
FUNCTION double flat_shape(const Shape *shape) { return shape->u.sides.low * 3 ^ shape->u.sides.high; }
TAKES(flat_shape, 0, Shape, kind)
FUNCTION double measure(const Shape *shape) { return shape->kind == 1 ? round_shape(shape) + 1 : flat_shape(shape) - 1; }
TAKES(measure, 0, Shape, kind) VARIES(measure, 0)
FUNCTION double measure_edges(const Shape *shape) { return measure(shape) * shape->edges; }
TAKES(measure_edges, 0, Shape, kind) VARIES(measure_edges, 0)
FUNCTION uint32_t run_ops(const Ops *ops, Item *item) { return ops->run(item, ops->flags) + item->value + item->flag; }
TAKES(run_ops, 0, Ops, run) TAKES(run_ops, 1, Item, next) SHOWS(run_ops, 0, M(Ops, run), M(Ops, flags)) SHOWS(run_ops, 1, M(Item, value), M(Item, flag))
