// Structures seen only through pointers: arguments, a list walk, a result, stores, a contradiction (TYPE-05).
#include <stdint.h>
#ifndef EXPORT
#define EXPORT __attribute__((visibility("default"), noinline))
#endif
struct node { uint64_t next; int32_t key; uint16_t flags; int64_t value; };
EXPORT uint64_t update(uint64_t object, uint64_t amount) {
    struct node* n = (struct node*)object;
    n->key += (int32_t)amount;
    n->value -= n->key;
    return (uint64_t)n->value + n->flags + n->next;
}
EXPORT uint64_t copy_fields(uint64_t to, uint64_t from) {
    struct node *a = (struct node*)to, *b = (struct node*)from;
    a->next = b->next + 1; a->key = b->key; b->flags = 7;
    return a->next ^ (uint64_t)b->value;
}
EXPORT uint64_t walk(uint64_t list, uint64_t limit) {
    uint64_t total = 0;
    for (struct node* n = (struct node*)list; n && limit; --limit) {
        total += (uint32_t)n->key; n->flags++;
        n = (struct node*)n->next;
    }
    return total;
}
EXPORT uint64_t overlapping(uint64_t object, uint64_t unused) {
    volatile uint64_t* wide = (volatile uint64_t*)object;
    volatile uint32_t* narrow = (volatile uint32_t*)(object + 4);
    return *wide + *narrow + unused;
}
EXPORT uint64_t successor(uint64_t list) { return ((struct node*)list)->next; }
EXPORT uint64_t from_call(uint64_t list, uint64_t limit) {
    struct node* n = (struct node*)successor(list);
    n->key += 5; n->flags = (uint16_t)limit;
    return n->next + (uint64_t)n->value;
}
