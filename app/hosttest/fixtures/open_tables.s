@ Tables behind a computed jump that nothing limits, as compilers write them when every value is a case. Each label
@ returns 0x5000 plus the number of its entry, so the text of the function says which value leads where.
 .syntax unified
 .arch armv7-a
 .text

 .macro function name
 .globl \name
 .type \name,%function
\name:
 .endm

 .macro done name
 .size \name,.-\name
 .endm

 .macro answer number
 movw r0,#0x5000+\number
 bx lr
 .endm

@ ARM: the words are distances from the table, and `add r2,pc,#4` is its address.
 .macro dispatch
 add r2,pc,#4
 ldr r0,[r2,r0,lsl #2]
 add pc,r2,r0
 .endm

 .arm
 function _start
 bl arm_gaps
 bl arm_constants
 bl arm_data_behind
 bl arm_more_data
 bl arm_named_end
 bl arm_relocated
 blx thumb_odd
 blx thumb_early
 blx thumb_data_behind
 blx thumb_half
 blx thumb_two_tables
 blx thumb_labels
 bl last_labels
 b _start
 done _start

@ The entries 1 and 3 belong to values that cannot occur and lead behind the function.
 function arm_gaps
 dispatch
6: .word 1f-6b, 8f-6b, 2f-6b, 8f-6b, 3f-6b
1: answer 0
2: answer 2
3: answer 4
8: done arm_gaps

@ The same with the constants of the function at its end. This one reads as `bx lr`.
 function arm_constants
 dispatch
6: .word 1f-6b, 8f-6b, 2f-6b
1: ldr r1,8f
 str r1,[r3]
 answer 0
2: answer 2
8: .word 0xe12fff1e
 done arm_constants

@ Two more words stand behind the table. The first one would lead into the table.
 function arm_data_behind
 dispatch
6: .word 1f-6b, 2f-6b, 3f-6b
 .word 4, 3f-6b
1: answer 0
2: answer 1
3: answer 2
 done arm_data_behind

@ Here the first of them leads to the second. Only the mapping symbols say that no code stands there.
 function arm_more_data
 dispatch
6: .word 1f-6b, 2f-6b, 3f-6b
 .word 16, 3f-6b
1: answer 0
2: answer 1
3: answer 2
 done arm_more_data

@ The word behind the table is a constant that the function reads. Its value would be a distance, too.
 function arm_named_end
 ldr r1,7f
 dispatch
6: .word 1f-6b, 2f-6b
7: .word 2f-6b
1: str r1,[r3]
 answer 0
2: answer 1
 done arm_named_end

@ The loader changes the second word, so what the file has there says nothing.
 function arm_relocated
 dispatch
6: .word 1f-6b
#ifdef SHARED
 .reloc .,R_ARM_ABS32,somewhere
#endif
 .word 2f-6b
1: answer 0
2: answer 1
 done arm_relocated

@ Thumb: `tbb` and `tbh` count half words from the table.
 .thumb
 .thumb_func
 function thumb_odd
 tbb [pc,r0]
6: .byte (1f-6b)/2, (2f-6b)/2, (3f-6b)/2
 .p2align 1
1: answer 0
2: answer 1
3: answer 2
 done thumb_odd

@ The code right behind the table is none of its labels.
 .thumb_func
 function thumb_early
 cbz r1,9f
 tbb [pc,r0]
6: .byte (1f-6b)/2, (2f-6b)/2, (1f-6b)/2, (3f-6b)/2
9: answer 0xf00
1: answer 0
2: answer 1
3: answer 3
 done thumb_early

@ Nothing says where this one ends: bytes find a label too easily.
 .thumb_func
 function thumb_data_behind
 tbb [pc,r0]
6: .byte (1f-6b)/2, (2f-6b)/2, (1f-6b)/2, (3f-6b)/2
 .word 0
1: answer 0
2: answer 1
3: answer 3
 done thumb_data_behind

 .thumb_func
 function thumb_half
 tbh [pc,r0,lsl #1]
6: .hword (1f-6b)/2, (8f-6b)/2, (2f-6b)/2, (3f-6b)/2
1: answer 0
2: answer 2
3: answer 3
8: done thumb_half

@ The code right behind the second table is a label of the first one, for 4.
 .thumb_func
 function thumb_two_tables
 tbb [pc,r0]
6: .byte (7f-6b)/2, (7f-6b)/2, (7f-6b)/2, (7f-6b)/2, (9f-6b)/2
 .p2align 1
7: tbb [pc,r1]
6: .byte (1f-6b)/2, (2f-6b)/2, (1f-6b)/2, (3f-6b)/2
9: answer 0xf00
1: answer 0
2: answer 1
3: answer 3
 done thumb_two_tables

@ Whole addresses in the form of GCC. They can be those of functions.
 .thumb_func
 function thumb_labels
 adr.w r2,6f
 ldr pc,[r2,r0,lsl #2]
 .p2align 2
6: .word 1f+1, 2f+1, 3f+1
1: answer 0
2: answer 1
3: answer 2
 done thumb_labels

@ Whole addresses in ARM. This function is the last one of its section, so the second word leads behind all code.
 .arm
 .p2align 2
 function last_labels
 ldr pc,[pc,r0,lsl #2]
 nop
 .word 1f, 8f, 2f
1: answer 0
2: answer 2
8: done last_labels
