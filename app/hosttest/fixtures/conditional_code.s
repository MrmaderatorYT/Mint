@ Conditional instructions of ARM and Thumb, and the `switch` of GCC, which jumps under a condition. The arguments are x
@ in r0 and y in r1, and conditional_code_test.py knows the results. ARM ignores the `it` instructions.
 .syntax unified
 .arch armv7-a
 .text

 .macro function name
 .p2align 2
 .globl \name
 .type \name,%function
#ifdef THUMB
 .thumb
 .thumb_func
#else
 .arm
#endif
\name:
 .endm

 .macro done name
 .size \name,.-\name
 .endm

 function helper
 add r0,r0,r1,lsl #1
 bx lr
 done helper

@ A return with a condition.
 function early
 cmp r0,#0
 it eq
 bxeq lr
 add r0,r1,#3
 bx lr
 done early

@ A call at the end with a condition, and an argument for it.
 function tail
 cmp r0,#5
 itt ne
 movne r1,#3
 bne.w helper
 mov r0,r1
 bx lr
 done tail

@ The same with a frame, which the condition takes down as well.
 function tail_in_frame
 push {r4,lr}
 mov r4,r0
 bl helper
 cmp r4,#2
 ittt eq
 moveq r1,#1
 popeq.w {r4,lr}
 beq.w helper
 pop {r4,pc}
 done tail_in_frame

@ Both conditions take turns.
 function either
 push {r0,r1,r2,lr}
 cmp r0,#7
 itete gt
 strgt r1,[sp,#4]
 strle r0,[sp,#4]
 addgt r0,r0,#1
 suble r0,r0,#1
 ldr r2,[sp,#4]
 add r0,r0,r2
 add sp,sp,#12
 pop {pc}
 done either

@ What stands behind the second comparison follows that one.
 function again
 sub sp,sp,#8
 str r1,[sp]
 cmp r0,#3
 itttt gt
 strgt r0,[sp]
 addgt r0,r0,#1
 cmpgt r0,#10
 strgt r1,[sp]
 ldr r2,[sp]
 add r0,r0,r2
 add sp,sp,#8
 bx lr
 done again

 function called
 push {r4,lr}
 mov r4,r1
 cmp r0,#0
 itt ne
 movne r1,#2
 blne helper
 add r0,r0,r4
 pop {r4,pc}
 done called

@ More instructions than one test takes.
 function long_run
 sub sp,sp,#8
 mov r2,#0
 str r2,[sp]
 cmp r0,#0
 .rept 70
 itt ne
 strne r1,[sp]
 addne r1,r1,#1
 .endr
 ldr r0,[sp]
 add sp,sp,#8
 bx lr
 done long_run

@ Each condition has its own way out.
 function both_leave
 cmp r0,#4
 itt lt
 addlt r0,r1,#1
 bxlt lr
 itt ge
 movge r1,#9
 bge.w helper
 mov r0,#0
 bx lr
 done both_leave

@ Constants stand behind the jump, so only one way goes on.
 function one_side
 cmp r0,#6
 itt ne
 movne r0,#1
 bne.w 1f
 .word 0xffffffff
1: add r0,r0,r1
 bx lr
 done one_side

@ A jump inside the function behind an instruction with the same condition.
 function jump_behind
 cmp r0,#6
 itt ne
 movne r0,#1
 bne.w 1f
 add r0,r1,#2
 bx lr
1: add r0,r0,r1
 bx lr
 done jump_behind

@ The jump leads to the instruction behind it.
 function jump_on
 sub sp,sp,#8
 str r1,[sp]
 cmp r0,#6
 itt ne
 strne r0,[sp]
 bne.w 1f
1: ldr r0,[sp]
 add sp,sp,#8
 bx lr
 done jump_on

#ifndef THUMB
 .macro labels
1: add r0,r1,#1
 bx lr
2: sub r0,r1,#7
 bx lr
3: eor r0,r1,#9
 bx lr
4: mvn r0,r1
 bx lr
 .endm

@ A row of jumps.
 function row
 cmp r0,#3
 addls pc,pc,r0,lsl #2
 b 5f
 b 1f
 b 2f
 b 3f
 b 4f
 labels
5: mov r0,#0
 bx lr
 done row

@ A row without a limit test: every value has its jump.
 function open_row
 and r0,r0,#3
 add pc,pc,r0,lsl #2
 nop
 b 1f
 b 2f
 b 3f
 b 4f
 labels
 done open_row

@ A row in the middle of a function with a frame.
 function framed_row
 push {r4,lr}
 mov r4,r1
 cmp r0,#3
 addls pc,pc,r0,lsl #2
 b 5f
 b 1f
 b 2f
 b 5f
 b 3f
1: mov r1,#1
 b 4f
2: mov r1,#5
 b 4f
3: mov r1,#7
4: bl helper
 add r4,r4,r0
5: mov r0,r4
 pop {r4,pc}
 done framed_row

@ A table of addresses.
 function words
 cmp r0,#3
 ldrls pc,[pc,r0,lsl #2]
 b 5f
 .word 1f, 2f, 3f, 4f
 labels
5: mov r0,#0
 bx lr
 done words

@ Values without a label of their own lead to the instruction behind the jump, just as the ones above the limit.
 function holes
 cmp r0,#5
 ldrls pc,[pc,r0,lsl #2]
5: bx lr
 .word 1f, 5b, 2f, 5b, 3f, 4f
 labels
 done holes

@ What stands behind the jump comes back to it with another number, so the first test does not limit the row.
 function comes_back
 cmp r0,#1
1: addls pc,pc,r0,lsl #2
 b 2f
 b 3f
 b 4f
2: add r0,r0,r1
 cmp r1,r1
 b 1b
3: mov r0,#1
 bx lr
4: mov r0,#2
 bx lr
 done comes_back

@ Only the addresses of two pieces are known. The first piece is no code: what stands behind its jump cannot run.
 function names
 ldr r1,2f
 str r1,[r0]
 ldr r1,3f
 str r1,[r0,#4]
 bx lr
2: .word 4f
3: .word 5f
 done names
4: cmp r0,#1
 ldrls pc,[pc,r0,lsl #2]
 .word 0xffffffff
5: cmp r0,#1
 ldrls pc,[pc,r0,lsl #2]
 b 6f
 .word 6f, 7f
6: mov r0,#4
 bx lr
7: mov r0,#5
 bx lr
#endif
