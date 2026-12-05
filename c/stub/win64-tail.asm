; The second entry stub for the same target, and the point of having two is that this file says
; nothing the first one says. It moves the three values through different registers and leaves
; through a jump rather than a call, which is legal because there is nothing to do afterwards --
; the C function's return value is already the stub's return value.
;
; If both stubs produce the same digest for the same input, then the digest is not in the assembly.
; That is the whole claim a stub makes, and two spellings of the same move are what turn it from a
; promise into something a build can check.

bits 64
default rel

global pier_sha256
extern os_sha256_of

section .text
pier_sha256:
    mov r11, [rcx + 0]      ; data
    mov r10, [rcx + 8]      ; length
    mov r9,  [rcx + 16]     ; out
    mov rcx, r11
    mov rdx, r10
    mov r8,  r9
    jmp os_sha256_of        ; a tail jump: no shadow space to reserve, nothing to unwind
