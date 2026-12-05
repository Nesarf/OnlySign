; One entry stub for x86-64 Windows, written for NASM.
;
; What it does is the whole of what a stub may do: take the argument block apart, put the three
; values where the C calling convention wants them, call, and carry the result back. Nothing here
; knows what a digest is, what a file is, or what any byte means.
;
; The C function it calls is os_sha256_of(data, length, out). Its Win64 convention is
; rcx = data, rdx = length, r8 = out, and the call needs 32 bytes of shadow space with the stack
; 16-byte aligned at the call -- at function entry the return address has already made it 8 mod 16,
; so 40 is the smallest subtraction that satisfies both.

bits 64
default rel

global pier_sha256
extern os_sha256_of

section .text
pier_sha256:
    mov rax, rcx            ; the argument block
    mov rcx, [rax + 0]      ; data
    mov rdx, [rax + 8]      ; length
    mov r8,  [rax + 16]     ; out
    sub rsp, 40
    call os_sha256_of
    add rsp, 40
    ret                     ; eax is already what the C call returned -- moving it back is the
                            ; stub's third job, not a value this file invents.
