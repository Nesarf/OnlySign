; One entry stub for 32-bit Windows, written for NASM.
;
; It exists to show what "another target" actually costs: on i386 the arguments arrive on the stack,
; the C function wants them on the stack in the other order, and the cleanup is the caller's. None
; of that is knowledge about bytes -- it is knowledge about a calling convention, which is the only
; kind of knowledge a stub is allowed to hold.
;
; This machine has no 32-bit C toolchain (gcc -print-multi-lib prints one line), so this file is
; assembled and disassembled rather than linked. tests/ says so rather than counting it as green.

bits 32

global _pier_sha256
extern _os_sha256_of

section .text
_pier_sha256:
    mov eax, [esp + 4]      ; the argument block
    push dword [eax + 16]   ; out
    push dword [eax + 8]    ; length
    push dword [eax + 0]    ; data
    call _os_sha256_of
    add esp, 12             ; cdecl: the caller pops
    ret                     ; eax is the C call's result, carried back unchanged
