# decode_loop.s - fixture for the bridge `emulate` command tests.
#
# Three tiny functions exercising the emulator's stop reasons:
#   decode_xor   - XOR-0x2A loop decoding "THORPAL_EMU_MARKER" into .bss, then
#                  a clean `ret` (expected stop: return_reached + the marker
#                  recovered from the written buffer)
#   uses_cpuid   - executes CPUID, whose SLEIGH semantics are pcodeops the
#                  empty userop library refuses (expected stop: unimplemented_op)
#   spin_forever - a self-jump (expected stop: fuel_exhausted under tiny fuel)
#
# _start only exists to make a valid executable ELF; the tests emulate the
# functions directly and nothing ever runs natively.
#
# Build (byte-for-byte reproducibility is not required; tests resolve symbols):
#   gcc -nostdlib -static -Wl,--build-id=none -o tests/fixtures/decode_loop tests/fixtures/decode_loop.s

    .intel_syntax noprefix
    .text
    .globl _start
    .globl decode_xor
    .globl uses_cpuid
    .globl spin_forever

    .type decode_xor, @function
decode_xor:
    lea rsi, [rip+encoded]
    lea rdi, [rip+decoded]
    mov rcx, offset encoded_len
.Lloop:
    mov al, byte ptr [rsi]
    xor al, 0x2a
    mov byte ptr [rdi], al
    inc rsi
    inc rdi
    dec rcx
    jnz .Lloop
    mov byte ptr [rdi], 0
    ret
    .size decode_xor, . - decode_xor

    .type uses_cpuid, @function
uses_cpuid:
    xor eax, eax
    cpuid
    ret
    .size uses_cpuid, . - uses_cpuid

    .type spin_forever, @function
spin_forever:
    jmp spin_forever
    .size spin_forever, . - spin_forever

    .type _start, @function
_start:
    call decode_xor
    mov rax, 60                 # exit(0) if this is ever run natively
    xor rdi, rdi
    syscall
    .size _start, . - _start

    .data
encoded:
    # "THORPAL_EMU_MARKER" with every byte XORed by 0x2a
    .byte 0x7e, 0x62, 0x65, 0x78, 0x7a, 0x6b, 0x66, 0x75, 0x6f
    .byte 0x67, 0x7f, 0x75, 0x67, 0x6b, 0x78, 0x61, 0x6f, 0x78
    .set encoded_len, . - encoded

    .bss
decoded:
    .skip 64
