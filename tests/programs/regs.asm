; REGS.COM: register-write test program. Each block shows one written register's effect in memory.
; Left alone it runs block A then B and hangs; the test moves EIP to the other blocks.
;
; Fixed layout (IP values inside the COM segment):
;   0x0100  A: store EAX to result_eax, then fall into B
;   0x0110  B: path = 1, hang          (the natural path)
;   0x0120  C: path = 2, hang          (reached only by writing EIP)
;   0x0130  D: carry_out = CF via ADC, hang
;   0x0140  E: store AX to DS:0010, hang  (shows a written DS)
;   0x0150  hang: jmp $
;   0x0200  result_eax (dword), 0x0204 path (word), 0x0206 carry_out (word)

        org 0x100
        bits 16

block_a:                                ; IP 0x0100
        mov [result_eax], eax
        times (0x110 - 0x100) - ($ - $$) db 0x90
block_b:                                ; IP 0x0110
        mov word [path], 1
        jmp hang
        times (0x120 - 0x100) - ($ - $$) db 0x90
block_c:                                ; IP 0x0120
        mov word [path], 2
        jmp hang
        times (0x130 - 0x100) - ($ - $$) db 0x90
block_d:                                ; IP 0x0130 (no flag-changing instruction before the ADC)
        mov ax, 0
        adc ax, 0
        mov [cs:carry_out], ax
        jmp hang
        times (0x140 - 0x100) - ($ - $$) db 0x90
block_e:                                ; IP 0x0140
        mov [0x0010], ax
        jmp hang
        times (0x150 - 0x100) - ($ - $$) db 0x90
hang:                                   ; IP 0x0150
        jmp hang

        times (0x200 - 0x100) - ($ - $$) db 0
result_eax: dd 0                        ; IP 0x0200
path:       dw 0                        ; IP 0x0204
carry_out:  dw 0xFFFF                   ; IP 0x0206
