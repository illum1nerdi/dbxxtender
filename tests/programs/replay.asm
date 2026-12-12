; Replay test program (a .COM file, nasm -f bin): its memory ends up depending on exactly when
; timer ticks, keys and mouse motion arrive, and on the real-time clock, so two runs only end
; the same if all of those were reproduced.
; It reads the RTC once, then counts loop iterations forever. Each time the BIOS tick count
; changes it logs the iteration count; each key it reads (INT 16h) is logged with the count;
; and the INT 33h motion counters are summed. The data follows the 'RPLY' marker.
org 0x100

start:
    mov ah, 2                   ; RTC time: CH hours, CL minutes, DH seconds
    int 0x1a
    mov [rtc], cx
    mov [rtc + 2], dx
    xor ax, ax                  ; reset the mouse driver
    int 0x33
main:
    add word [count], 1
    adc word [count + 2], 0
    push ds
    xor ax, ax
    mov ds, ax
    mov ax, [0x46c]             ; BIOS tick count, low word
    pop ds
    cmp ax, [lasttick]
    je .keys
    mov [lasttick], ax
    mov bx, [nticks]
    cmp bx, 64
    jae .keys
    shl bx, 2
    mov ax, [count]
    mov [ticks + bx], ax
    mov ax, [count + 2]
    mov [ticks + bx + 2], ax
    inc word [nticks]
.keys:
    mov ah, 1
    int 0x16
    jz .mouse
    xor ah, ah
    int 0x16
    mov bx, [nkeys]
    cmp bx, 16
    jae .mouse
    shl bx, 3
    mov [keys + bx], ax
    mov ax, [count]
    mov [keys + bx + 2], ax
    mov ax, [count + 2]
    mov [keys + bx + 4], ax
    inc word [nkeys]
.mouse:
    mov ax, 0x0B
    int 0x33
    add [mickx], cx
    add [micky], dx
    jmp main

marker:   db 'RPLY'
rtc:      dd 0
count:    dd 0
lasttick: dw 0
nticks:   dw 0
nkeys:    dw 0
mickx:    dw 0
micky:    dw 0
ticks:    times 64 dd 0
keys:     times 16 dq 0
