; Mouse test program (a .COM file, nasm -f bin): records what a DOS program sees of the mouse
; through the INT 33h driver.
; It resets the driver, then loops: position and buttons (function 03h), the motion counters
; (function 0Bh, summed) and left-button press counts (function 05h, summed). A right-button press
; sets `done`, and the byte at 0040:00F0 (linear 0x4F0) to 2, an address that does not depend on
; where DOS loaded the program.
; The data follows the 'MOUS' marker: done (u8), pad (u8), installed (u16, FFFF when the driver
; is there), x, y, buttons (u16 each), mickeys x, mickeys y (s16 sums), left presses (u16).
org 0x100

start:
    xor ax, ax                  ; reset the driver
    int 0x33
    mov [installed], ax
main:
    mov ax, 3                   ; position and buttons
    int 0x33
    mov [xpos], cx
    mov [ypos], dx
    mov [buttons], bx
    mov ax, 0x0B                ; motion since the last call
    int 0x33
    add [mickx], cx
    add [micky], dx
    mov ax, 5                   ; left-button presses since the last call
    xor bx, bx
    int 0x33
    add [lefts], bx
    test word [buttons], 2      ; right button down?
    jz main
    mov byte [done], 1
    push ds
    mov ax, 0x40
    mov ds, ax
    mov byte [0xF0], 2
    pop ds
    jmp main

marker:    db 'MOUS'
done:      db 0
pad:       db 0
installed: dw 0
xpos:      dw 0
ypos:      dw 0
buttons:   dw 0
mickx:     dw 0
micky:     dw 0
lefts:     dw 0
