; Keyboard test program (a .COM file, nasm -f bin): records what a DOS program sees of keyboard
; input, the two ways programs read it.
; - Its INT 9 handler stores every raw scancode from port 0x60 (as games do), then chains to the
;   BIOS handler.
; - Its main loop reads characters through the BIOS (INT 16h) and stores them; Enter sets `done`
;   and also the byte at 0040:00F0 (linear 0x4F0, the BIOS area left to programs), an address
;   that does not depend on where DOS loaded the program.
; The data follows the 'KEYS' marker: done (u8), pad (u8), ncodes (u16), nchars (u16),
; codes (64 bytes), chars (32 bytes).
org 0x100

start:
    mov ax, 0x3509              ; get the INT 9 vector
    int 0x21
    mov [old9], bx
    mov [old9 + 2], es
    mov dx, handler
    mov ax, 0x2509              ; set it to our handler
    int 0x21
main:
    mov ah, 1                   ; is a character waiting?
    int 0x16
    jz main
    xor ah, ah                  ; take it
    int 0x16
    mov bx, [nchars]
    cmp bx, 32
    jae .full
    mov [chars + bx], al
    inc word [nchars]
.full:
    cmp al, 13
    jne main
    mov byte [done], 1
    push ds
    mov ax, 0x40
    mov ds, ax
    mov byte [0xF0], 1
    pop ds
    jmp main

handler:
    push ax
    push bx
    in al, 0x60
    mov bx, [cs:ncodes]
    cmp bx, 64
    jae .full
    mov [cs:codes + bx], al
    inc word [cs:ncodes]
.full:
    pop bx
    pop ax
    jmp far [cs:old9]

old9:   dd 0
marker: db 'KEYS'
done:   db 0
pad:    db 0
ncodes: dw 0
nchars: dw 0
codes:  times 64 db 0
chars:  times 32 db 0
