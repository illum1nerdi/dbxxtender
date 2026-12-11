org 0x100
start:
    mov ax, 0x1234
    mov bx, 0x5678
    mov cx, 3
loop1:
    inc word [counter]
    dec cx
    jnz loop1
    mov dx, msg
    mov ah, 9
    int 0x21
    mov ax, 0x4c00
    int 0x21
counter: dw 0
msg: db 'HELLO$'
