; Video capture test program (a .COM file, nasm -f bin). It draws a known picture in four video
; modes, one after another. After each picture it sets the byte at linear 0x4F0 to the phase number
; and waits until the test writes the next phase number to 0x4F1:
;   1. mode 13h: pixel (x, y) = (2x + y) & 0xFF; DAC entry i = (i & 63, (i >> 1) & 63, 63 - (i & 63))
;   2. unchained 256-colour 320x200 ("mode Y", planar): pixel (x, y) = (x + 2y) & 0xFF, same DAC
;   3. mode 12h (640x480, 16 colours): pixel (x, y) = (x >> 2) & 15 for x < 64, y < 16, else 0
;   4. mode 03h (80x25 text): "Video!" at row 0, column 0 with attribute 1Eh; row 1 starts with 'X' (4Fh)
org 0x100

start:
    xor ax, ax
    mov es, ax
    mov byte [es:0x4f0], 0
    mov byte [es:0x4f1], 0

    ; ---- 1. mode 13h ----
    mov ax, 0x0013
    int 0x10
    call set_dac
    mov ax, 0xa000
    mov es, ax
    xor di, di
    xor dx, dx                  ; y
.row13:
    xor cx, cx                  ; x
.col13:
    mov ax, cx
    shl ax, 1
    add ax, dx
    stosb
    inc cx
    cmp cx, 320
    jb .col13
    inc dx
    cmp dx, 200
    jb .row13
    mov al, 1
    call phase

    ; ---- 2. unchained 320x200 ----
    mov dx, 0x3c4
    mov ax, 0x0604              ; sequencer memory mode: chain 4 off
    out dx, ax
    mov dx, 0x3d4
    mov ax, 0x0014              ; CRTC underline location: dword mode off
    out dx, ax
    mov ax, 0xe317              ; CRTC mode control: byte mode
    out dx, ax
    mov ax, 0xa000
    mov es, ax
    xor bx, bx                  ; plane
.plane:
    mov dx, 0x3c4
    mov al, 2
    mov ah, 1
    mov cl, bl
    shl ah, cl                  ; map mask = 1 << plane
    out dx, ax
    xor di, di
    xor dx, dx                  ; y
.rowY:
    xor si, si                  ; byte column (x = 4 * column + plane)
.colY:
    mov ax, si
    shl ax, 2
    add ax, bx                  ; x
    add ax, dx
    add ax, dx                  ; x + 2y
    stosb
    inc si
    cmp si, 80
    jb .colY
    inc dx
    cmp dx, 200
    jb .rowY
    inc bx
    cmp bx, 4
    jb .plane
    mov al, 2
    call phase

    ; ---- 3. mode 12h ----
    mov ax, 0x0012
    int 0x10
    xor dx, dx                  ; y
.row12:
    xor cx, cx                  ; x
.col12:
    mov al, cl
    shr al, 2
    and al, 15
    mov ah, 0x0c
    xor bh, bh
    int 0x10
    inc cx
    cmp cx, 64
    jb .col12
    inc dx
    cmp dx, 16
    jb .row12
    mov al, 3
    call phase

    ; ---- 4. text mode ----
    mov ax, 0x0003
    int 0x10
    mov ax, 0xb800
    mov es, ax
    xor di, di
    mov si, text
    mov ah, 0x1e
.text:
    lodsb
    test al, al
    jz .row1
    stosw
    jmp .text
.row1:
    mov word [es:160], 0x4f58   ; 'X' on red
    mov al, 4
    call phase
.idle:
    jmp .idle

; Publish phase AL at 0x4F0 and wait until the test writes AL+1 to 0x4F1.
phase:
    push es
    xor bx, bx
    mov es, bx
    mov [es:0x4f0], al
    inc al
.wait:
    cmp [es:0x4f1], al
    jne .wait
    pop es
    ret

; DAC entry i = (i & 63, (i >> 1) & 63, 63 - (i & 63)).
set_dac:
    mov dx, 0x3c8
    xor al, al
    out dx, al
    inc dx
    xor cx, cx
.entry:
    mov al, cl
    and al, 63
    out dx, al
    mov al, cl
    shr al, 1
    and al, 63
    out dx, al
    mov al, cl
    and al, 63
    neg al
    add al, 63
    out dx, al
    inc cx
    cmp cx, 256
    jb .entry
    ret

text db 'Video!', 0
