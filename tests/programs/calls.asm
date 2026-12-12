; Call log test program (a .COM file, nasm -f bin). It makes a known sequence of DOS calls
; and stores what DOS returned, so the test can compare the log's AX on return with what the
; program saw:
;   INT 21h AH=30h (DOS version), AH=09h (print a string), AH=2Ah (date),
;   INT 21h AX=3D00h on a missing file (fails: CF set, AX = error code), then AH=4Ch (exit 3).
; The data follows the 'CALL' marker.
org 0x100

start:
    mov ah, 0x30
    int 0x21                    ; call 1
    mov [version], ax
    mov ah, 0x09
    mov dx, message
    int 0x21                    ; call 2
    mov ah, 0x2a
    int 0x21                    ; call 3
    mov [year], cx
    mov ax, 0x3d00
    mov dx, missing
    int 0x21                    ; call 4
    mov [open_error], ax
    sbb ax, ax
    mov [open_carry], ax
    mov ax, 0x4c03
    int 0x21                    ; call 5: does not return

    db 'CALL'
version     dw 0
year        dw 0
open_error  dw 0
open_carry  dw 0
message     db 'calls', 13, 10, '$'
missing     db 'NOFILE.XYZ', 0
