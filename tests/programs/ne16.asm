; NE16.EXE: a small 16-bit NE ("New Executable") program for a 286 DOS extender.
; Assembled with nasm -f obj and linked by Open Watcom wlink as an NE application (see build_ne.py);
; run under a DPMI host and an NE loader such as HX's DPMILD16. It has two code segments, near and
; far data, relocations of every common kind (segment, far pointer, offset, import by ordinal and by
; name) and imports from a DLL of its own (NEDLL.DLL, nedll.asm), so that the segment map, the
; fixup masks and the DLL map can all be checked against RAM.

        cpu 286
        extern ADDONE           ; NEDLL ordinal 1 (wlink: import ADDONE NEDLL.1)
        extern TWICE            ; NEDLL by name    (wlink: import TWICE NEDLL.TWICE)

group DGROUP _DATA STACK

segment _TEXT class=CODE use16 align=16
..start:
        mov ax, DGROUP
        mov ds, ax
        mov word [counter], 0
        mov ax, seg far_table   ; selector fixup to the far data segment
        mov es, ax
        mov ax, [es:far_table]
        add [counter], ax
        call far bump           ; far call into the second code segment
        mov ax, 41
        call far ADDONE         ; DLL import by ordinal
        call far TWICE          ; DLL import by name
        mov [result], ax        ; 84
        call far [far_ptr]      ; through a far pointer the loader patched in data
        mov dx, message
        mov ah, 09h
        int 21h
        mov ax, 4C00h
        int 21h

segment CODE2 class=CODE use16 align=16
global bump
bump:
        inc word [counter]
        retf
global marker
marker:
        mov bx, [counter]
        nop
        retf

segment FAR_DATA class=FAR_DATA use16 align=16
far_table:
        dw 0x1234, 0x5678, 0x9ABC, 0xDEF0
        db "far data segment of NE16", 0

segment _DATA class=DATA use16 align=16
message:
        db "NE16 OK", 13, 10, "$"
far_ptr:
        dw marker, seg marker   ; far pointer: offset and selector fixups
counter:
        dw 0
result:
        dw 0

segment STACK stack class=STACK use16 align=16
        resb 2048
