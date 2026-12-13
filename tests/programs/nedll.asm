; NEDLL.DLL: the DLL NE16.EXE imports (ne16.asm). One code segment with two exports and a data
; segment of its own, so DLL modules are mapped alongside the program.

        cpu 286
group DGROUP _DATA

segment _TEXT class=CODE use16 align=16
; Library entry point: the loader calls it once; AX != 0 means the DLL initialised.
..start:
        mov ax, 1
        retf
global ADDONE
ADDONE:                         ; export ordinal 1: AX + 1
        push ds
        push ax
        mov ax, DGROUP
        mov ds, ax
        pop ax
        add ax, [one]
        inc word [calls]
        pop ds
        retf
global TWICE
TWICE:                          ; export ordinal 2, imported by name: AX * 2
        add ax, ax
        retf

segment _DATA class=DATA use16 align=16
one:    dw 1
calls:  dw 0
        db "data segment of NEDLL", 0
