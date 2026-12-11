; PM32.COM: switches the CPU into 32-bit flat protected mode by hand (no DOS extender), then
; runs a counting loop forever. Used to test the GDB adapter on 32-bit code.
;
; Fixed layout (offsets are IP values inside the COM segment, so linear = CS*16 + offset):
;   0x0300  pm_entry   first 32-bit instruction
;   0x0310  pm_loop    top of the loop:  inc dword [counter] ; mov eax,[counter] ; jmp pm_loop
;   0x0500  counter    dword incremented once per loop iteration
;   0x0504  marker     dword set to 0xC0DE0032 once protected mode is running
; Never returns to DOS.

        org 0x100
        bits 16

start:
        cli
        xor eax, eax
        mov ax, cs
        shl eax, 4                      ; eax = linear base of this COM image
        mov [image_base], eax

        ; patch the GDT pointer's base and the far jump target with linear addresses
        mov ebx, eax
        add ebx, gdt
        mov [gdt_ptr + 2], ebx
        mov ebx, eax
        add ebx, pm_entry
        mov [jump_target], ebx

        lgdt [gdt_ptr]
        mov eax, cr0
        or eax, 1
        mov cr0, eax
        jmp dword far [jump_ptr]        ; 0x66 far jump: loads CS=0x08 with a 32-bit offset

        align 4
image_base:  dd 0
jump_ptr:
jump_target: dd 0
             dw 0x0008

        align 8
gdt:
        dq 0                            ; null
        dq 0x00CF9A000000FFFF           ; 0x08 code: base 0, limit 4 GB, 32-bit, execute/read
        dq 0x00CF92000000FFFF           ; 0x10 data: base 0, limit 4 GB, 32-bit, read/write
gdt_end:
gdt_ptr:
        dw gdt_end - gdt - 1
        dd 0

        times (0x300 - 0x100) - ($ - $$) db 0x90
        bits 32
pm_entry:                               ; IP 0x0300
        mov ax, 0x10
        mov ds, ax
        mov es, ax
        mov ss, ax
        jmp short after_setup
        times (0x310 - 0x100) - ($ - $$) db 0x90
pm_loop:                                ; IP 0x0310
        inc dword [edi]
        mov eax, [edi]
        jmp short pm_loop
after_setup:
        jmp short compute
        times (0x340 - 0x100) - ($ - $$) db 0x90
compute:
        call get_eip
get_eip:
        pop ebp                         ; ebp = linear address of get_eip
        sub ebp, get_eip                ; ebp = linear image base (offsets are relative to org 0)
        lea esp, [ebp + stack_top]
        lea edi, [ebp + counter]
        lea esi, [ebp + marker]
        mov dword [esi], 0xC0DE0032
        jmp pm_loop

        times (0x500 - 0x100) - ($ - $$) db 0
counter: dd 0                           ; IP 0x0500
marker:  dd 0                           ; IP 0x0504
        times 256 db 0
stack_top:
