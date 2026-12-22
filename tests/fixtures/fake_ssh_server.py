import asyncio
import os
import struct
import sys

KEX=sys.argv[2] if len(sys.argv)>2 else "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha1,kex-strict-s-v00@openssh.com"
def nl(s): b=s.encode(); return struct.pack(">I",len(b))+b
async def h(r,w):
    w.write(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"); await w.drain()
    await r.readline()
    p=bytes([20])+os.urandom(16)+nl(KEX)+nl("rsa-sha2-512,rsa-sha2-256,ssh-rsa,ssh-ed25519")+nl("aes128-ctr,aes256-ctr,chacha20-poly1305@openssh.com")*2+nl("hmac-sha2-256,hmac-sha1")*2+nl("none")*2+nl("")*2+b"\0\0\0\0\0"
    pad=8-((len(p)+5)%8); pad+=8 if pad<4 else 0
    w.write(struct.pack(">IB",len(p)+pad+1,pad)+p+os.urandom(pad)); await w.drain()
    await asyncio.sleep(1); w.close()
async def main():
    s=await asyncio.start_server(h,"127.0.0.1",int(sys.argv[1])); await s.serve_forever()
asyncio.run(main())
