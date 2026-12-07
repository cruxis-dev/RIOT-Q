"""Deterministic public synthetic vectors. Never use these keys for assets."""
from hashlib import sha256, sha384
from functools import lru_cache
from math import comb
from pathlib import Path
import sys

@lru_cache(maxsize=None)
def count(n, s):
    if n == 0:
        return int(s == 0)
    if not 0 <= s <= 255*n:
        return 0
    return sum((-1)**j*comb(n,j)*comb(s-256*j+n-1,n-1)
               for j in range(min(n,s//256)+1))

def unrank(n, rank):
    s=n*255//2
    assert 0 <= rank < count(n,s)
    out=[]
    for k in range(n-1,-1,-1):
        for d in range(min(s,255)+1):
            c=count(k,s-d)
            if rank<c:
                out.append(d); s-=d; break
            rank-=c
        else:
            raise AssertionError('unrank')
    assert s==0 and rank==0
    return out

def mul(a,b):
    product=0
    for i in range(8):
        if (b>>i)&1:
            product ^= a<<i
    for i in range(14,7,-1):
        if (product>>i)&1:
            product ^= 0x11d<<(i-8)
    return product

def spread(n, value, bits):
    c=count(n,n*255//2)
    assert c >= 1<<bits and 0 <= value < 1<<bits
    return unrank(n, ((2*value+1)*c) >> (bits+1))

def positions(p,d):
    if p==1:
        return spread(50,int.from_bytes(d,'big'),384)
    e=[]
    for x in range(1,57):
        y=0
        for a in reversed(d):
            y=mul(y,x)^a
        e.append(y)
    return [v for i in range(0,56,8) for v in spread(10,int.from_bytes(bytes(e[i:i+8]),'big'),64)]

def make():
    rows=['# Public synthetic test keys; never use for real signatures.']
    salt=bytes(range(32)); msg=b'RIOT-Q v0.5 public test vector'
    for p,label in [(1,'bcs'),(2,'bpg'),(3,'wide')]:
        prefix=lambda tag: b'RQ\x00\x05'+bytes([p,tag])+salt
        h=sha384 if p==3 else sha256
        d=sha384(prefix(1)+msg).digest(); pos=positions(p,d)
        sig=[]; ends=[]
        for i,k in enumerate(pos):
            v=h(b'PUBLIC TEST SEED'+bytes([p,i])).digest()
            for step in range(256):
                if step==k: sig.append(v)
                if step==255: ends.append(v); break
                v=h(prefix(2)+bytes([i,step])+v).digest()
        pk=salt+h(prefix(3)+b''.join(ends)).digest()
        for field,value in [('message',msg.hex()),('digest',d.hex()),('positions',','.join(map(str,pos))),('public_key',pk.hex()),('signature',b''.join(sig).hex())]:
            rows.append(f'{label}.{field}={value}')
    return '\n'.join(rows)+'\n'

if __name__=='__main__':
    path=Path(__file__).resolve().parents[1]/'src/test/resources/riotq/v05.properties'
    data=make().encode('ascii')
    if '--check' in sys.argv:
        assert path.read_bytes()==data, 'vector mismatch'
        print('Independent v0.5 vectors reproduced.')
    else:
        path.write_bytes(data)
        print('Wrote public synthetic vectors.')
