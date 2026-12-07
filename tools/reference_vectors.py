#!/usr/bin/env python3
"""Independent reference for public synthetic fixtures. Never use these keys for assets."""
from hashlib import sha256
from pathlib import Path
import argparse

PREFIX = bytes.fromhex('52510001')
SALT = bytes(range(32))
MESSAGE = b'RIOT-Q v0.2 public known-answer test'

def h(tag, data):
    return sha256(PREFIX + bytes([tag]) + SALT + data).digest()

def mul(a,b):
    # Carryless multiplication followed by polynomial long division.
    p = 0
    for i in range(8):
        if b & (1 << i): p ^= a << i
    for i in range(14,7,-1):
        if p & (1 << i): p ^= 0x11d << (i-8)
    return p

TABLE = [[mul(a,b) for b in range(256)] for a in range(256)]

def encode(d):
    result = []
    for x in range(1,41):
        # Evaluate by explicitly accumulating powers, independent of Java Horner loop.
        power, y = 1, 0
        for coefficient in d:
            y ^= TABLE[coefficient][power]
            power = TABLE[power][x]
        result.extend((y,255-y))
    return result

def positions(m): return encode(h(1,m))
def step(i,j,value): return h(2,bytes([i,j])+value)
def chains():
    out = []
    for i in range(80):
        # Deterministic PUBLIC test secrets, not a key generation algorithm.
        c = [sha256(b'RIOT-Q TEST ONLY seed'+bytes([i])).digest()]
        for j in range(255): c.append(step(i,j,c[-1]))
        out.append(c)
    return out

def sign(c,p): return b''.join(c[i][j] for i,j in enumerate(p))
def verify(pk,m,sig):
    if len(pk)!=64 or pk[:32]!=SALT or len(sig)!=2560: return False
    ends=[]
    for i,p in enumerate(positions(m)):
        v=sig[i*32:(i+1)*32]
        for j in range(p,255): v=step(i,j,v)
        ends.append(v)
    return pk[32:]==h(3,b''.join(ends))

def generate():
    c=chains()
    pk=SALT+h(3,b''.join(x[-1] for x in c))
    sig=sign(c,positions(MESSAGE))
    assert verify(pk,MESSAGE,sig)
    # Deliberately reuse a synthetic key; real signer forbids this.
    messages=[f'public lab exposure {i}'.encode() for i in range(16)]
    exposed=[(positions(m),sign(c,positions(m))) for m in messages]
    minima=[min(p[i] for p,s in exposed) for i in range(80)]
    earliest=[next(s[i*32:(i+1)*32] for p,s in exposed if p[i]==minima[i]) for i in range(80)]
    attempts=0
    for n in range(100000):
        target=f'public lab unsigned target {n}'.encode(); attempts+=1
        p=positions(target)
        if all(a>=b for a,b in zip(p,minima)):
            blocks=[]
            for i,j in enumerate(p):
                v=earliest[i]
                for k in range(minima[i],j): v=step(i,k,v)
                blocks.append(v)
            forged=b''.join(blocks)
            assert target not in messages and verify(pk,target,forged)
            break
    else: raise RuntimeError('No fixture found in search limit')
    data={'public_key':pk.hex(),'message':MESSAGE.hex(),'digest':h(1,MESSAGE).hex(),'positions':','.join(map(str,positions(MESSAGE))),'signature':sig.hex(),'reuse_message':target.hex(),'reuse_signature':forged.hex(),'reuse_exposures':str(len(messages)),'reuse_attempts':str(attempts)}
    return ''.join(f'{k}={v}\n' for k,v in data.items())

if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--check',action='store_true'); args=parser.parse_args()
    path=Path(__file__).resolve().parents[1]/'src/test/resources/riotq/pmcs-v1.properties'
    data=generate()
    if args.check:
        assert path.read_text()==data, 'fixture mismatch'
        print('Independent reference: fixture reproduced exactly')
    else:
        path.write_text(data)
    print('\n'.join(l for l in data.splitlines() if l.startswith('reuse_exposures=') or l.startswith('reuse_attempts=')))
