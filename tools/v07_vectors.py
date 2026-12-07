"""Independent public synthetic Merkle wallet fixture; NEVER use its seed for funds."""
from hashlib import sha384
from hmac import digest as hmac_digest
from pathlib import Path
import sys
from v05_vectors import positions

D = b'RQW1'
P = b'RQ\x00\x05\x03'
H = 2
SEED = bytes(range(48))
MSG = b'RIOT-Q v0.7 public synthetic fixture'

def u32(i): return i.to_bytes(4, 'big', signed=True)
def sha(data): return sha384(data).digest()
def mac(key, data): return hmac_digest(key, data, 'sha384')
def leaf_material(i, message=None):
    leaf_seed = mac(SEED, D+b'\x04'+bytes([H])+u32(i))
    derive = lambda j: mac(leaf_seed, b'RQ\x00\x07\x44\x03'+u32(j))
    salt = derive(0)[:32]
    pos = positions(3, sha(P+b'\x01'+salt+message)) if message is not None else None
    endpoints, signature = [], []
    for j in range(70):
        x = derive(j+1)
        for step in range(256):
            if pos is not None and step == pos[j]: signature.append(x)
            if step == 255: endpoints.append(x); break
            x = sha(P+b'\x02'+salt+bytes([j,step])+x)
    pk = salt+sha(P+b'\x03'+salt+b''.join(endpoints))
    return pk, b''.join(signature)

def node(h,i,left,right):
    return sha(D+b'\x02'+bytes([H,h])+u32(i)+left+right)

def make():
    keys = [leaf_material(i)[0] for i in range(1<<H)]
    leaves = [sha(D+b'\x01'+bytes([H])+u32(i)+pk) for i,pk in enumerate(keys)]
    parents = [node(1,i,leaves[2*i],leaves[2*i+1]) for i in range(2)]
    root = node(2,0,*parents)
    pk = D+bytes([H])+root
    metadata = D+bytes([H,0])+SEED+root
    header = mac(SEED,D+b'\x05\x00'+pk+u32(-1))
    bound = D+b'\x03'+pk+u32(0)+u32(len(MSG))+MSG
    leaf_pk, sig = leaf_material(0,bound)
    assert leaf_pk==keys[0]
    wire = u32(0)+leaf_pk+sig+leaves[1]+parents[1]
    record = u32(0)+mac(SEED,D+b'\x06\x00'+pk+u32(0))
    fields = {'metadata':metadata,'journal':header,'public_key':pk,'message':MSG,'signature':wire,'journal_after':header+record}
    return '# Public synthetic wallet; never use for real signatures.\n'+''.join(f'{k}={v.hex()}\n' for k,v in fields.items())

if __name__ == '__main__':
    path=Path(__file__).resolve().parents[1]/'src/test/resources/riotq/v07.properties'
    data=make().encode('ascii')
    if '--check' in sys.argv:
        assert path.read_bytes()==data, 'fixture mismatch'
        print('Independent v0.7 wallet fixture reproduced.')
    else:
        path.write_bytes(data)
        print('Wrote public synthetic v0.7 wallet fixture.')
