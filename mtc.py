"""Experimental MTP1 wire format, not an ICAO profile."""
import hashlib, struct, secrets, subprocess, tempfile
from pathlib import Path
from hmac import compare_digest
from dataclasses import dataclass
H=lambda x: hashlib.sha256(x).digest()
M=struct.Struct('>4s3sB16sQQII32s')
P=struct.Struct('>B3s16sQI32s')
SUITES={1:('ML-DSA-65',3309),2:('SLH-DSA-SHA2-128s',7856)}
def depth(n):
    if not 1<=n<=2**20 or n&(n-1): raise ValueError('capacity')
    return n.bit_length()-1

def parse(message):
    tag,issuer,suite,key,seq,ts,n,m,root=M.unpack(message)
    if tag!=b'MTP1' or suite not in SUITES or not 1<=m<=n: raise ValueError('statement')
    depth(n)
    return (issuer,suite,key,seq),ts,n,m,root

def node(a,b): return H(b'\x01'+a+b)
@dataclass
class Batch:
    message: bytes
    prefixes: list
    levels: list
    def proof(self,i):
        if not 0<=i<len(self.prefixes): raise ValueError('position')
        return self.prefixes[i]+b''.join(level[(i>>j)^1] for j,level in enumerate(self.levels[:-1]))

def build(digests,issuer,suite,key,seq,ts,n,salts=None):
    depth(n); m=len(digests)
    if not 1<=m<=n or len(issuer)!=3 or len(key)!=16 or suite not in SUITES: raise ValueError('batch fields')
    if any(len(x)!=32 for x in digests): raise ValueError('digest')
    salts=[secrets.token_bytes(32) for _ in digests] if salts is None else salts
    if len(salts)!=m or any(len(s)!=32 for s in salts): raise ValueError('salts')
    prefixes=[P.pack(suite,issuer,key,seq,i,salts[i]) for i in range(m)]
    leaves=[H(b'\x00'+p+x) for p,x in zip(prefixes,digests)]
    leaves.extend(H(b'\x02'+struct.pack('>I',i)) for i in range(m,n))
    levels=[leaves]
    while len(levels[-1])>1:
        a=levels[-1]; levels.append([node(a[i],a[i+1]) for i in range(0,len(a),2)])
    return Batch(M.pack(b'MTP1',issuer,suite,key,seq,ts,n,m,levels[-1][0]),prefixes,levels)

def check(message,proof,digest):
    try:
        idx,_,n,m,root=parse(message)
        if len(digest)!=32 or len(proof)!=64+32*depth(n): return False
        suite,issuer,key,seq,i,_=P.unpack_from(proof)
        if (issuer,suite,key,seq)!=idx or i>=m: return False
        v=H(b'\x00'+proof[:64]+digest)
        for off in range(64,len(proof),32):
            s=proof[off:off+32]; v=node(s,v) if i&1 else node(v,s); i>>=1
        return compare_digest(v,root)
    except (ValueError,struct.error): return False

def run(*args):
    return subprocess.run(['openssl',*map(str,args)],capture_output=True,check=True)

def keygen(suite,private,public):
    run('genpkey','-algorithm',SUITES[suite][0],'-out',private)
    run('pkey','-in',private,'-pubout','-out',public)

def sign(message,private):
    parse(message)
    with tempfile.TemporaryDirectory() as t:
        p=Path(t); (p/'m').write_bytes(message)
        run('pkeyutl','-sign','-rawin','-inkey',private,'-in',p/'m','-out',p/'s')
        sig=(p/'s').read_bytes()
        if len(sig)!=SUITES[parse(message)[0][1]][1]: raise ValueError('signature size')
        return sig

def verify(message,sig,public):
    try:
        if len(sig)!=SUITES[parse(message)[0][1]][1]: return False
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); (p/'m').write_bytes(message); (p/'s').write_bytes(sig)
            run('pkeyutl','-verify','-rawin','-pubin','-inkey',public,'-in',p/'m','-sigfile',p/'s')
        return True
    except (ValueError,struct.error,subprocess.CalledProcessError): return False

class Cache:
    """In-memory research cache. Registry is externally authorised, not a PKI validator."""
    def __init__(self, registry, verifier=verify):
        self.registry = dict(registry)
        self.roots = {}
        self.conflicts = set()
        self.verifier = verifier
    def install(self,message,sig):
        idx,ts,*_=parse(message)
        public=self.registry.get(idx[:3])
        if public is None or not self.verifier(message,sig,public): raise ValueError('unauthorised statement')
        if idx in self.roots and self.roots[idx]!=message: self.conflicts.add(idx); raise ValueError('conflicting statement')
        if idx in self.conflicts: raise ValueError('quarantined')
        self.roots[idx]=message
    def inspect(self,proof,digest):
        try: suite,issuer,key,seq,*_=P.unpack_from(proof)
        except struct.error: return 'invalid'
        idx=(issuer,suite,key,seq)
        if suite not in SUITES or idx in self.conflicts: return 'invalid'
        if idx not in self.roots: return 'unavailable'
        return 'included' if check(self.roots[idx],proof,digest) else 'invalid'
