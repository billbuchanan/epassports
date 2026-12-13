import argparse,tempfile,time
from pathlib import Path
from mtc import *

def main():
    p=argparse.ArgumentParser(); p.add_argument('--suite',type=int,choices=SUITES,default=1); a=p.parse_args()
    with tempfile.TemporaryDirectory() as t:
        private=Path(t)/'private.pem'; public=Path(t)/'public.pem'; keygen(a.suite,private,public)
        key=H(public.read_bytes())[:16]; digests=[H(f'synthetic manifest {i}'.encode()) for i in range(3)]
        batch=build(digests,b'GBR',a.suite,key,1,int(time.time()),4)
        sig=sign(batch.message,private); cache=Cache({(b'GBR',a.suite,key):public}); proof=batch.proof(1)
        print('Before import:',cache.inspect(proof,digests[1])); cache.install(batch.message,sig)
        print('Statement/signature/proof bytes:',len(batch.message),len(sig),len(proof))
        print('After import:',cache.inspect(proof,digests[1])); print('Changed digest:',cache.inspect(proof,H(b'changed')))
        assert cache.inspect(proof,digests[1])=='included'
if __name__=='__main__': main()
