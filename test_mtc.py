import unittest,tempfile
from pathlib import Path
from mtc import *
from costs import optimum
class Tests(unittest.TestCase):
    def test_paths(self):
        n=16384; x=[H(i.to_bytes(4,'big')) for i in range(n)]; b=build(x,b'GBR',1,b'K'*16,1,0,n,[H(b's'+i.to_bytes(4,'big')) for i in range(n)])
        p=b.proof(123); self.assertEqual(len(p),512); self.assertTrue(check(b.message,p,x[123]))
        for original,isproof in [(p,True),(x[123],False)]:
            for i in range(len(original)):
                changed=bytearray(original); changed[i]^=1
                self.assertFalse(check(b.message,bytes(changed) if isproof else p,x[123] if isproof else bytes(changed)))
        self.assertFalse(check(b.message,p[:-1],x[123])); self.assertFalse(check(b.message,p+b'0',x[123]))
    def test_partial(self):
        x=[H(b'a')]; b=build(x,b'GBR',1,b'K'*16,1,0,4); self.assertTrue(check(b.message,b.proof(0),x[0])); self.assertRaises(ValueError,b.proof,1)
        self.assertFalse(check(b.message,b.proof(0)[:28]+b'\0\0\0\1'+b.proof(0)[32:],x[0]))
    def test_signatures(self):
        for suite in SUITES:
            with tempfile.TemporaryDirectory() as t:
                priv=Path(t)/'priv'; pub=Path(t)/'pub'; keygen(suite,priv,pub); k=b'K'*16; x=[H(b'x')]; b=build(x,b'GBR',suite,k,1,0,1); sig=sign(b.message,priv); c=Cache({(b'GBR',suite,k):pub}); self.assertEqual(c.inspect(b.proof(0),x[0]),'unavailable'); c.install(b.message,sig); c.install(b.message,sig); self.assertEqual(c.inspect(b.proof(0),x[0]),'included'); other=build(x,b'GBR',suite,k,1,0,1); self.assertFalse(verify(other.message,sig,pub)); self.assertRaises(ValueError,c.install,other.message,sign(other.message,priv)); self.assertEqual(c.inspect(b.proof(0),x[0]),'invalid')
    def test_cost(self):
        self.assertEqual(optimum(3309,1000,20,600,512)['depth'],14); self.assertFalse(optimum(3309,1000,1,600,512)['improves'])
if __name__=='__main__': unittest.main()
