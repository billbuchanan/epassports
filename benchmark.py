import csv, statistics, time, sys
from mtc import H,build,check

def main():
    writer=csv.writer(sys.stdout); writer.writerow(['depth','run','build_ms','check_us'])
    for d in (8,12,14,16,18):
        n=2**d; x=[H(i.to_bytes(4,'big')) for i in range(n)]; salts=[H(b's'+i.to_bytes(4,'big')) for i in range(n)]
        for r in range(12):
            t=time.perf_counter_ns(); b=build(x,b'GBR',1,b'K'*16,1,0,n,salts); elapsed=(time.perf_counter_ns()-t)/1e6
            samples=[(b.proof(i),x[i]) for i in (7919*j%n for j in range(512))]
            t=time.perf_counter_ns()
            for p,digest in samples:
                if not check(b.message,p,digest): raise RuntimeError('invalid path')
            us=(time.perf_counter_ns()-t)/512/1e3
            if r: writer.writerow([d,r,elapsed,us])
if __name__=='__main__': main()
