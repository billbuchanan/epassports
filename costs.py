import argparse, math
from mtc import SUITES

def cost(s,d,m,r): return 64+32*d+r*(s+80)/m

def optimum(s,r,rate,delay,budget):
    feasible=[d for d in range(21) if 64+32*d<=budget and (2**d-1)/(2*rate)<=delay]
    if not feasible: return None
    d=min(feasible,key=lambda d:cost(s,d,2**d,r)); c=64+32*d
    return dict(depth=d,capacity=2**d,chip=c,mean_wait=(2**d-1)/(2*rate),total=cost(s,d,2**d,r),minimum_occupancy=(r*(s+80)//(s-c)+1 if s>c else None),improves=cost(s,d,2**d,r)<s)
if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--rate',type=float,default=20); p.add_argument('--replicas',type=int,default=1000); p.add_argument('--delay',type=float,default=600); p.add_argument('--budget',type=int,default=512); a=p.parse_args()
    if a.rate<=0 or min(a.replicas,a.delay,a.budget)<0: p.error('invalid constraints')
    for name,s in SUITES.values(): print(name,optimum(s,a.replicas,a.rate,a.delay,a.budget))
