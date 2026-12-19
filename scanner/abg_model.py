"""Alpha-Beta-Gamma model: deterministic, ordinal, with explicit unknowns."""
import json,gzip,re,collections
W=dict(AV=dict(N=.85,A=.62,L=.55,P=.2),AC=dict(L=.77,H=.44),UI=dict(N=.85,R=.62),PR=dict(N=(.85,.85),L=(.62,.68),H=(.27,.5)),I=dict(H=.56,L=.22,N=0))
def parse(v): return dict(x.split(':') for x in v.split('/')[1:]) if v else None
def cvss(v):
    """exploitability, impact subscore and base score of a CVSS v3.x vector"""
    m=parse(v); sc=m['S']=='C'; E=8.22*W['AV'][m['AV']]*W['AC'][m['AC']]*W['PR'][m['PR']][sc]*W['UI'][m['UI']]
    iss=1-(1-W['I'][m['C']])*(1-W['I'][m['I']])*(1-W['I'][m['A']]); imp=7.52*(iss-.029)-3.25*(iss-.02)**15 if sc else 6.42*iss
    import math; up=lambda x: math.ceil(round(x*1e5)/1e4)/10
    return E,imp,0.0 if imp<=0 else up(min((1.08 if sc else 1)*(imp+E),10))
def alpha(vec,exploit,kev=False):
    """0 is reserved for 'no known vulnerability'; returns (low, high)"""
    if kev: return 4,4
    if not vec: return (3,4) if False else (1,3)          # UNKNOWN: any non-KEV level is possible
    m=parse(vec); rem=m['AV']=='N' and m['PR']=='N'
    a=3 if rem and exploit else 2 if rem or exploit else 1
    return a,a
def impact(vec):
    if not vec: return 0,2
    m=parse(vec); h=sum(m[k]=='H' for k in 'CIA'); return min(h,2),min(h,2)
def footprint(c):
    """phi: 0 confined, 1 container, 2 cluster, 3 node; None = pod specification not available"""
    if c is None: return 0,3
    if c.get('privileged') or c.get('hostPath')=='rw' or c.get('hostPID') or 'SYS_ADMIN' in c.get('add',[]): return 3,3
    if c.get('token') or c.get('hostNetwork'): return 2,2
    if c.get('root') or not c.get('ro') or not c.get('drop'): return 1,1
    return 0,0
def gamma(vec,c):
    i,f=impact(vec),footprint(c); return i[0]+f[0],i[1]+f[1]
def rvuln(a,g): return a[0]*g[0],a[1]*g[1]
PKGDIR=re.compile(r'^(usr/)?(bin|sbin|lib|lib64|libexec)/'); PRE=('LD_PRELOAD','LD_LIBRARY_PATH','LD_AUDIT','PYTHONSTARTUP','BASH_ENV')
def beta(ev):
    if ev['mismatch']: return 3
    if [p for p in ev['orphan'] if PKGDIR.match(p)] or ev['env'] or ev['suid']: return 2
    return 1 if ev['orphan'] else 0

def footprint2(c):
    """revised after the first probe round: any host path counts as node reach; a token counts only with a bound role"""
    if c is None: return 0,3
    if c.get('privileged') or c.get('hostPath') or c.get('hostPID') or 'SYS_ADMIN' in c.get('add',[]): return 3,3
    if c.get('token') not in (None,'default') or c.get('hostNetwork'): return 2,2
    if c.get('root') or not c.get('ro') or not c.get('drop'): return 1,1
    return 0,0
