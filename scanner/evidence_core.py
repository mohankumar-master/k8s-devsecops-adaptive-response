"""Layer replay, package ownership and advisory matching (shared with the Alpha-Beta-Gamma study)."""
def order(c): return -1 if c=='~' else 0 if c=='' else ord(c) if c.isalpha() else ord(c)+256
def vpart(a,b):
    while a or b:
        x=re.match(r'\D*',a).group(); y=re.match(r'\D*',b).group(); a,b=a[len(x):],b[len(y):]
        for i in range(max(len(x),len(y))):
            p=order(x[i:i+1]); q=order(y[i:i+1])
            if p!=q: return -1 if p<q else 1
        x=re.match(r'\d*',a).group(); y=re.match(r'\d*',b).group(); a,b=a[len(x):],b[len(y):]
        if int(x or 0)!=int(y or 0): return -1 if int(x or 0)<int(y or 0) else 1
    return 0
@functools.lru_cache(None)
def vcmp(a,b):
    sp=lambda v:(int(v.split(':',1)[0]) if ':' in v else 0,*( (lambda r:(r.rsplit('-',1)+['0'])[:2])(v.split(':',1)[-1])))
    x,y=sp(a),sp(b)
    if x[0]!=y[0]: return -1 if x[0]<y[0] else 1
    return vpart(x[1],y[1]) or vpart(x[2],y[2])
LC={}
def layer(tf,blob,diff):
    if diff in LC: return LC[diff]
    d={}; need={}
    with tarfile.open(fileobj=tf.extractfile(blob),mode='r|*') as t:
        for m in t:
            n=os.path.normpath(m.name).lstrip('/'); 
            if n=='.': continue
            if m.isreg():
                b=t.extractfile(m).read(); keep=n.startswith('var/lib/dpkg/') or n.endswith('/RECORD') or n in ('etc/os-release','usr/lib/os-release')
                d[n]=('f',m.mode&0o7777,hashlib.md5(b).hexdigest(),hashlib.sha256(b).digest(),b[:4]==b'\x7fELF' or b[:2]==b'#!',b if keep else None,m.size)
            elif m.islnk(): d[n]=('h',os.path.normpath(m.linkname).lstrip('/'))
            elif m.isdir(): d[n]=('d',)
            else: d[n]=('o',)
    LC[diff]=d; return d
def replay(ls):
    fs={}
    for d in ls:
        for n in d:
            b=os.path.basename(n)
            if b.startswith('.wh.'):
                x=os.path.join(os.path.dirname(n),b[4:]); 
                for k in [k for k in fs if k==x or k.startswith(x+'/')]: del fs[k]
        for n,e in d.items():
            if os.path.basename(n).startswith('.wh.'): continue
            if e[0]=='h': e=fs.get(e[1]) or d.get(e[1]) or ('o',)
            if e[0]!='f' and e[0]!='d' or e[0]=='f': fs[n]=e
    return fs
def analyse(fs,cfg):
    own=set(); mism=[]; conf=set(); pk=[]; fp=lambda p: p if p in fs else 'usr/'+p
    st=fs['var/lib/dpkg/status'][5].decode(errors='replace')
    for s in st.split('\n\n'):
        if '\nStatus: install ok installed' not in '\n'+s: continue
        g=dict(re.findall(r'^(\w[\w-]*): (.*)$',s,re.M)); src=g.get('Source',g['Package']); m=re.match(r'(\S+)(?: \((.+)\))?',src)
        pk.append(('deb',g['Package'],m[1],m[2] or g['Version']))
        c=re.search(r'^Conffiles:\n((?: .*\n?)+)',s,re.M)
        if c: conf|={l.split()[0].lstrip('/') for l in c[1].strip().split('\n')}
    chk=0
    for n,e in fs.items():
        if not n.startswith('var/lib/dpkg/info/') or e[0]!='f': continue
        if n.endswith('.list'): own|={fp(l[1:]) for l in e[5].decode(errors='replace').split('\n') if len(l)>2}
        elif n.endswith('.md5sums'):
            for l in e[5].decode(errors='replace').split('\n'):
                if '  ' not in l: continue
                h,p=l.split('  ',1); p=p.lstrip('./'); q=fp(p)
                if q in fs and fs[q][0]=='f' and p not in conf: chk+=1; own.add(q); (fs[q][2]!=h) and mism.append(q)
    rec=0; dpkg_own=set(own)   # package precedence: a file that dpkg owns is judged by its dpkg digest only
    for n,e in fs.items():
        if n.endswith('.dist-info/RECORD') and e[0]=='f':
            site=os.path.dirname(os.path.dirname(n)); dn=os.path.basename(os.path.dirname(n))[:-10]; name,ver=dn.rsplit('-',1); 
            if n not in own: pk.append(('pypi',n,re.sub(r'[-_.]+','-',name).lower(),ver))
            for r in csv.reader(io.StringIO(e[5].decode())):
                if not r: continue
                q=os.path.normpath(os.path.join(site,r[0])).lstrip('/'); own.add(q)
                if r[1].startswith('sha256=') and q in fs and fs[q][0]=='f' and (os.environ.get('SCANNER_PRECEDENCE','1')=='0' or q not in dpkg_own): rec+=1; base64.urlsafe_b64encode(fs[q][3]).decode().rstrip('=')!=r[1][7:] and mism.append(q)
    orph=[]; suid=[]
    for n,e in fs.items():
        if e[0]=='f' and n not in own and not n.startswith(('var/lib/dpkg/','var/cache/','etc/')) and (e[4] or e[1]&0o111):
            orph.append(n); 
            if e[1]&0o6000: suid.append(n)
    env=[v for v in (cfg.get('config',{}).get('Env') or []) if v.split('=')[0] in PRE]
    return dict(mismatch=sorted(set(mism)),orphan=sorted(orph),suid=suid,env=env,checked=chk,record=rec,files=sum(e[0]=='f' for e in fs.values()),execs=sum(e[0]=='f' and (e[4] or bool(e[1]&0o111)) for e in fs.values())),pk,own
class DB:
    def __init__(s):
        s.u=collections.defaultdict(list)
        for r,p,c,i,f,pr in json.load(gzip.open(ADV/'ubuntu.json.gz')): s.u[r,p].append((c,i,f,pr))
        s.n={x[0]:x for x in json.load(gzip.open(ADV/'nvd.json.gz'))}; s.kev={v['cveID']:v['dateAdded'] for v in json.load(open(ADV/'kev.json'))['vulnerabilities']}
        s.py=collections.defaultdict(list)
        for n,i,c,vs,w in json.load(gzip.open(ADV/'pypa.json.gz')):
            if not w: s.py[re.sub(r'[-_.]+','-',n)].append((c or i,set(vs)))
    def match(s,rel,pk):
        f={}
        for k,b,src,v in pk:
            if k=='deb':
                for c,i,fx,pr in s.u.get((rel,src),()):
                    if not c.startswith('CVE'): continue
                    if (i=='0' or vcmp(v,i)>=0) and (fx is None or vcmp(v,fx)<0): f.setdefault((c,src),[k,v,fx,pr,[]])[4].append(b)
            else:
                for c,vs in s.py.get(src,()):
                    if v in vs: f.setdefault((c,src),[k,v,None,None,[]])[4].append(b)
        return f

def open_text(fs, n):
    e = fs.get(n)
    if e and e[0] == 'f' and e[5] is not None: return e[5].decode(errors='replace')
    return None
