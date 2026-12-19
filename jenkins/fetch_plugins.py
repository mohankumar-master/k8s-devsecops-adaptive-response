import zipfile, io, re, urllib.request, os, sys
M = 'https://ftp-chi.osuosl.org/pub/jenkins/plugins'; D = '/work7/jenkins/home/plugins'; os.makedirs(D, exist_ok=True)
CORE = (2, 580, 3)
def ver(s): return tuple(int(x) for x in re.findall(r'\d+', s)[:3])
def manifest(data):
    z = zipfile.ZipFile(io.BytesIO(data)); t = z.read('META-INF/MANIFEST.MF').decode()
    t = re.sub(r'\r?\n ', '', t); return dict(l.split(': ', 1) for l in t.splitlines() if ': ' in l)
def get(url): return urllib.request.urlopen(url, timeout=120).read()
def versions(n):
    h = get(f'{M}/{n}/').decode(); return sorted({v for v in re.findall(r'href="([0-9][^"/]*)/"', h)}, key=lambda v: [int(x) if x.isdigit() else 0 for x in re.split(r'[.\-]', v)])
done = {}
def fetch(n):
    if n in done: return
    for v in reversed(versions(n)):
        try: data = get(f'{M}/{n}/{v}/{n}.hpi')
        except Exception: continue
        m = manifest(data)
        if ver(m.get('Jenkins-Version', '1')) <= CORE: break
    open(f'{D}/{n}.jpi', 'wb').write(data); done[n] = m.get('Plugin-Version'); print(n, done[n], m.get('Jenkins-Version'), flush=True)
    for dep in (m.get('Plugin-Dependencies') or '').split(','):
        if dep and 'resolution:=optional' not in dep: fetch(dep.split(':')[0].strip())
for n in sys.argv[1:]: fetch(n)
print(len(done), 'plugins')
