"""Stage SCAN: replay the image layers, check package-file digests (dpkg md5sums and Python RECORD files) and match the installed
packages with Ubuntu and PyPA advisories enriched with NVD vectors and the CISA KEV catalogue."""
import json, gzip, tarfile, hashlib, subprocess, re, os, sys, base64, csv, io, collections, time, functools, tempfile, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from abg_model import cvss, alpha, beta, parse
ADV = pathlib.Path(__file__).resolve().parents[1] / 'data' / 'advisories'
PRE = ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'PYTHONSTARTUP', 'BASH_ENV')
exec(open(pathlib.Path(__file__).with_name('evidence_core.py')).read())
REL = {'focal': '20.04', 'jammy': '22.04', 'noble': '24.04'}
def scan(tag):
    db = DB(); t0 = time.time()
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, 'img.tar'); subprocess.run(['docker', 'save', '-o', p, tag], check=True)
        tf = tarfile.open(p); m = json.load(tf.extractfile('manifest.json'))[0]; cfg = json.load(tf.extractfile(m['Config']))
        ls = [layer(tf, b, dd) for b, dd in zip(m['Layers'], cfg['rootfs']['diff_ids'])]; fs = replay(ls)
    t1 = time.time(); ev, pk, own = analyse(fs, cfg)
    osr = dict(re.findall(r'^(\w+)=\"?([^\"\n]*)', open_text(fs, 'etc/os-release') or open_text(fs, 'usr/lib/os-release') or '', re.M))
    rel = osr.get('VERSION_ID', ''); f = db.match(rel, pk); F = []
    for (c, src), x in f.items():
        n = db.n.get(c); vec = n[3] if n else None; kev = c in db.kev
        F.append(dict(cve=c, package=src, kind=x[0], installed=x[1], fixed=x[2], vector=vec, cvss=cvss(vec)[2] if vec else None, kev=kev,
                      alpha=alpha(vec, n[6] if n else False, kev)[1], binaries=x[4]))
    return dict(tag=tag, release=rel, packages=len(pk), files=ev['files'], beta=beta(ev), tamper=dict(mismatch=ev['mismatch'][:20], orphan=ev['orphan'][:20], env=ev['env'], suid=ev['suid']),
                findings=F, n_findings=len(F), n_fixable=sum(1 for x in F if x['fixed']), seconds_read=t1 - t0, seconds_total=time.time() - t0)
if __name__ == '__main__':
    r = scan(sys.argv[1]); json.dump(r, open(sys.argv[2] if len(sys.argv) > 2 else 'scan.json', 'w'), indent=1)
    print(json.dumps({k: r[k] for k in ('tag', 'release', 'packages', 'beta', 'n_findings', 'n_fixable', 'seconds_total')}))
