"""Monitor stage: samples the network namespace and the PID namespace of the protected pod once per second, classifies a confirmed
attack and hands it to the response. In 'jenkins' mode the response runs as a separate parameterized Jenkins job; in 'inline' mode the
monitor build executes it itself (used to measure the orchestration overhead)."""
import os, time, json, sys, argparse, base64, urllib.request, urllib.parse, pathlib, statistics, uuid
sys.path.insert(0, str(pathlib.Path(__file__).parent))
HZ = os.sysconf('SC_CLK_TCK')
def ns(p, k):
    try: return os.readlink(f'/proc/{p}/ns/{k}')
    except Exception: return None
def find():
    """(anchor pid, pid namespace, node, pod ip) of the serving pod; when two pods exist during a move, the one whose log is not drained"""
    c = []
    for p in os.listdir('/proc'):
        if not p.isdigit(): continue
        try:
            cmd = open(f'/proc/{p}/cmdline', 'rb').read()
            if b'gunicorn' not in cmd or b'shop:app' not in cmd: continue
            env = dict(x.split(b'=', 1) for x in open(f'/proc/{p}/environ', 'rb').read().split(b'\0') if b'=' in x)
            pns = ns(p, 'pid')
            if any(x[1] == pns for x in c): continue
            ip = os.popen(f'nsenter -t {p} -n ip -4 -o addr show eth0').read().split()[3].split('/')[0]
            c.append((int(p), pns, env.get(b'NODE', b'').decode(), ip, os.stat(f'/proc/{p}').st_ctime))
        except Exception: pass
    return max(c, key=lambda x: x[4]) if c else None
def kv(path, sect):
    L = [l.split() for l in open(path) if l.startswith(sect)]; o = {}
    for i in range(0, len(L), 2): o.update(dict(zip(L[i][1:], map(int, L[i + 1][1:]))))
    return o
def sample(pid, pns):
    pids = [int(p) for p in os.listdir('/proc') if p.isdigit() and ns(p, 'pid') == pns]; cpu = 0
    for p in pids:
        try: st = open(f'/proc/{p}/stat').read().rsplit(')', 1)[1].split(); cpu += int(st[11]) + int(st[12])
        except Exception: pass
    snmp = kv(f'/proc/{pid}/net/snmp', 'Tcp:'); ext = kv(f'/proc/{pid}/net/netstat', 'TcpExt:'); syn = est = 0
    for l in open(f'/proc/{pid}/net/tcp').readlines()[1:]:
        f = l.split()
        if f[1].endswith(':1F90'):
            if f[3] == '03': syn += 1
            elif f[3] == '01': est += 1
    return dict(t=time.time(), cpu=cpu / HZ, nproc=len(pids), ck=ext.get('SyncookiesSent', 0), rst=snmp['OutRsts'], passive=snmp['PassiveOpens'], syn=syn, est=est)
def classify(win, base_nproc):
    """win: list of per-second rate dicts, newest last; returns (family, evidence) once the confirmation rule holds"""
    last = lambda k, n: [w[k] for w in win[-n:]] if len(win) >= n else None
    ck = last('ck', 2)
    if ck and min(ck) >= 50: return ('synflood-high' if statistics.median(ck) >= 2500 else 'synflood-low'), dict(cookies_per_s=ck)
    rst = last('rst', 2)
    if rst and min(rst) >= 300: return 'portscan', dict(rst_per_s=rst)
    cpu, npr, est = last('cpu', 3), last('nproc', 3), last('est', 3)
    if cpu and min(npr) > base_nproc and min(cpu) >= 0.3: return 'miner', dict(cpu=cpu, nproc=npr)
    if est and min(est) >= 150: return 'slowconn', dict(estab=est)
    if cpu and min(cpu) >= 0.4 and min(est) >= 20: return 'httpflood', dict(cpu=cpu, estab=est)
    return None, None
class Jenkins:
    def __init__(s, url, user, token): s.url = url.rstrip('/'); s.auth = 'Basic ' + base64.b64encode(f'{user}:{token}'.encode()).decode()
    def req(s, path, data=None):
        r = urllib.request.Request(s.url + path, data=data, headers={'Authorization': s.auth}, method='POST' if data is not None else 'GET')
        return urllib.request.urlopen(r, timeout=10)
    def trigger(s, job, params):
        r = s.req(f'/job/{job}/buildWithParameters?' + urllib.parse.urlencode(params), b''); return r.headers.get('Location')
    def wait(s, queue_url, limit=300):
        t0 = time.time(); num = None
        while time.time() - t0 < limit:
            q = json.load(s.req(urllib.parse.urlparse(queue_url).path + 'api/json'))
            if q.get('executable'): num = q['executable']['number']; break
            time.sleep(0.25)
        while time.time() - t0 < limit:
            b = json.load(s.req(f'/job/respond/{num}/api/json?tree=building,result,timestamp,duration'))
            if not b['building']: return num, b
            time.sleep(0.5)
        return num, None
def main():
    a = argparse.ArgumentParser(); a.add_argument('--mode', default='jenkins'); a.add_argument('--jenkins', default='http://127.0.0.1:8080'); a.add_argument('--out', default='results/events.jsonl')
    a.add_argument('--max-events', type=int, default=10**9); a = a.parse_args()
    J = Jenkins(a.jenkins, os.environ.get('JUSER', ''), os.environ.get('JTOKEN', '')) if a.mode.startswith('jenkins') else None
    out = open(a.out, 'a', buffering=1); events = 0; need_clean = 0
    while events < a.max_events:
        tgt = find()
        if not tgt: time.sleep(1); continue
        pid, pns, node, ip, _ = tgt; prev = None; win = []; base = []; clean = 0
        print(f'armed on {node} {ip}', flush=True)
        while True:
            try: s = sample(pid, pns)
            except Exception: break                                  # the pod went away: re-attach
            if prev:
                dt = s['t'] - prev['t']; r = dict(cpu=(s['cpu'] - prev['cpu']) / dt, nproc=s['nproc'], ck=(s['ck'] - prev['ck']) / dt, rst=(s['rst'] - prev['rst']) / dt, est=s['est'], syn=s['syn'])
                win = (win + [r])[-5:]
                if len(base) < 5: base.append(s['nproc']); prev = s; time.sleep(1); continue
                fam, evd = classify(win, max(base))
                if need_clean:                                       # after a response, re-arm only after ten consecutive clean seconds
                    need_clean = need_clean - 1 if not fam else 10; prev = s; time.sleep(max(0, 1 - (time.time() - s['t']))); continue
                if fam:
                    ev = dict(id=uuid.uuid4().hex[:10], family=fam, evidence=evd, node=node, podip=ip, t_confirm=time.time(), mode=a.mode)
                    if a.mode.startswith('jenkins'):
                        prm = dict(FAMILY=fam, NODE=node, PODIP=ip, EVENT=ev['id'])
                        if a.mode == 'jenkins0': prm['delay'] = '0sec'             # skip the default quiet period of the job
                        ev['t_trigger'] = time.time(); q = J.trigger('respond', prm); ev['queue'] = q
                        num, b = J.wait(q); ev['t_done'] = time.time(); ev['build'] = num
                        if b: ev.update(build_start=b['timestamp'] / 1000, build_duration=b['duration'] / 1000, result=b['result'])
                    else:
                        import actions; r = actions.respond(fam, node, ip); ev['t_done'] = time.time(); ev['response'] = r
                    out.write(json.dumps(ev) + '\n'); print(json.dumps(ev), flush=True); events += 1; need_clean = 10
                    break                                            # re-attach (the pod may have moved) and re-arm with a fresh baseline
            prev = s; time.sleep(max(0, 1 - (time.time() - s['t'])))
        time.sleep(2)
if __name__ == '__main__': main()
