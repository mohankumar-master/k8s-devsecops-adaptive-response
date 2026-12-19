"""Attack-response experiment: for every attack family and every dispatch mode (separate Jenkins job or inline in the monitor), start the
monitor in Jenkins, launch the attack against the deployed service under benign load, and record detection, dispatch, action and client impact."""
import json, os, signal, subprocess, sys, threading, time, pathlib, random
ROOT = pathlib.Path(__file__).resolve().parents[1]; sys.path[:0] = [str(ROOT / 'experiments'), str(ROOT / 'respond'), str(ROOT / 'pipeline'), str(ROOT / 'tools')]
import japi, actions, deploy, detect
from client import run as client_run
RES = pathlib.Path(os.environ.get('RESULTS', '/work7/results')); V, P = '172.17.0.2', '30080'
def sh(*a, ns=False): return subprocess.Popen((['ip', 'netns', 'exec', 'atk'] if ns else []) + list(a), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, cwd=str(ROOT / 'tools'))
def stop(p):
    try: os.killpg(p.pid, signal.SIGTERM)
    except Exception: pass
def podip(): return json.loads(subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'get', 'pods', '-l', 'app=shop', '-o', 'json'], capture_output=True, text=True).stdout)['items'][0]['status']['podIP']
ATT = {
 'httpflood':     lambda d, s: [sh('ab', '-q', '-k', '-c', '60', '-t', str(d), '-n', '100000000', '-s', '3', f'http://{V}:{P}/search?q=flood', ns=True)],
 'slowconn':      lambda d, s: [sh('python3', 'slowloris.py', V, P, '300', str(d), ns=True)],
 'portscan':      lambda d, s: [sh('sh', '-c', f'end=$(($(date +%s)+{int(d)})); while [ $(date +%s) -lt $end ]; do nmap -sS -Pn -n -p- --min-rate 3000 --max-retries 0 -T4 {podip()} >/dev/null 2>&1; done', ns=True)],
 'synflood-low':  lambda d, s: [sh('./synf', V, P, '1000', str(d), '10', '64', '0', '0', '0', str(s))],
 'synflood-high': lambda d, s: [sh('./synf', V, P, '4000', str(d), '10', '64', '0', '0', '0', str(s))],
 'miner':         lambda d, s: [sh('k3s', 'kubectl', '-n', 'mig', 'exec', 'deploy/shop', '--', 'python3', '-c', f"import time,hashlib\nt=time.time();h=b''\nwhile time.time()-t<{d}: h=hashlib.sha256(h).digest()")],
}
def flush():
    for n in ('node-a', 'node-b', 'node-c'):
        subprocess.run(['nsenter', '-t', actions.npid(n), '-n', 'conntrack', '-F'], capture_output=True)
def events_after(t, mode):
    f = RES / 'events.jsonl'
    if not f.exists(): return []
    return [e for e in map(json.loads, open(f)) if e['t_confirm'] > t and e['mode'] == mode]
def ensure_home(tag):
    pods = json.loads(subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'get', 'pods', '-l', 'app=shop', '-o', 'json'], capture_output=True, text=True).stdout)['items']
    if len(pods) != 1 or pods[0]['spec']['nodeName'] != 'node-a' or not pods[0]['spec']['containers'][0]['image'].endswith(tag): deploy.deploy(tag); deploy.smoke()
def residual(sec=5):
    tgt = detect.find()
    if not tgt: return None
    pid, pns, node, ip, _ = tgt
    try:
        a = detect.sample(pid, pns); time.sleep(sec); b = detect.sample(pid, pns); dt = b['t'] - a['t']
        return dict(node=node, cpu=(b['cpu'] - a['cpu']) / dt, ck=(b['ck'] - a['ck']) / dt, rst=(b['rst'] - a['rst']) / dt, est=b['est'], nproc=b['nproc'])
    except Exception as e: return dict(err=repr(e)[:100])
def monitor(mode):
    for b in japi.get('/job/monitor/api/json?tree=builds[number,building]')['builds']:
        if b['building']: japi.stop('monitor', b['number']); time.sleep(3)
    n = japi.number(japi.start('monitor', MODE=mode, MAX_EVENTS='1000000')); return n
def one(family, mode, rep, tag, seed):
    actions.restore(); ensure_home(tag); flush(); time.sleep(4)
    ip = json.loads(subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'get', 'svc', 'shop', '-o', 'json'], capture_output=True, text=True).stdout)['spec']['clusterIP']
    clog = RES / f'client_{family}_{mode}_{rep}.jsonl'; acked = []
    th = threading.Thread(target=client_run, args=(ip, 80, 20, 75, dict(item=0.6, order=0.4), str(clog), seed, 3.0, acked), daemon=True); th.start()
    time.sleep(20)                                              # monitor baseline and re-arm period
    rec = dict(family=family, mode=mode, rep=rep, t_onset=time.time()); pr = ATT[family](45, seed)
    ev = None; t_lim = time.time() + 150
    while time.time() < t_lim:
        E = [e for e in events_after(rec['t_onset'], mode) if 't_done' in e]
        if E: ev = E[0]; break
        time.sleep(0.5)
    if ev:                                                      # residual symptoms on the serving pod 3-8 s after the response finished
        time.sleep(3); rec['residual'] = residual()
    time.sleep(5); rec['t_attack_end'] = time.time()
    for p in pr: stop(p)
    if family == 'miner': subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'exec', 'deploy/shop', '--', 'pkill', '-f', 'hashlib'], capture_output=True)
    th.join(80); rec['event'] = ev; rec['acked'] = len(acked)
    try:
        u = f'http://{ip}'; import urllib.request
        fin = json.loads(urllib.request.urlopen(u + '/export', timeout=10).read()); hs = {r[5] for r in fin}
        rec['lost'] = sum(1 for h in acked if h not in hs); rec['verify'] = json.loads(urllib.request.urlopen(u + '/verify', timeout=5).read())
    except Exception as e: rec['final_err'] = repr(e)[:200]
    if ev and ev['mode'].startswith('jenkins') and ev.get('build'):
        r = [json.loads(l) for l in open(RES / 'responses.jsonl')] if (RES / 'responses.jsonl').exists() else []
        rec['response'] = next((x for x in r if x.get('event') == ev['id']), None)
    open(RES / 'attacks.jsonl', 'a').write(json.dumps(rec) + '\n')
    print(family, mode, rep, ev and ev['family'], ev and round(ev['t_confirm'] - rec['t_onset'], 2), ev and round(ev['t_done'] - ev['t_confirm'], 2), rec.get('lost'), flush=True)
if __name__ == '__main__':
    tag = sys.argv[1]; reps = int(sys.argv[2]); fams = sys.argv[3].split(',') if len(sys.argv) > 3 else list(ATT); modes = sys.argv[4].split(',') if len(sys.argv) > 4 else ['jenkins', 'jenkins0', 'inline']
    rnd = random.Random(11); k = 0; deploy.load(tag)      # re-import the tested image on every worker and keep it warm
    for mode in modes:
        mon = monitor(mode); time.sleep(5)
        for rep in range(reps):
            order = fams[:]; rnd.shuffle(order)
            for f in order: one(f, mode, rep, tag, 700 + k); k += 1
        japi.stop('monitor', mon)
    actions.restore(); print('ATTACKS DONE', flush=True)
