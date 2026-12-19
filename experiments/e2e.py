"""End-to-end runs driven entirely by Jenkins: the 'ci' job builds, scans, gates and deploys a fresh image and then starts the
'monitor' job; a severe attack is launched once the monitor has armed, and the 'respond' job migrates the pod. The timeline of
every stage is recorded from the Jenkins REST API and the monitor's event log."""
import json, sys, time, threading, subprocess, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import attacks as A, japi
from client import run as client_run
RES = A.RES
def running(job): return [b['number'] for b in japi.get(f'/job/{job}/api/json?tree=builds[number,building]')['builds'] if b['building']]
def one(k, family, variant='v1-noble-patched'):
    for n in running('monitor'): japi.stop('monitor', n)
    time.sleep(3); A.actions.restore()
    rec = dict(k=k, family=family, variant=variant, t_submit=time.time())
    num = japi.number(japi.start('ci', VARIANT=variant, ARM_MONITOR='true')); b = japi.wait('ci', num)
    rec.update(ci_build=num, ci_result=b['result'], ci_start=b['timestamp'] / 1000, ci_end=(b['timestamp'] + b['duration']) / 1000,
               stages={s['name']: dict(start=s['startTimeMillis'] / 1000, dur=s['durationMillis'] / 1000, status=s['status']) for s in japi.stages('ci', num)['stages']})
    if b['result'] != 'SUCCESS': open(RES / 'e2e.jsonl', 'a').write(json.dumps(rec) + '\n'); return
    t0 = time.time()
    while time.time() - t0 < 60 and not running('monitor'): time.sleep(0.5)
    rec['monitor_build'] = (running('monitor') or [None])[0]; rec['t_monitor'] = time.time()
    ip = json.loads(subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'get', 'svc', 'shop', '-o', 'json'], capture_output=True, text=True).stdout)['spec']['clusterIP']
    acked = []; th = threading.Thread(target=client_run, args=(ip, 80, 20, 75, dict(item=0.6, order=0.4), str(RES / f'client_e2e_{k}.jsonl'), 1100 + k, 3.0, acked), daemon=True); th.start()
    time.sleep(20); rec['t_onset'] = time.time(); pr = A.ATT[family](45, 1100 + k); ev = None
    while time.time() - rec['t_onset'] < 150:
        E = [e for e in A.events_after(rec['t_onset'], 'jenkins') if 't_done' in e]
        if E: ev = E[0]; break
        time.sleep(0.5)
    time.sleep(8)
    for p in pr: A.stop(p)
    if family == 'miner': subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'exec', 'deploy/shop', '--', 'pkill', '-f', 'hashlib'], capture_output=True)
    th.join(80); rec['event'] = ev; rec['acked'] = len(acked)
    try:
        import urllib.request
        fin = json.loads(urllib.request.urlopen(f'http://{ip}/export', timeout=10).read()); hs = {r[5] for r in fin}; rec['lost'] = sum(1 for h in acked if h not in hs)
    except Exception as e: rec['final_err'] = repr(e)[:200]
    if ev:
        r = [json.loads(l) for l in open(RES / 'responses.jsonl')]; rec['response'] = next((x for x in r if x.get('event') == ev['id']), None)
    open(RES / 'e2e.jsonl', 'a').write(json.dumps(rec) + '\n'); print(k, family, rec.get('ci_result'), ev and ev['family'], rec.get('response', {}) and rec['response'].get('action'), rec.get('lost'), flush=True)
if __name__ == '__main__':
    fams = sys.argv[1].split(','); reps = int(sys.argv[2]); k = 0
    for r in range(reps):
        for f in fams: one(k, f); k += 1
    for n in running('monitor'): japi.stop('monitor', n)
    A.actions.restore(); print('E2E DONE', flush=True)
