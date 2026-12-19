"""No-response control: the same attacks and benign load as attacks.py, with no monitor running, so that the symptoms an
unanswered attack leaves on the serving pod can be compared with the symptoms left after each response tier."""
import json, sys, time, threading, subprocess, random, pathlib, os
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import attacks as A, japi
from client import run as client_run
RES = A.RES
def one(family, rep, tag, seed, at=12):
    A.actions.restore(); A.ensure_home(tag); A.flush(); time.sleep(4)
    ip = json.loads(subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'get', 'svc', 'shop', '-o', 'json'], capture_output=True, text=True).stdout)['spec']['clusterIP']
    clog = RES / f'client_{family}_none_{rep}.jsonl'; acked = []
    th = threading.Thread(target=client_run, args=(ip, 80, 20, 75, dict(item=0.6, order=0.4), str(clog), seed, 3.0, acked), daemon=True); th.start()
    time.sleep(20); rec = dict(family=family, mode='none', rep=rep, t_onset=time.time()); pr = A.ATT[family](45, seed)
    time.sleep(at); rec['residual'] = A.residual()            # same sampling instant as a typical post-response check
    time.sleep(max(0, 45 - at - 5)); rec['t_attack_end'] = time.time()
    for p in pr: A.stop(p)
    if family == 'miner': subprocess.run(['k3s', 'kubectl', '-n', 'mig', 'exec', 'deploy/shop', '--', 'pkill', '-f', 'hashlib'], capture_output=True)
    th.join(80); rec['acked'] = len(acked)
    open(RES / 'baseline.jsonl', 'a').write(json.dumps(rec) + '\n'); print(family, rep, rec['residual'], flush=True)
if __name__ == '__main__':
    tag = sys.argv[1]; reps = int(sys.argv[2]); fams = list(A.ATT); rnd = random.Random(5); k = 0; A.deploy.load(tag)
    for b in japi.get('/job/monitor/api/json?tree=builds[number,building]')['builds']:
        if b['building']: japi.stop('monitor', b['number'])
    for rep in range(reps):
        o = fams[:]; rnd.shuffle(o)
        for f in o: one(f, rep, tag, 900 + k); k += 1
    A.actions.restore(); print('BASELINE DONE', flush=True)
