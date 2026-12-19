"""Attack-triggered migration controller: cordon, choose a target from the pool, hand over the hash-chained log, verify."""
import json, random, subprocess, time, urllib.request
K = ['k3s', 'kubectl', '-n', 'mig']
def kc(*a, inp=None):
    r = subprocess.run(K + list(a), input=inp, capture_output=True, text=True); return r.stdout
def kj(*a): return json.loads(kc(*a, '-o', 'json'))
def http(url, data=None, method=None, timeout=10):
    rq = urllib.request.Request(url, data=data, method=method or ('POST' if data is not None else 'GET'), headers={'Content-Type': 'application/json'} if data is not None else {})
    with urllib.request.urlopen(rq, timeout=timeout) as r: return r.read()
def pods():
    return [p for p in kj('get', 'pods', '-l', 'app=shop')['items'] if not p['metadata'].get('deletionTimestamp')]
def current():
    P = [p for p in pods() if any(c['type'] == 'Ready' and c['status'] == 'True' for c in p['status'].get('conditions', []))]
    return P[0] if P else None
def workers():
    N = json.loads(subprocess.run(['k3s', 'kubectl', 'get', 'nodes', '-o', 'json'], capture_output=True, text=True).stdout)['items']
    out = []
    for n in N:
        name = n['metadata']['name']
        if 'node-role.kubernetes.io/control-plane' in n['metadata'].get('labels', {}): continue
        ready = any(c['type'] == 'Ready' and c['status'] == 'True' for c in n['status']['conditions'])
        out.append((name, ready and not n['spec'].get('unschedulable')))
    return out
def choose(victim, history, rnd):
    """Moving-target choice: any healthy worker except the victim; recently used hosts get a lower weight."""
    cand = [n for n, ok in workers() if ok and n != victim]
    if not cand: return None
    w = [1.0 / (1 + 2 * history[-3:].count(n)) for n in cand]
    return rnd.choices(cand, weights=w)[0]
def migrate(victim, history, rnd, log, inplace=False):
    T = {'t_confirm': time.time()}
    old = current(); T['old_ready'] = old is not None
    if old is None: old = [p for p in pods() if p['status'].get('podIP')][0]   # flood can make the pod NotReady; it still holds the state
    oip = old['status']['podIP']; T['old_pod'] = old['metadata']['name']
    if not inplace: subprocess.run(['k3s', 'kubectl', 'cordon', victim], capture_output=True)
    T['t_cordon'] = time.time()
    tgt = victim if inplace else None
    for _ in range(5):                                   # the API server can be slow under load; never patch without a target
        tgt = tgt or choose(victim, history, rnd)
        if tgt: break
        time.sleep(1)
    if not tgt: raise RuntimeError('no healthy target node')
    T['target'] = tgt; T['victim'] = victim; T['inplace'] = inplace
    d = json.loads(http(f'http://{oip}:9090/drain', b'')); T['t_drain'] = time.time(); T['n_drain'] = d['n']; T['head_drain'] = d['head']
    patch = {'spec': {'template': {'metadata': {'annotations': {'mtd/ts': str(time.time())}}, 'spec': {'nodeSelector': {'kubernetes.io/hostname': tgt},
             'containers': [{'name': 'shop', 'env': [{'name': 'RESTORE', 'value': '1'}, {'name': 'NODE', 'valueFrom': {'fieldRef': {'fieldPath': 'spec.nodeName'}}}]}]}}}}
    kc('patch', 'deployment', 'shop', '--type', 'strategic', '-p', json.dumps(patch)); T['t_patch'] = time.time()
    new = None
    while time.time() - T['t_patch'] < 120:
        for p in pods():
            if p['metadata']['name'] != T['old_pod'] and p['spec'].get('nodeName') == tgt and p['status'].get('podIP'):
                try: http(f"http://{p['status']['podIP']}:9090/health", timeout=1); new = p; break
                except Exception: pass
        if new: break
        time.sleep(0.2)
    if new is None: raise RuntimeError('new pod did not answer within 120 s: ' + json.dumps([(p['metadata']['name'], p['spec'].get('nodeName'), p['status'].get('phase'), p['status'].get('podIP')) for p in pods()]))
    T['t_running'] = time.time(); nip = new['status']['podIP']; T['new_pod'] = new['metadata']['name']
    body = http(f'http://{oip}:9090/export'); T['bytes'] = len(body); T['t_export'] = time.time()
    r = json.loads(http(f'http://{nip}:9090/import', body)); T['t_import'] = time.time(); T['import'] = r
    while time.time() - T['t_import'] < 120:
        P = pods()
        if len(P) == 1 and P[0]['metadata']['name'] == T['new_pod'] and any(c['type'] == 'Ready' and c['status'] == 'True' for c in P[0]['status'].get('conditions', [])): break
        time.sleep(0.2)
    T['t_ready'] = time.time()
    v = json.loads(http(f'http://{nip}:9090/verify')); s = json.loads(http(f'http://{nip}:9090/stats'))
    a = json.loads(http(f"http://{nip}:9090/at?i={T['n_drain'] - 1}"))
    T['verify'] = v; T['head_at_drain_index'] = a['h']; T['n_new'] = s['n']; T['node_new'] = s['node']
    T['ok'] = v['ok'] and a['h'] == T['head_drain'] and s['node'] == tgt
    T['t_verified'] = time.time(); history.append(tgt)
    log.write(json.dumps(T) + '\n'); log.flush(); return T
def uncordon(n): subprocess.run(['k3s', 'kubectl', 'uncordon', n], capture_output=True)
