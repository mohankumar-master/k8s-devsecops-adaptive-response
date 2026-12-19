"""Severity-tiered actions: MINOR -> contain in place (drop the dominant source on the node and close its sockets in the pod),
MODERATE -> isolate the pod with a NetworkPolicy that admits only known clients on the service ports, SEVERE -> migrate the pod to a
safe worker with a verified handover of its hash-chained log (the new pod starts from the clean image, so in-container processes are left behind)."""
import json, subprocess, time, collections, random, threading, sys, pathlib, os
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import migrate as mig
NS = 'mig'; NODES = ('node-a', 'node-b', 'node-c')
TIER = {'httpflood': 'minor', 'slowconn': 'minor', 'portscan': 'moderate', 'synflood-low': 'moderate', 'synflood-high': 'severe', 'miner': 'severe'}
ACTION = {'minor': 'contain', 'moderate': 'isolate', 'severe': 'migrate'}
def npid(n): return subprocess.run(['docker', 'inspect', '-f', '{{.State.Pid}}', n], capture_output=True, text=True).stdout.strip()
def nsx(n, *a): return subprocess.run(['nsenter', '-t', npid(n), '-n'] + list(a), capture_output=True, text=True)
def offender(node, podip):
    c = collections.Counter()
    for l in nsx(node, 'conntrack', '-L', '-p', 'tcp').stdout.splitlines():
        if 'TIME_WAIT' in l or 'CLOSE' in l: continue
        f = {}
        for x in l.split():
            if '=' in x:
                k, v = x.split('=', 1)
                if k in ('src', 'dst', 'dport') and k not in f: f[k] = v
        if (f.get('dport') == '30080' or f.get('dst') == podip) and not f['src'].startswith('10.42.'): c[f['src']] += 1
    tot = sum(c.values())
    if not tot: return None, 0, 0
    src, n = c.most_common(1)[0]
    return (src if n >= 20 and n / tot >= 0.5 else None), n, tot
def pod_pid(podip):
    for p in subprocess.run(['pgrep', '-f', 'gunicorn.*shop:app'], capture_output=True, text=True).stdout.split():
        if podip + '/' in subprocess.run(['nsenter', '-t', p, '-n', 'ip', '-4', '-o', 'addr', 'show', 'eth0'], capture_output=True, text=True).stdout: return p
def contain(node, podip, **_):
    src, n, tot = offender(node, podip); killed = 0
    if src:
        nsx(node, 'iptables', '-I', 'FORWARD', '1', '-s', src, '-m', 'comment', '--comment', 'ci-contain', '-j', 'DROP'); nsx(node, 'conntrack', '-D', '-s', src)
        p = pod_pid(podip)
        if p:
            killed = subprocess.run(['nsenter', '-t', p, '-n', 'ss', '-Htn', 'dst', src], capture_output=True, text=True).stdout.count('\n')
            subprocess.run(['nsenter', '-t', p, '-n', 'ss', '-K', '-tn', 'dst', src], capture_output=True)
        return dict(action='contain', ok=True, src=src, flows=n, total=tot, sockets_closed=killed)
    r = isolate(); r.update(action='contain->isolate', note='no dominant source', flows=n, total=tot); return r
ALLOW = ['172.17.0.1/32', '10.42.0.0/16', '192.0.2.2/32']
def isolate(**_):
    np_ = dict(apiVersion='networking.k8s.io/v1', kind='NetworkPolicy', metadata=dict(name='ci-isolate'), spec=dict(podSelector=dict(matchLabels=dict(app='shop')), policyTypes=['Ingress'],
               ingress=[{'from': [{'ipBlock': {'cidr': c}} for c in ALLOW], 'ports': [{'protocol': 'TCP', 'port': 8080}, {'protocol': 'TCP', 'port': 9090}]}]))
    r = subprocess.run(['k3s', 'kubectl', '-n', NS, 'apply', '-f', '-'], input=json.dumps(np_), text=True, capture_output=True)
    return dict(action='isolate', ok=r.returncode == 0)
def migrate(node, podip, **_):
    T = mig.migrate(node, [node], random.Random(), open('/dev/null', 'w'))
    # return the victim node to the pool after 30 s without keeping this process (or the Jenkins build) alive
    subprocess.Popen(['sh', '-c', f'sleep 30; k3s kubectl uncordon {node}'], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     env=dict(os.environ, JENKINS_NODE_COOKIE='dontKillMe', BUILD_ID='dontKillMe'))
    return dict(action='migrate', ok=T['ok'], target=T['target'], handover={k: T[k] for k in T if k.startswith('t_') or k in ('n_drain', 'bytes', 'lost')})
def respond(family, node, podip):
    tier = TIER.get(family, 'moderate'); t0 = time.time()
    r = {'contain': contain, 'isolate': isolate, 'migrate': migrate}[ACTION[tier]](node=node, podip=podip)
    r.update(family=family, tier=tier, t_action_start=t0, t_action_end=time.time()); return r
def restore():
    """undo every response so that the next experiment starts from a clean state"""
    for n in NODES:
        for rule in nsx(n, 'iptables', '-S', 'FORWARD').stdout.splitlines():
            if 'ci-contain' in rule: nsx(n, 'iptables', *rule.replace('-A ', '-D ', 1).split())
        subprocess.run(['k3s', 'kubectl', 'uncordon', n], capture_output=True)
    r = subprocess.run(['k3s', 'kubectl', '-n', NS, 'delete', 'networkpolicy', 'ci-isolate', '--ignore-not-found'], capture_output=True, text=True)
    if 'deleted' in r.stdout: time.sleep(8)
if __name__ == '__main__':
    import argparse
    a = argparse.ArgumentParser(); a.add_argument('--family'); a.add_argument('--node'); a.add_argument('--podip'); a.add_argument('--event'); a.add_argument('--out', default='results/responses.jsonl'); a = a.parse_args()
    if not a.family or a.family not in TIER: sys.exit(f'unknown attack family {a.family!r}: nothing done')
    r = respond(a.family, a.node, a.podip); r['event'] = a.event; r['mode'] = 'jenkins'
    import os; r['jenkins_build'] = os.environ.get('BUILD_NUMBER')
    open(a.out, 'a').write(json.dumps(r) + '\n'); print(json.dumps(r))
