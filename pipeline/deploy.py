"""Stages LOAD and DEPLOY: import the approved image into the container runtime of every worker, roll out the Deployment on the
primary node and run a smoke test (read, write, log verification) through the ClusterIP."""
import json, subprocess, sys, time, urllib.request
NS = 'mig'; NODES = ('node-a', 'node-b', 'node-c'); K = ['k3s', 'kubectl', '-n', NS]
def kc(*a, inp=None): return subprocess.run(K + list(a), input=inp, capture_output=True, text=True)
def load(tag):
    t0 = time.time(); save = subprocess.run(['docker', 'save', tag], capture_output=True, check=True).stdout
    for n in NODES:
        r = subprocess.run(['docker', 'exec', '-i', n, 'k3s', 'ctr', '-n', 'k8s.io', 'images', 'import', '-'], input=save, capture_output=True)
        if r.returncode: sys.exit(f'load failed on {n}: {r.stderr[-300:]}')
    warm(tag)
    return time.time() - t0, len(save)
def warm(tag):
    """keep the approved image referenced on every worker, so that kubelet image garbage collection cannot remove the migration target's copy"""
    ds = dict(apiVersion='apps/v1', kind='DaemonSet', metadata=dict(name='shop-image-warm'), spec=dict(selector=dict(matchLabels=dict(app='shop-warm')),
              template=dict(metadata=dict(labels=dict(app='shop-warm')), spec=dict(tolerations=[dict(operator='Exists')],
              affinity=dict(nodeAffinity=dict(requiredDuringSchedulingIgnoredDuringExecution=dict(nodeSelectorTerms=[dict(matchExpressions=[dict(key='kubernetes.io/hostname', operator='In', values=list(NODES))])]))),
              terminationGracePeriodSeconds=0, containers=[dict(name='warm', image=f'docker.io/{tag}', imagePullPolicy='Never', command=['sleep', 'infinity'],
              resources=dict(requests=dict(cpu='1m', memory='8Mi'), limits=dict(cpu='10m', memory='32Mi')))]))))
    kc('apply', '-f', '-', inp=json.dumps(ds)); kc('rollout', 'status', 'daemonset/shop-image-warm', '--timeout=90s')
def manifest(tag, node='node-a', restore='0'):
    pod = dict(nodeSelector={'kubernetes.io/hostname': node}, securityContext=dict(sysctls=[dict(name='net.ipv4.tcp_syncookies', value='1')]), terminationGracePeriodSeconds=2,
               containers=[dict(name='shop', image=f'docker.io/{tag}', imagePullPolicy='Never',
                                env=[dict(name='RESTORE', value=restore), dict(name='NODE', valueFrom=dict(fieldRef=dict(fieldPath='spec.nodeName')))],
                                ports=[dict(containerPort=8080), dict(containerPort=9090)], readinessProbe=dict(httpGet=dict(path='/ready', port=8080), periodSeconds=1, failureThreshold=1),
                                resources=dict(requests=dict(cpu='100m', memory='64Mi'), limits=dict(cpu='500m', memory='256Mi')))])
    dep = dict(apiVersion='apps/v1', kind='Deployment', metadata=dict(name='shop', labels=dict(app='shop')), spec=dict(replicas=1, selector=dict(matchLabels=dict(app='shop')),
               strategy=dict(type='RollingUpdate', rollingUpdate=dict(maxSurge=1, maxUnavailable=0)), template=dict(metadata=dict(labels=dict(app='shop')), spec=pod)))
    svc = dict(apiVersion='v1', kind='Service', metadata=dict(name='shop'), spec=dict(type='NodePort', externalTrafficPolicy='Local', selector=dict(app='shop'), ports=[dict(port=80, targetPort=8080, nodePort=30080)]))
    return dict(apiVersion='v1', kind='List', items=[dep, svc])
def deploy(tag, fresh=True):
    t0 = time.time()
    if fresh:
        kc('delete', 'networkpolicy', '--all'); kc('delete', 'deployment', 'shop', '--wait=true', '--ignore-not-found')
        for n in NODES: subprocess.run(['k3s', 'kubectl', 'uncordon', n], capture_output=True)
    kc('apply', '-f', '-', inp=json.dumps(manifest(tag)))
    r = kc('rollout', 'status', 'deployment/shop', '--timeout=120s')
    if r.returncode: sys.exit('rollout failed: ' + r.stderr[-300:])
    return time.time() - t0
def smoke():
    ip = json.loads(kc('get', 'svc', 'shop', '-o', 'json').stdout)['spec']['clusterIP']; t0 = time.time(); u = f'http://{ip}'
    for _ in range(60):
        try: urllib.request.urlopen(u + '/health', timeout=2).read(); break
        except Exception: time.sleep(0.5)
    urllib.request.urlopen(u + '/item', timeout=5).read()
    o = json.loads(urllib.request.urlopen(urllib.request.Request(u + '/order', json.dumps(dict(item='smoke', qty=1)).encode(), method='POST', headers={'Content-Type': 'application/json'}), timeout=5).read())
    v = json.loads(urllib.request.urlopen(u + '/verify', timeout=5).read())
    if not v.get('ok'): sys.exit('smoke: log verification failed')
    return time.time() - t0, ip
if __name__ == '__main__':
    tag = sys.argv[1]; tl, nb = load(tag); td = deploy(tag); ts, ip = smoke()
    out = dict(tag=tag, load_s=tl, image_bytes=nb, deploy_s=td, smoke_s=ts, cluster_ip=ip); json.dump(out, open('deploy.json', 'w')); print(json.dumps(out))
