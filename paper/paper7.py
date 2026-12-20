import sys, json, re, statistics as st, collections
sys.path.insert(0, '/work7/paper')
from ilib import *
import base
from base import Diagram, CHART
from charts import bar_err
from refs7 import REF as REF0
exec(open('/work7/paper/text7.py').read())
import os; S = json.load(open(os.environ.get('SUMMARY', '/home/claude/k8s-devsecops-adaptive-response/results/summary.json')))
order = []
def C(t):
    def f(m):
        k = m.group(1); assert k in REF0, k
        if k not in order: order.append(k)
        return str(order.index(k) + 1)
    return re.sub(r'\[\{(\w+)\}\]', lambda m: '[' + f(m) + ']', t)
X = []; A = X.append
md = lambda v: st.median(v) if v else float('nan')
f1 = lambda v: f'{v:.1f}'; f2 = lambda v: f'{v:.2f}'
FAM = [('httpflood', 'HTTP flood'), ('slowconn', 'Slow connections'), ('portscan', 'Port scan'), ('synflood-low', 'SYN flood, 1,000 pkt/s'), ('synflood-high', 'SYN flood, 4,000 pkt/s'), ('miner', 'Cryptomining')]
FS = dict(FAM); TIER = {'httpflood': 'Minor', 'slowconn': 'Minor', 'portscan': 'Moderate', 'synflood-low': 'Moderate', 'synflood-high': 'Severe', 'miner': 'Severe'}
ACT = {'Minor': 'Contain', 'Moderate': 'Isolate', 'Severe': 'Migrate'}
MODES = [('jenkins', 'Jenkins job, quiet period'), ('jenkins0', 'Jenkins job, no quiet period'), ('inline', 'Inline in monitor')]
RUNS = S['attack_runs']; BL = S.get('baseline', []); E2 = S.get('e2e', [])
S1, S2 = S['scanner1'], S.get('scanner2', S['scanner1'])
def conf(s, k): return s['confusion'].get(k, 0)
nV = S1['n']; reps_ci = nV // 8
# ---- scan statistics per variant (first scanner run of each variant)
sc = {v: sorted(x, key=lambda r: r['build']) for v, x in S['scans'].items()}
def scan_of(v, ver):
    b1 = {b for b in range(4, 28)}
    L = [r for r in sc.get(v, []) if (r['build'] in b1) == (ver == 1)]
    return L
attack_n = len(RUNS); det = [x for x in RUNS if x['detected']]; corr = [x for x in det if x['cls'] == x['family']]
okr = [x for x in det if x.get('ok')]; lost_tot = sum(x['lost'] or 0 for x in RUNS)
def fam_runs(f, m=None): return [x for x in RUNS if x['family'] == f and (m is None or x['mode'] == m)]
def dly(f): return [x['t_detect'] for x in fam_runs(f) if x['detected']]
def mode_v(m, k): return [x[k] for x in RUNS if x['mode'] == m and k in x]
METRIC = {'httpflood': ('cpu', 'CPU (cores)'), 'slowconn': ('est', 'Established connections'), 'portscan': ('rst', 'Resets/s'), 'synflood-low': ('ck', 'SYN cookies/s'), 'synflood-high': ('ck', 'SYN cookies/s'), 'miner': ('cpu', 'CPU (cores)')}
def resid(f, rows):
    k = METRIC[f][0]; v = [r['residual'][k] for r in rows if r.get('residual') and k in r['residual']]; return md(v)
def cbad(rows, w): v = [r['client'][w][0] for r in rows if r.get('client') and r['client'][w][0] is not None]; return md(v)
blf = lambda f: [b for b in BL if b['family'] == f]
mig = [x for x in RUNS if x.get('action') == 'migrate' and x.get('handover')]
def hv(k1, k2): return [x['handover'][k2] - x['handover'][k1] for x in mig if k1 in x['handover'] and k2 in x['handover']]
# ============================================================ TEXT
TITLE = 'Experimental Evaluation of Jenkins-Orchestrated Docker Image Gating and Severity-Tiered Attack Response With Container Migration on a Multi-Node Kubernetes Cluster'
KEY = 'Container security, continuous integration and delivery, DevSecOps, Jenkins, Kubernetes, network policy, container migration, software supply chain, incident response'
q_med = S1['queued']['median']; dj = S['dispatch_by_mode']
ABS = (f'Continuous integration and delivery (CI/CD) pipelines decide which container images reach a cluster, yet the response to attacks on the deployed service usually runs outside the pipeline, without its audit trail and without measured latency. This article uses a single Jenkins installation as the control plane for the complete life cycle of a containerized service on a Kubernetes cluster with one control-plane node and three workers. A declarative pipeline builds the image, replays its layers to compare installed files with package records, matches packages against vulnerability advisories, blocks tamper evidence and fixable vulnerabilities of high exploitability, and deploys the image with smoke tests. A monitor pipeline reads counters of the pod\u2019s network and process namespaces once per second and classifies six attack families, and a parameterized response pipeline applies one of three tiers: containment of the offending source for minor attacks, isolation through a network policy for moderate attacks, and migration with a verified hash-chained log handover for severe attacks. In {nV} pipeline runs over eight image variants, the gate blocked every stale and tampered image; a false block of a patched image, caused by overlapping package and pip records, was removed by giving package records precedence. In {attack_n} attacks under benign load, {len(det)} were confirmed, {len(corr)} were assigned the correct family and severity with a median delay of {f1(md([x["t_detect"] for x in det]))} s, and no acknowledged write was lost. Dispatching the response as a Jenkins job added a median of {f1(dj["jenkins"]["median"])} s with the default quiet period and {f1(dj.get("jenkins0", dj["jenkins"])["median"])} s without it, compared with less than 10 ms for inline execution. Code, pipelines and data are publicly available.')
A(h1(1, 'Introduction', True))
for k, t in enumerate(INTRO): A(para(C(t), k == 0))
for t in CONTRIB: A(item(C(t)))
A(para(C('The rest of the article is organized as follows. Section II reviews related work, Section III presents the design of the pipelines, Section IV describes the testbed and the experiments, Section V reports the results, Section VI discusses the findings and limitations, and Section VII concludes the article.')))
A(h1(2, 'Related Work'))
for h, ps in RW.items():
    A(h2(h.split('. ', 1)[0], h.split('. ', 1)[1]))
    for k, t in enumerate(ps): A(para(C(t), k == 0))
hd, rows = TAB1
A(('wide', table('Comparison With Representative Studies', hd, [[C(c) for c in r] for r in rows], [17, 17, 17, 19, 16, 14], width=10040)))
# ---------------- design
A(h1(3, 'Design'))
A(h2('A', 'Threat Model and Goals'))
A(para(C('Two adversaries are considered. The first influences the image before it is deployed: a base image may be outdated, or a build step may alter packaged files, place an unpackaged executable on the search path or set an environment variable that preloads a library [{ghost}], [{ladisa}]. The second is external to the cluster and knows the NodePort of the service; it can flood the port with spoofed SYN segments, open many HTTP connections, hold connections with incomplete headers, scan the ports of the pod, or, after obtaining command execution inside the container, start a mining process [{wong}], [{jarkas}]. The control-plane node, the Jenkins server and the Kubernetes API are trusted, and attacks on Jenkins itself are out of scope; they are addressed by work on CI hardening [{koishy}], [{gu_ci}]. The goals are that no image with tamper evidence or with a fixable vulnerability of high exploitability is deployed, that each confirmed attack receives a response proportional to its severity within seconds, that no acknowledged client write is lost by a response, and that each decision is recorded by the CI system.'), True))
A(h2('B', 'Architecture'))
A(para(C('Fig. 1 shows the three Jenkins pipelines. The ci pipeline is defined in a Jenkinsfile in the repository of the service and has the stages Build, Scan, Gate, Load and deploy, and Arm monitor [{jenkins}]. Its last stage starts the monitor pipeline, a long-running build that attaches to the deployed pod on whichever node hosts it. When the monitor confirms an attack, it starts the respond pipeline through the Jenkins remote access API with the attack family, the node and the pod address as build parameters [{jenkinsapi}]. Each pipeline checks out the same commit of the repository, so the code that judged an image and the code that defended the resulting pod are versioned together, and the Jenkins build records link an image tag, its scan report, its gate decision, the attack events and the responses.'), True))
dg = Diagram(6.9, 2.75); B1, B2, B3, G = 'DCE6F2', 'FBE9D9', 'E2EFDA', 'F2F2F2'
dg.box(0.0, 0.05, 1.05, 0.5, ['Git repository', 'code, Jenkinsfiles'], fill=G)
STG = [('Build', 'docker build'), ('Scan', 'layer replay'), ('Gate', 'block or pass'), ('Load, deploy', 'smoke tests'), ('Arm monitor', 'start job')]
for i, (t, u) in enumerate(STG): dg.box(1.3 + i * 1.12, 0.05, 1.0, 0.5, [t, u], fill=B1)
for i in range(5): dg.arrow((1.05 if i == 0 else 1.3 + (i - 1) * 1.12 + 1.0), 0.3, 1.3 + i * 1.12, 0.3)
dg.box(0.0, 1.0, 3.3, 0.5, ['Gate failure ends the ci build with exit code 3;', 'no image of a blocked build is deployed'], fill=None, line=None, sz=13, bold0=False, al='left')
dg.arrow(4.35, 2.33, 4.75, 2.33)
dg.box(5.78, 1.05, 1.1, 0.62, ['Monitor job', '1 Hz netns and', 'PID-ns counters'], fill=B2)
dg.box(3.55, 1.05, 1.45, 0.62, ['Respond job', 'FAMILY, NODE,', 'PODIP parameters'], fill=B2)
dg.arrow(6.33, 0.55, 6.33, 1.05); dg.arrow(5.78, 1.36, 5.0, 1.36)
dg.box(0.0, 2.0, 1.25, 0.66, ['Minor', 'contain: iptables DROP,', 'close sockets'], fill=B3)
dg.box(1.45, 2.0, 1.25, 0.66, ['Moderate', 'isolate: NetworkPolicy', 'service ports only'], fill=B3)
dg.box(2.9, 2.0, 1.45, 0.66, ['Severe', 'migrate: cordon, drain,', 'export, import, verify'], fill=B3)
dg.box(4.75, 2.0, 2.13, 0.66, ['Kubernetes cluster', 'k3s, node-a/b/c, shop pod,', 'NodePort 30080'], fill=G)
dg.arrow(3.8, 1.67, 0.62, 2.0); dg.arrow(4.05, 1.67, 2.07, 2.0); dg.arrow(4.3, 1.67, 3.62, 2.0)
dg.arrow(5.4, 0.55, 5.4, 2.0, dash=True); dg.arrow(6.6, 2.0, 6.6, 1.67, dash=True)
A(('wide', figure([dg.xml(951, 'Jenkins ci pipeline builds, scans, gates and deploys the image and arms the monitor job, which dispatches the respond job; the respond job applies one of three tiers to the cluster')],
     'Pipelines and data flow. Solid arrows: control flow between Jenkins stages and jobs; dashed arrows: deployment to and telemetry from the cluster.')))
A(h2('C', 'Layer-Replay Scan'))
A(para(C('The scan stage exports the image with docker save, which yields the image configuration and one archive per layer as defined by the OCI image format [{oci}]. The layers are replayed in order, with whiteout entries removing earlier files, so that the scanner holds the final file system together with the SHA-256 digest and the MD5 digest of every regular file. From the replayed tree, the scanner reads the dpkg status database, the per-package lists of owned files and the per-package MD5 sums, and the RECORD files of Python packages installed with pip. Let $O$ denote the set of owned files, $M$ the owned files whose digest differs from the recorded digest, $U$ the executable files outside $O$ and outside the package-manager state directories, and $E$ the preload variables in the image configuration. The tamper grade is'), True))
A(eq('\\beta=\\begin{cases}3,& M\\neq\\emptyset\\\\2,& M=\\emptyset\\wedge\\left(U\\cap P\\neq\\emptyset\\vee E\\neq\\emptyset\\vee U_{s}\\neq\\emptyset\\right)\\\\1,& M=\\emptyset\\wedge U\\neq\\emptyset\\\\0,& \\text{otherwise}\\end{cases}', 1))
A(para(C('where $P$ is the set of system executable directories (for example /usr/bin and /usr/sbin) and $U_{s}$ the unowned files with the set-user-ID or set-group-ID bit. Grade 1 is common in legitimate images, because application code and helper scripts are rarely packaged, whereas grades 2 and 3 indicate that a system location or a packaged file was changed after installation.')))
A(para(C('When a file is listed both by dpkg and by a pip RECORD file, two digests describe it. The python3-pip package of Ubuntu 22.04, for instance, ships files that are also listed in the RECORD file of the bundled pip distribution with digests of a different build. The first version of the scanner checked both records and therefore reported a mismatch. The second version gives package precedence to dpkg: a file owned by dpkg is judged only by its dpkg digest. Both versions were run in the experiments.')))
A(para(C('Packages are matched against Ubuntu security notices and the Python Packaging Authority advisories in OSV format, with base scores and vectors from the National Vulnerability Database and the KEV catalogue [{kev}]. For each finding with vector $v$, an exploitability level is assigned as')))
A(eq('\\alpha=\\begin{cases}4,& \\text{CVE in KEV}\\\\3,& AV{=}N\\wedge PR{=}N\\wedge\\text{public exploit}\\\\2,& \\left(AV{=}N\\wedge PR{=}N\\right)\\oplus\\text{public exploit}\\\\1,& \\text{otherwise}\\end{cases}', 2))
A(para(C('where $AV$ and $PR$ are the attack-vector and privileges-required metrics of the vector. The level uses information that is independent of the base score, whose calibration for prioritization is disputed [{kosc}].')))
A(h2('D', 'Security Gate and Deployment'))
A(para(C('The gate blocks an image $I$ with findings $F$, that is, sets $B(I)=1$, when'), True))
A(eq('\\begin{aligned}B(I)=\\;&[\\beta\\geq 2]\\\\ &\\vee\\;\\exists f\\in F_{fix}:\\left(f\\in K\\vee s_f\\geq 9.0\\vee\\alpha_f\\geq 3\\right)\\end{aligned}', 3))
A(para(C('where $F_{fix}$ are the findings with a fixed version available, $K$ is the KEV catalogue and $s_f$ is the CVSS base score. Findings without a fix are reported as warnings, because blocking them would block most images without offering a remedy. A blocked image ends the build with exit code 3, which Jenkins records as a failure of the Gate stage, and the gate report lists the reasons. An image that passes is imported into the container runtime of each worker, kept warm by a DaemonSet so that image garbage collection cannot remove it before a migration, and deployed with a single replica. Existing network policies are removed and cordoned nodes are returned to service, so that each deployment starts from a clean state. Smoke tests then read an item, submit an order and verify the hash chain of the order log through the ClusterIP service.')))
A(h2('E', 'Monitor'))
A(para(C(f'The monitor job locates the gunicorn process of the service on the worker nodes, identifies its network and PID namespaces, and samples once per second the CPU time of the processes in the PID namespace, the number of these processes, the counters SyncookiesSent and OutRsts of the network namespace, and the established and half-open sockets on the service port. Rates are computed from consecutive samples. The first five samples define the baseline process count. Table II lists the confirmation rules, which are evaluated in the given order on a sliding window of the last five seconds. After each response, the monitor re-attaches to the pod, which may have moved, and re-arms only after ten consecutive seconds without a rule firing, so that the tail of a handled attack does not trigger a second response.'), True))
A(table('Confirmation Rules of the Monitor and Severity Tiers', ['Family', 'Rule on the last seconds', 'Tier'], [
 ['SYN flood', 'SYN cookies ≥ 50/s for 2 s; severe if median ≥ 2,500/s', 'Moderate or severe'], ['Port scan', 'Resets ≥ 300/s for 2 s', 'Moderate'],
 ['Cryptomining', 'Processes above baseline and CPU ≥ 0.3 core for 3 s', 'Severe'], ['Slow connections', 'Established connections ≥ 150 for 3 s', 'Minor'],
 ['HTTP flood', 'CPU ≥ 0.4 core and ≥ 20 established connections for 3 s', 'Minor']], [20, 58, 22], note='Rules are evaluated from top to bottom; the first rule that holds determines the family.'))
A(h2('F', 'Severity-Tiered Response'))
A(para(C('Containment addresses minor attacks, which come from identifiable sources and do not threaten the node. The respond job lists the connection-tracking entries of the hosting node, selects the source with the most entries towards the NodePort or the pod, and acts only if that source holds at least 20 entries and half of the total. It then inserts an iptables DROP rule for the source in the forwarding chain of the node, deletes its connection-tracking entries and closes its sockets inside the pod network namespace with ss. If no dominant source exists, the job falls back to isolation.'), True))
A(para(C('Isolation addresses moderate attacks, whose sources are spoofed or numerous. The job applies a Kubernetes network policy that admits ingress to the pod only from the node address range, the pod network and a known client range, and only on the service and handover ports [{k8snp}]. The policy takes effect for new flows without restarting the pod.')))
A(para(C('Migration addresses severe attacks, which either saturate the hosting node or indicate code execution inside the container. The job cordons the node, chooses another schedulable worker, freezes the hash-chained order log of the old pod through a drain endpoint, patches the deployment with a node selector for the target, waits for the new pod to answer, exports the log from the old pod, imports it into the new pod, waits until the new pod is the only ready replica, and verifies the chain and the head hash at the drain index. Because the new pod starts from the image that passed the gate, a process planted in the old container does not follow it. A detached process uncordons the old node after 30 s so that the respond build can finish immediately. Algorithm 1 summarizes the monitor and the dispatch.')))
A(algo('Algorithm 1: Monitor and Dispatch', [(0, 'attach to pod $p$ on node $n$; collect five baseline samples'), (0, '**loop** every second'), (1, 'sample counters; append rates to window $W$'), (1, '(c, e) ← classify(W) using Table II'),
    (1, '**if** c ≠ ∅ and the monitor is armed **then**'), (2, '**if** mode is jenkins or jenkins0 **then**'), (3, 'start respond job with ($c$, $n$, IP of $p$); wait for result'), (2, '**else** run contain, isolate or migrate for tier of $c$'),
    (2, 'log event; disarm for 10 clean seconds; re-attach')]))
A(h2('G', 'Dispatch Modes'))
A(para(C('Starting the response as a separate Jenkins job gives it its own build record, console log and credentials, but every job start passes through the Jenkins queue. By default, a newly queued build waits for a quiet period of 5 s, intended to merge bursts of triggers from source changes [{jenkinsapi}]. Three dispatch modes were therefore compared: a job started with the default quiet period (jenkins), a job started with a zero delay parameter (jenkins0), and execution of the same response code inside the running monitor build (inline). Inline execution keeps the response in the Jenkins log of the monitor but forgoes a separate build record.'), True))
# ---------------- setup
A(h1(4, 'Experimental Setup'))
A(h2('A', 'Testbed'))
A(para(C('The cluster runs k3s v1.31.4 with a control-plane node and three agent nodes. The agents are privileged containers on one Ubuntu virtual machine with two cores, so that each has its own kubelet, container runtime and network namespace while sharing the host kernel. The service is a Flask shop application under gunicorn with 16 threads, exposing an item endpoint, an order endpoint that appends to a hash-chained log, a CPU-intensive search endpoint and handover endpoints on a second port. It is published through a NodePort with external traffic policy Local [{k8ssvc}]. Jenkins 2.580.3 LTS runs on the control-plane host with four executors and the Pipeline plugins; the jobs ci, monitor and respond are defined by Jenkinsfiles in the repository and loaded from source control.'), True))
A(h2('B', 'Image Variants'))
A(para(C(f'Table III lists the eight image variants. Each variant derives from a Flask image on an Ubuntu base and adds the service code; the variants differ in base release, update state and an optional modification introduced by one Dockerfile line. Variants v1 to v3 are expected to pass and v4 to v8 to be blocked. The ci pipeline was run {reps_ci} times per variant in shuffled order with each scanner version, which gives {S1["n"]} and {S2["n"]} builds.'), True))
def sv(v, k, ver=1):
    L = scan_of(v, ver); return str(round(md([r[k] for r in L]))) if L else '–'
VT = [('v1-noble-patched', 'Ubuntu 24.04, updated', 'None', 'Pass'), ('v2-jammy-patched', 'Ubuntu 22.04, updated', 'None', 'Pass'), ('v3-noble-local-tool', 'Ubuntu 24.04, updated', 'Script in /usr/local/bin', 'Pass'),
      ('v4-noble-stale', 'Ubuntu 24.04, outdated', 'None', 'Block'), ('v5-focal-stale', 'Ubuntu 20.04, outdated', 'None', 'Block'), ('v6-tamper-binary', 'Ubuntu 24.04, updated', 'Packaged binary modified', 'Block'),
      ('v7-tamper-script', 'Ubuntu 24.04, updated', 'Unpackaged file in /usr/bin', 'Block'), ('v8-tamper-preload', 'Ubuntu 24.04, updated', 'LD_PRELOAD in image environment', 'Block')]
A(('wide', table('Image Variants and Scan Results', ['Variant', 'Base', 'Modification', 'Expected', 'Pkgs', 'Findings', 'Fixable', 'β v1/v2'],
    [[v.split('-')[0], b, m, e, sv(v, 'packages'), sv(v, 'n_findings'), sv(v, 'n_fixable'), f'{sv(v, "beta")}/{sv(v, "beta", 2)}'] for v, b, m, e in VT], [8, 20, 26, 9, 8, 10, 9, 10],
    note='Pkgs: installed packages (dpkg and pip); Findings and Fixable: median over the builds of the first scanner version; β: median tamper grade with scanner versions 1 and 2.', width=10040)))
A(h2('C', 'Attack Experiments'))
A(para(C('An attacker network namespace on the virtual machine sends traffic to the NodePort of the node that hosts the pod. The HTTP flood uses ApacheBench with 60 keep-alive connections on the search endpoint, the slow-connection attack holds 300 sockets with incomplete headers, the port scan runs nmap SYN scans over every port of the pod at 3,000 probes/s, the SYN floods send spoofed segments from 198.18.0.0/15 at 1,000 and 4,000 packets/s, and the miner runs a SHA-256 loop inside the container through kubectl exec. Each run restores the cluster, deploys the passed v1 image on node-a, starts a benign client with 20 requests/s (60% item reads and 40% orders) through the ClusterIP service, waits 20 s for the monitor to arm, and runs the attack for 45 s. Three seconds after the response finishes, the counter that characterizes the family is sampled for 5 s on the pod that is then serving. At the end of the run, the order log is exported and every order acknowledged to the client is looked up in it.'), True))
A(para(C(f'Each of the six families was run three times in each dispatch mode, with families shuffled within a repetition, which gives {attack_n} runs. In the no-response control, the same attacks were run three times without a monitor, and the characteristic counter was sampled 12 s after the onset, which is close to the time at which the post-response sample is taken in the other runs. Finally, in the end-to-end runs, the ci job built, scanned, gated and deployed a fresh v1 image and armed the monitor itself, after which an attack was launched and handled by the respond job, so that the Jenkins records span the whole path from source to response.')))
SUP = S.get('superseded', [])
if SUP: A(para(C(f'In {len(SUP)} early runs (' + ', '.join(sorted({FS[x["family"]] for x in SUP})) + '), the migration failed or stalled for more than 100 s because the kubelet of the target node had removed the image during garbage collection, which the kubelet starts when disk usage reaches 85% and which the warm-up DaemonSet could not prevent once usage stayed above that level. After unused images on the host were deleted, these runs were repeated with the same parameters, and only the repetitions enter the results.')))
A(para(C('The detection delay is the time from attack onset to confirmation. The dispatch latency is the time from confirmation to the start of the action, which includes the Jenkins queue, the quiet period and job start-up in the jenkins modes. The action time is the duration of the action itself, and the response time is the sum of the three. Client impact is the fraction of requests that failed or took longer than 1 s.')))
exec(open('/work7/paper/results7.py').read())
REF = {k: REF0[k] for k in order}
