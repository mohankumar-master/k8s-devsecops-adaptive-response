# k8s-devsecops-adaptive-response

Jenkins as the control plane of container defense on Kubernetes. One Jenkins installation runs three pipelines:

| Job | Definition | What it does |
|---|---|---|
| `ci` | `Jenkinsfile` | Build the image → layer-replay scan → security gate → load and deploy with smoke tests → start the monitor |
| `monitor` | `jenkins/monitor.Jenkinsfile` | Sample the pod's network and PID namespaces once per second, classify six attack families, dispatch the response |
| `respond` | `jenkins/respond.Jenkinsfile` | Severity-tiered response: **contain** (minor), **isolate** (moderate), **migrate** (severe) |

These are the code and data for the manuscript *"Experimental Evaluation of Jenkins-Orchestrated Docker Image Gating and Severity-Tiered Attack Response With Container Migration on a Multi-Node Kubernetes Cluster"* (Mohan Kumar T G, Sanjay H A).

## Repository layout

```
Jenkinsfile                  ci pipeline (Build, Scan, Gate, Load and deploy, Arm monitor)
jenkins/                     monitor and respond pipelines, job setup, init script, plugin list and fetcher
app/                         Flask shop service (hash-chained order log, handover endpoints) and Dockerfile
pipeline/                    build.py, gate.py, deploy.py, variants.json (8 image variants)
scanner/                     layer-replay scanner: dpkg/pip digest checks, tamper grade, advisory matching
data/advisories/             Ubuntu OSV, PyPA OSV, NVD vectors, CISA KEV snapshots used by the scanner
respond/                     detect.py (monitor), actions.py (contain/isolate/migrate), migrate.py (verified log handover)
experiments/                 drivers: ci_matrix.py, attacks.py, rerun_failed.py, baseline.py, e2e.py, japi.py
tools/                       benign client, slowloris, SYN flood generator (synf.c)
analysis/analyse.py          builds results/summary.json from the raw files
results/raw/                 raw JSONL records of every run (see below)
results/summary.json         summary used for the tables and figures of the manuscript
```

## Security gate

An image is blocked when its tamper grade β ≥ 2, or when it has a fixable finding that is in CISA KEV, has a CVSS base score ≥ 9.0, or has an exploitability level α ≥ 3 (network-reachable without privileges and with a public exploit). β = 3: a packaged file's digest differs from its package record; β = 2: unpackaged executable in a system directory, preload variable or unpackaged set-UID file; β = 1: unpackaged executable elsewhere (passes).

Scanner version 2 (commit `114f523`) gives dpkg records precedence over pip `RECORD` files for files that both list. Version 1 falsely blocked the patched Ubuntu 22.04 image, because `python3-pip` files are also listed by pip with other digests. Set `SCANNER_PRECEDENCE=0` to reproduce version 1.

## Response tiers

| Family | Monitor rule | Tier | Action |
|---|---|---|---|
| HTTP flood | CPU ≥ 0.4 core and ≥ 20 established connections for 3 s | minor | iptables DROP of the dominant source on the node, conntrack delete, `ss -K` in the pod |
| Slow connections | ≥ 150 established connections for 3 s | minor | same as above |
| Port scan | ≥ 300 resets/s for 2 s | moderate | NetworkPolicy `ci-isolate` (node range, pod network, known clients; service ports only) |
| SYN flood | ≥ 50 SYN cookies/s for 2 s; severe if median ≥ 2,500/s | moderate / severe | isolate / migrate |
| Cryptomining | processes above baseline and CPU ≥ 0.3 core for 3 s | severe | migrate: cordon, drain log, patch node selector, export/import, verify chain and head hash |

## Reproducing

Testbed: k3s v1.31.4 (one server, agents `node-a/b/c` as privileged containers), Jenkins 2.580.3 LTS with the plugins in `jenkins/plugins.txt`.

1. Start Jenkins with `JENKINS_HOME` set, `-Djenkins.install.runSetupWizard=false` and `-Dhudson.plugins.git.GitSCM.ALLOW_LOCAL_CHECKOUT=true`; copy `jenkins/init.groovy.d/` into `JENKINS_HOME`. The admin password is read from a local file and is not part of this repository.
2. `python3 jenkins/setup.py` creates an API token, the credential `jenkins-api` and the jobs `ci`, `monitor` and `respond` (Pipeline from SCM).
3. CI matrix: `python3 experiments/ci_matrix.py 3`.
4. Attack runs: `python3 experiments/attacks.py <passed-image-tag> 3 httpflood,slowconn,portscan,synflood-low,synflood-high,miner jenkins,jenkins0,inline`.
5. No-response control: `python3 experiments/baseline.py <tag> 3`. End-to-end runs: `python3 experiments/e2e.py synflood-high,miner,httpflood,portscan 2`.
6. `python3 analysis/analyse.py results/raw results/summary.json`.

Dispatch modes: `jenkins` starts the respond job with the default 5 s quiet period, `jenkins0` passes `delay=0sec`, and `inline` runs the action inside the monitor build.

## Raw data (`results/raw/`)

| File | Content |
|---|---|
| `ci_stages_scanner1.jsonl`, `ci_stages_scanner2.jsonl` | one record per ci build: variant, expected decision, result, duration, queue time, per-stage status and seconds (Jenkins wfapi) |
| `ci_builds.jsonl` | post-build record per ci build: build, scan summary, gate decision and reasons, deployment timings |
| `attacks.jsonl` | one record per attack run: onset, event (confirmation, trigger, build), response, residual counters, acknowledged and lost orders; repeated runs carry `rerun: true` |
| `events.jsonl`, `responses.jsonl` | monitor events and respond-job records |
| `client_<family>_<mode>_<rep>.jsonl` | every benign client request (time, operation, status, latency) |
| `baseline.jsonl`, `e2e.jsonl` | no-response control and end-to-end runs |

Three early migration runs in mode `jenkins` failed or stalled because kubelet image garbage collection removed the image on the target node when host disk usage reached 85%. They were repeated after unused host images were deleted; the originals remain in `attacks.jsonl`, and `summary.json` lists them under `superseded`.

## Limitations

The worker nodes share one kernel and two CPU cores; the monitor uses fixed thresholds for one service; and the scanner covers Ubuntu and PyPI advisories only. It was written for this study because Trivy/Grype release downloads were unavailable in the test environment.
