"""Summarise the cluster runs: CI stage timings and gate decisions per scanner version, attack detection and response timings per
dispatch mode, residual symptoms with and without a response, client impact, and the Jenkins-driven end-to-end runs."""
import json, sys, os, glob, statistics as st, collections, pathlib
R = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else 'results/raw'); OUT = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'results/summary.json')
L = lambda f: [json.loads(l) for l in open(R / f)] if (R / f).exists() else []
med = lambda v: round(st.median(v), 3) if v else None
q = lambda v, p: round(sorted(v)[min(len(v) - 1, int(p * len(v)))], 3) if v else None
S = {}
# ---- CI
for ver, f in (('scanner1', 'ci_stages_scanner1.jsonl'), ('scanner2', 'ci_stages_scanner2.jsonl')):
    B = L(f)
    if not B: continue
    conf = collections.Counter(); per = collections.defaultdict(list)
    for b in B:
        dec = 'pass' if b['result'] == 'SUCCESS' else 'block'; conf[(b['truth'], dec)] += 1; per[b['variant']].append(dec)
    stg = {}
    for s in ('Declarative: Checkout SCM', 'Build', 'Scan', 'Gate', 'Load and deploy', 'Arm monitor', 'Declarative: Post Actions'):
        v = [b['stages'][s]['seconds'] for b in B if s in b['stages'] and b['stages'][s]['status'] == 'SUCCESS']
        stg[s] = dict(n=len(v), median=med(v), p90=q(v, .9), max=round(max(v), 3) if v else None)
    S[ver] = dict(n=len(B), confusion={f'{a}->{b}': n for (a, b), n in conf.items()}, per_variant={k: collections.Counter(v) for k, v in per.items()}, stages=stg,
                  dur_pass=dict(median=med([b['duration'] for b in B if b['result'] == 'SUCCESS']), max=max([b['duration'] for b in B if b['result'] == 'SUCCESS'], default=None)),
                  dur_block=dict(median=med([b['duration'] for b in B if b['result'] != 'SUCCESS']), max=max([b['duration'] for b in B if b['result'] != 'SUCCESS'], default=None)),
                  queued=dict(median=med([b['queued'] for b in B]), max=round(max(b['queued'] for b in B), 2)))
# scan details from the post-build records
SC = {}
for b in L('ci_builds.jsonl'):
    v = b.get('variant'); s = b.get('scan'); g = b.get('gate')
    if v and s: SC.setdefault(v, []).append(dict(build=int(b['tag'].rsplit('-b', 1)[1]), beta=s['beta'], n_findings=s['n_findings'], n_fixable=s['n_fixable'], sec=s['seconds_total'], release=s['release'], packages=s['packages'], gate=g))
S['scans'] = SC
# ---- attacks
ATK0 = L('attacks.jsonl'); _last = {}
for a in ATK0: _last[(a['family'], a['mode'], a['rep'])] = a
ATK = list(_last.values()); S['superseded'] = [dict(family=a['family'], mode=a['mode'], rep=a['rep'], result=(a.get('event') or {}).get('result')) for a in ATK0 if _last[(a['family'], a['mode'], a['rep'])] is not a]
RESP = {r['event']: r for r in L('responses.jsonl') if r.get('event')}
rows = []
for a in ATK:
    ev = a.get('event') or {}; r = a.get('response') or ev.get('response') or RESP.get(ev.get('id')) or {}
    x = dict(family=a['family'], mode=a['mode'], rep=a['rep'], detected=bool(ev), cls=ev.get('family'), lost=a.get('lost'), verify=(a.get('verify') or {}).get('ok'), residual=a.get('residual'),
             action=r.get('action'), ok=r.get('ok'), tier=r.get('tier'), target=r.get('target'))
    if ev:
        x['t_detect'] = ev['t_confirm'] - a['t_onset']
        if r.get('t_action_start'):
            x['t_dispatch'] = r['t_action_start'] - ev['t_confirm']; x['t_action'] = r['t_action_end'] - r['t_action_start']; x['t_e2e'] = r['t_action_end'] - a['t_onset']
        x['t_loop'] = ev['t_done'] - ev['t_confirm']
        if ev.get('build_start'): x['t_queue'] = ev['build_start'] - ev['t_trigger']; x['t_build'] = ev['build_duration']
        if r.get('handover'): x['handover'] = r['handover']
    # client impact: share of requests that failed (status != 200) or exceeded 1 s, before onset / from onset to action end / after action end
    cf = R / f"client_{a['family']}_{a['mode']}_{a['rep']}.jsonl"
    if cf.exists():
        C = [json.loads(l) for l in open(cf)]; te = (r.get('t_action_end') or a['t_onset'] + 45)
        def bad(w): return (round(sum(1 for c in w if c['st'] != 200 or c['ms'] > 1000) / len(w), 4), len(w)) if w else (None, 0)
        x['client'] = dict(pre=bad([c for c in C if c['t'] < a['t_onset']]), during=bad([c for c in C if a['t_onset'] <= c['t'] < te]), after=bad([c for c in C if te <= c['t'] < a['t_attack_end']]),
                           p95_after=q([c['ms'] for c in C if te <= c['t'] < a['t_attack_end'] and c['st'] == 200], .95))
    rows.append(x)
S['attack_runs'] = rows
agg = {}
for (f, m), g in sorted(collections.defaultdict(list, {}).items()): pass
G = collections.defaultdict(list)
for x in rows: G[(x['family'], x['mode'])].append(x)
for (f, m), g in G.items():
    d = [x for x in g if x['detected']]
    agg[f'{f}|{m}'] = dict(n=len(g), detected=len(d), correct=sum(x['cls'] == f for x in d), ok=sum(bool(x['ok']) for x in d), lost=sum(x['lost'] or 0 for x in g),
        t_detect=med([x['t_detect'] for x in d]), t_dispatch=med([x['t_dispatch'] for x in d if 't_dispatch' in x]), t_action=med([x['t_action'] for x in d if 't_action' in x]),
        t_e2e=med([x['t_e2e'] for x in d if 't_e2e' in x]), t_loop=med([x['t_loop'] for x in d]), t_queue=med([x['t_queue'] for x in d if 't_queue' in x]))
S['attack_agg'] = agg
M = collections.defaultdict(list)
for x in rows:
    if 't_dispatch' in x: M[x['mode']].append(x['t_dispatch'])
S['dispatch_by_mode'] = {m: dict(n=len(v), median=med(v), p90=q(v, .9), max=round(max(v), 3)) for m, v in M.items()}
T = collections.defaultdict(list)
for x in rows:
    if 't_detect' in x: T[x['family']].append(x['t_detect'])
S['detect_by_family'] = {f: dict(n=len(v), median=med(v), min=round(min(v), 2), max=round(max(v), 2)) for f, v in T.items()}
# ---- no-response control
BL = L('baseline.jsonl'); S['baseline'] = BL
for b in BL:
    cf = R / f"client_{b['family']}_none_{b['rep']}.jsonl"
    if cf.exists():
        C = [json.loads(l) for l in open(cf)]; w = [c for c in C if b['t_onset'] <= c['t'] < b['t_attack_end']]
        b['client_bad'] = round(sum(1 for c in w if c['st'] != 200 or c['ms'] > 1000) / len(w), 4) if w else None
# ---- end-to-end
E2 = L('e2e.jsonl'); S['e2e'] = E2
json.dump(S, open(OUT, 'w'), indent=1, default=str); print('wrote', OUT)
