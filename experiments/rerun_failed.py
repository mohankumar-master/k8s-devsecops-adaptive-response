"""Repeat attack runs whose response build failed for an environmental reason (for example, kubelet image garbage collection
removing the image from the migration target when disk usage passed the eviction threshold). The repeated record carries
rerun=True; the analysis keeps the last record of each (family, mode, repetition) and reports the superseded ones."""
import json, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import attacks as A, japi
tag = sys.argv[1]; R = [json.loads(l) for l in open(A.RES / 'attacks.jsonl')]
last = {}
for r in R: last[(r['family'], r['mode'], r['rep'])] = r
RS = {x.get('event'): x for x in map(json.loads, open(A.RES / 'responses.jsonl'))}
def slow(r):                                                     # a migration that waited for a missing image (normally 2-4 s)
    x = RS.get((r.get('event') or {}).get('id')) or (r.get('event') or {}).get('response') or {}
    return x.get('action') == 'migrate' and x.get('t_action_end', 0) - x.get('t_action_start', 0) > 60
bad = [k for k, r in last.items() if r.get('event') and (r['event'].get('result') == 'FAILURE' or ((r['event'].get('response') or {}).get('ok') is False) or slow(r))]
print('repeating', bad, flush=True); A.deploy.load(tag); k = 0
for mode in sorted({m for _, m, _ in bad}):
    mon = A.monitor(mode); import time; time.sleep(5)
    for f, m, rep in [b for b in bad if b[1] == mode]:
        A.one(f, m, rep, tag, 1300 + k); k += 1
        L = open(A.RES / 'attacks.jsonl').read().rstrip('\n').split('\n'); x = json.loads(L[-1]); x['rerun'] = True; L[-1] = json.dumps(x)
        open(A.RES / 'attacks.jsonl', 'w').write('\n'.join(L) + '\n')
    japi.stop('monitor', mon)
A.actions.restore(); print('RERUN DONE', flush=True)
