"""CI experiment: every image variant is built through the Jenkins 'ci' pipeline several times in shuffled order; the stage timings of
each build are read from the Pipeline REST API (wfapi) and the gate outcome is compared with the known ground truth of the variant."""
import json, sys, random, time, pathlib, os
ROOT = pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT / 'experiments'))
import japi
RES = pathlib.Path(os.environ.get('RESULTS', '/work7/results')); V = json.load(open(ROOT / 'pipeline' / 'variants.json'))
reps = int(sys.argv[1]) if len(sys.argv) > 1 else 3; jobs = [v for r in range(reps) for v in V]; random.Random(3).shuffle(jobs)
for v in jobs:
    t0 = time.time(); n = japi.number(japi.start('ci', VARIANT=v, ARM_MONITOR='false')); b = japi.wait('ci', n)
    st = japi.stages('ci', n)
    rec = dict(build=n, variant=v, truth=V[v]['truth'], result=b['result'], duration=b['duration'] / 1000, queued=b['timestamp'] / 1000 - t0,
               stages={s['name']: dict(status=s['status'], seconds=s['durationMillis'] / 1000) for s in st['stages']})
    open(RES / 'ci_stages.jsonl', 'a').write(json.dumps(rec) + '\n'); print(n, v, b['result'], round(rec['duration'], 1), flush=True)
print('CI DONE', flush=True)
