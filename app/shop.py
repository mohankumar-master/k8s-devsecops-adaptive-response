"""Stateful order service with a hash-chained log that can be handed over between pods."""
import hashlib, json, os, threading, time
from flask import Flask, request, jsonify, Response
app = Flask(__name__); L = threading.Lock()
LOG = []                                   # list of (seq, ts, item, qty, prev, h)
STATE = {'ready': os.environ.get('RESTORE') != '1', 'drain': False, 'imported': 0}
PAGE = ('x' * 2000).encode(); BIG = ('y' * 200000).encode()
def link(prev, seq, ts, item, qty):
    return hashlib.sha256(f'{prev}|{seq}|{ts}|{item}|{qty}'.encode()).hexdigest()
def verify(log):
    prev = '0' * 64
    for i, (seq, ts, item, qty, p, h) in enumerate(log):
        if seq != i or p != prev or link(p, seq, ts, item, qty) != h: return False, i
        prev = h
    return True, len(log)
def burn(n):
    h = b'x'
    for _ in range(n): h = hashlib.sha256(h).digest()
    return h.hex()[:16]
@app.get('/search')
def search(): return jsonify(q=request.args.get('q', ''), r=burn(6000))       # about 10 ms of CPU per request
@app.get('/report')
def report(): return jsonify(r=burn(400000))                                   # legitimate batch report, about 0.6 s of CPU
@app.get('/health')
def health(): return 'ok'
@app.get('/ready')
def ready(): return ('ready', 200) if STATE['ready'] else ('restoring', 503)
@app.get('/item')
def item(): return Response(PAGE, mimetype='text/plain')
@app.get('/big')
def big(): return Response(BIG, mimetype='application/octet-stream')
@app.post('/order')
def order():
    if STATE['drain'] or not STATE['ready']: return 'draining', 503
    d = request.get_json(force=True)
    with L:
        seq = len(LOG); prev = LOG[-1][5] if LOG else '0' * 64; ts = time.time()
        rec = (seq, ts, str(d.get('item')), int(d.get('qty', 1)), prev, None)
        rec = rec[:5] + (link(prev, *rec[:4]),); LOG.append(rec)
    return jsonify(seq=seq, h=rec[5])
@app.get('/stats')
def stats():
    with L: return jsonify(n=len(LOG), head=LOG[-1][5] if LOG else None, ready=STATE['ready'], drain=STATE['drain'], node=os.environ.get('NODE'))
@app.post('/drain')
def drain():
    STATE['drain'] = True
    with L: return jsonify(n=len(LOG), head=LOG[-1][5] if LOG else None)
@app.get('/export')
def export():
    with L: body = json.dumps(LOG)
    return Response(body, mimetype='application/json')
@app.post('/import')
def imp():
    log = [tuple(r) for r in json.loads(request.data)]
    ok, n = verify(log)
    if not ok: return jsonify(ok=False, bad=n), 409
    with L: LOG[:] = log
    STATE['ready'] = True; STATE['imported'] = len(log)
    return jsonify(ok=True, n=len(log), head=log[-1][5] if log else None)
@app.get('/at')
def at():
    i = int(request.args.get('i', -1))
    with L: return jsonify(h=LOG[i][5] if -len(LOG) <= i < len(LOG) else None, n=len(LOG))
@app.get('/verify')
def ver():
    with L: ok, n = verify(LOG)
    return jsonify(ok=ok, n=n)
