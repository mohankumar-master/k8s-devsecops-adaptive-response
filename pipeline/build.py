"""Stage BUILD: build the application image of one variant and tag it with the Jenkins build number."""
import json, subprocess, sys, time, os, pathlib
V = json.load(open(pathlib.Path(__file__).with_name('variants.json')))
def build(variant, tag):
    v = V[variant]; root = pathlib.Path(__file__).resolve().parents[1] / 'app'
    df = open(root / 'Dockerfile').read() + (('\n' + v['extra'] + '\n') if v['extra'] else '')
    t0 = time.time()
    r = subprocess.run(['docker', 'build', '-q', '--network=host', '--build-arg', f'BASE={v["base"]}', '-t', tag, '-f', '-', str(root)], input=df, capture_output=True, text=True)
    if r.returncode: sys.exit(r.stderr[-800:])
    return dict(variant=variant, tag=tag, image_id=r.stdout.strip(), seconds=time.time() - t0)
if __name__ == '__main__':
    out = build(sys.argv[1], sys.argv[2]); print(json.dumps(out)); json.dump(out, open('build.json', 'w'))
