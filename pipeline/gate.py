"""Stage GATE: block an image if its files show tamper evidence or if it carries a fixable vulnerability that is known to be exploited,
critical (CVSS >= 9.0) or remotely exploitable with a public exploit (Alpha >= 3). Everything else passes with warnings."""
import json, sys
def decide(s):
    reasons = []
    if s['beta'] >= 2: reasons.append(f"tamper evidence (Beta={s['beta']}): " + ', '.join((s['tamper']['mismatch'] + s['tamper']['orphan'][:3] + s['tamper']['env'])[:4]))
    fx = [f for f in s['findings'] if f['fixed']]
    kev = [f['cve'] for f in fx if f['kev']]; crit = [f['cve'] for f in fx if (f['cvss'] or 0) >= 9.0]; rem = [f['cve'] for f in fx if f['alpha'] >= 3]
    if kev: reasons.append(f'{len(kev)} fixable known-exploited: ' + ', '.join(sorted(set(kev))[:5]))
    if crit: reasons.append(f'{len(crit)} fixable critical (CVSS>=9.0)')
    if rem: reasons.append(f'{len(rem)} fixable remotely exploitable with public exploit')
    warn = [f"{s['n_findings']} findings without a fix or below the gate threshold"] if s['n_findings'] else []
    return dict(decision='block' if reasons else 'pass', reasons=reasons, warnings=warn, beta=s['beta'], n_fixable=len(fx), n_kev_fixable=len(kev), n_crit_fixable=len(crit))
if __name__ == '__main__':
    d = decide(json.load(open(sys.argv[1]))); json.dump(d, open('gate.json', 'w'), indent=1); print(json.dumps(d))
    sys.exit(0 if d['decision'] == 'pass' else 3)
