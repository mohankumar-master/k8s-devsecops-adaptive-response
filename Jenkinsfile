// CI/CD pipeline: build -> scan -> gate -> load -> deploy/smoke -> arm the attack monitor.
pipeline {
  agent any
  parameters {
    choice(name: 'VARIANT', choices: ['v1-noble-patched', 'v2-jammy-patched', 'v3-noble-local-tool', 'v4-noble-stale', 'v5-focal-stale', 'v6-tamper-binary', 'v7-tamper-script', 'v8-tamper-preload'], description: 'Image variant to build')
    booleanParam(name: 'ARM_MONITOR', defaultValue: true, description: 'Start the attack monitor after a successful deployment')
  }
  environment {
    RESULTS = '/work7/results'
    TAG = "ci/shop:${params.VARIANT}-b${env.BUILD_NUMBER}"
  }
  stages {
    stage('Build')  { steps { sh 'python3 pipeline/build.py "$VARIANT" "$TAG"' } }
    stage('Scan')   { steps { sh 'python3 scanner/scan.py "$TAG" scan.json' } }
    stage('Gate')   {
      steps { script {
        def rc = sh(returnStatus: true, script: 'python3 pipeline/gate.py scan.json')
        if (rc == 3) { currentBuild.result = 'FAILURE'; error('Security gate blocked the image') }
        else if (rc != 0) { error("gate error ${rc}") }
      } }
    }
    stage('Load and deploy') { steps { sh 'python3 pipeline/deploy.py "$TAG"' } }
    stage('Arm monitor') {
      when { expression { params.ARM_MONITOR } }
      steps { build job: 'monitor', wait: false, parameters: [string(name: 'MODE', value: 'jenkins')] }
    }
  }
  post {
    always {
      archiveArtifacts artifacts: '*.json', allowEmptyArchive: true
      sh '''python3 - <<'PY'
import json, os, glob
rec = dict(build=int(os.environ['BUILD_NUMBER']), variant=os.environ.get('VARIANT'), tag=os.environ.get('TAG'))
for f in ('build', 'scan', 'gate', 'deploy'):
    if os.path.exists(f + '.json'):
        d = json.load(open(f + '.json'))
        if f == 'scan': d = {k: d[k] for k in ('release', 'packages', 'beta', 'n_findings', 'n_fixable', 'seconds_total', 'seconds_read')}
        rec[f] = d
os.makedirs(os.environ['RESULTS'], exist_ok=True)
open(os.path.join(os.environ['RESULTS'], 'ci_builds.jsonl'), 'a').write(json.dumps(rec) + '\\n')
PY'''
      sh 'rm -f build.json scan.json gate.json deploy.json'
    }
  }
}
