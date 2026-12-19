// Severity-tiered response: minor -> contain in place, moderate -> isolate, severe -> migrate.
pipeline {
  agent any
  parameters {
    string(name: 'FAMILY', defaultValue: '', description: 'Attack family classified by the monitor')
    string(name: 'NODE', defaultValue: '', description: 'Node hosting the pod')
    string(name: 'PODIP', defaultValue: '', description: 'Pod IP')
    string(name: 'EVENT', defaultValue: '', description: 'Event id from the monitor')
  }
  environment { RESULTS = '/work7/results' }
  stages {
    stage('Respond') { steps { sh 'python3 respond/actions.py --family "$FAMILY" --node "$NODE" --podip "$PODIP" --event "$EVENT" --out "$RESULTS/responses.jsonl"' } }
  }
}
