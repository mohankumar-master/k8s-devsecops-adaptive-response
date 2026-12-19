// Long-running attack monitor; dispatches confirmed attacks to the 'respond' job (MODE=jenkins) or handles them itself (MODE=inline).
pipeline {
  agent any
  parameters {
    choice(name: 'MODE', choices: ['jenkins', 'inline'], description: 'Where the response runs')
    string(name: 'MAX_EVENTS', defaultValue: '1000000', description: 'Stop after this many responses')
  }
  environment { RESULTS = '/work7/results' }
  stages {
    stage('Monitor') {
      steps {
        withCredentials([usernamePassword(credentialsId: 'jenkins-api', usernameVariable: 'JUSER', passwordVariable: 'JTOKEN')]) {
          sh 'python3 -u respond/detect.py --mode "$MODE" --out "$RESULTS/events.jsonl" --max-events "$MAX_EVENTS"'
        }
      }
    }
  }
}
