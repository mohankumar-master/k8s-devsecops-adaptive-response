"""Create the API token, the credential and the three pipeline jobs (ci, monitor, respond) on a fresh Jenkins, all from SCM."""
import base64, json, sys, urllib.request, urllib.parse, http.cookiejar, os
URL = os.environ.get('JENKINS_URL', 'http://127.0.0.1:8080'); USER = os.environ.get('JENKINS_USER', 'ci'); PW = open(os.environ.get('JENKINS_PW_FILE', '/work7/jenkins/admin.pw')).read().strip()
REPO = os.environ.get('REPO_URL', 'file:///home/claude/k8s-devsecops-adaptive-response')
cj = http.cookiejar.CookieJar(); op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj)); AUTH = 'Basic ' + base64.b64encode(f'{USER}:{PW}'.encode()).decode()
def req(path, data=None, ctype='application/x-www-form-urlencoded', crumb=None):
    h = {'Authorization': AUTH, 'Content-Type': ctype}
    if crumb: h[crumb[0]] = crumb[1]
    return op.open(urllib.request.Request(URL + path, data=data, headers=h, method='POST' if data is not None else 'GET'), timeout=60)
c = json.load(req('/crumbIssuer/api/json')); crumb = (c['crumbRequestField'], c['crumb'])
def groovy(script): return req('/scriptText', urllib.parse.urlencode({'script': script}).encode(), crumb=crumb).read().decode()
tok = groovy("""import jenkins.security.ApiTokenProperty
def u = hudson.model.User.get('%s'); def p = u.getProperty(ApiTokenProperty.class)
def t = p.tokenStore.generateNewToken('pipeline'); u.save(); println t.plainValue""" % USER).strip()
open('/work7/jenkins/api.token', 'w').write(tok); os.chmod('/work7/jenkins/api.token', 0o600)
print(groovy("""import com.cloudbees.plugins.credentials.*; import com.cloudbees.plugins.credentials.domains.*; import com.cloudbees.plugins.credentials.impl.*
def s = SystemCredentialsProvider.getInstance().getStore()
s.getCredentials(Domain.global()).findAll{ it.id == 'jenkins-api' }.each{ s.removeCredentials(Domain.global(), it) }
s.addCredentials(Domain.global(), new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, 'jenkins-api', 'API token used by the monitor to start the respond job', '%s', '%s'))
println 'credential ok'""" % (USER, tok)))
def job_xml(script, desc):
    return f"""<?xml version='1.1' encoding='UTF-8'?>
<flow-definition plugin="workflow-job"><description>{desc}</description><keepDependencies>false</keepDependencies><properties/>
<definition class="org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition" plugin="workflow-cps">
<scm class="hudson.plugins.git.GitSCM" plugin="git"><configVersion>2</configVersion><userRemoteConfigs><hudson.plugins.git.UserRemoteConfig><url>{REPO}</url></hudson.plugins.git.UserRemoteConfig></userRemoteConfigs>
<branches><hudson.plugins.git.BranchSpec><name>*/main</name></hudson.plugins.git.BranchSpec></branches><doGenerateSubmoduleConfigurations>false</doGenerateSubmoduleConfigurations><submoduleCfg class="empty-list"/><extensions/></scm>
<scriptPath>{script}</scriptPath><lightweight>true</lightweight></definition><triggers/><disabled>false</disabled></flow-definition>"""
for name, script, desc in (('ci', 'Jenkinsfile', 'Build, scan, gate, deploy'), ('monitor', 'jenkins/monitor.Jenkinsfile', 'Attack monitor'), ('respond', 'jenkins/respond.Jenkinsfile', 'Severity-tiered response')):
    x = job_xml(script, desc).encode()
    try: req(f'/job/{name}/config.xml', x, 'application/xml', crumb); print('updated', name)
    except urllib.error.HTTPError: req(f'/createItem?name={name}', x, 'application/xml', crumb); print('created', name)
