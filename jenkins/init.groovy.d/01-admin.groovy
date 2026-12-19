import jenkins.model.*
import hudson.security.*
def j = Jenkins.get()
def pw = new File('/work7/jenkins/admin.pw').text.trim()
def realm = new HudsonPrivateSecurityRealm(false)
if (realm.getUser('ci') == null) realm.createAccount('ci', pw)
j.setSecurityRealm(realm)
def strat = new FullControlOnceLoggedInAuthorizationStrategy(); strat.setAllowAnonymousRead(false)
j.setAuthorizationStrategy(strat)
j.setNumExecutors(4)
j.save()
