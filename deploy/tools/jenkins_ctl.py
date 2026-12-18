# -*- coding: utf-8 -*-
"""Jenkins 任务控制：创建/触发/查询/取日志（Basic Auth + CSRF crumb）。"""
import sys, json, base64, urllib.request, urllib.error, urllib.parse, http.cookiejar

BASE = 'http://127.0.0.1:8080'
OPENER = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
USER = 'admin'
PWD = 'MAO5201314sm'
JOB = 'log-audit-cicd'

def auth():
    return 'Basic ' + base64.b64encode(f'{USER}:{PWD}'.encode()).decode()

def crumb():
    try:
        r = urllib.request.Request(BASE + '/crumbIssuer/api/json', headers={'Authorization': auth()})
        d = json.load(OPENER.open(r, timeout=15))
        return {d['crumbRequestField']: d['crumb']}
    except Exception:
        return {}

def call(method, path, data=None, headers=None):
    h = {'Authorization': auth()}
    if headers: h.update(headers)
    if method == 'POST':
        h.update(crumb())
    body = data.encode('utf-8') if isinstance(data, str) else data
    r = urllib.request.Request(BASE + path, data=body, headers=h, method=method)
    try:
        with OPENER.open(r, timeout=60) as resp:
            return resp.status, resp.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')

PIPELINE = '''pipeline {
  agent any
  options { timestamps() }
  stages {
    stage('Prepare Workspace') {
      steps {
        bat label: 'Copy source from local workspace', script: \'\'\'
@echo off
set "SRC=C:\\\\Users\\\\Administrator\\\\WorkBuddy\\\\2026-11-21-18-34-02\\\\log-audit-system"
robocopy "%SRC%" "%CD%" /E /XD node_modules target dist output .git /XF *.zip /NFL /NDL /NJH /NJS /NC /NS
if %ERRORLEVEL% GEQ 8 exit /b %ERRORLEVEL%
exit /b 0
\'\'\'
      }
    }
    stage('CI/CD Pipeline') {
      steps {
        bat label: 'Build, deploy and verify', script: \'\'\'
@echo off
"C:\\\\Program Files\\\\Git\\\\bin\\\\bash.exe" -c "CICD_ROOT=$(pwd) bash deploy/cicd_run.sh"
\'\'\'
      }
    }
  }
  post {
    always {
      archiveArtifacts artifacts: 'output/cicd/*/CI_CD_REPORT.md,output/cicd/*/artifacts.sha256,output/cicd/*/pipeline.log', allowEmptyArchive: true
    }
  }
}
'''

CONFIG = '''<?xml version='1.1' encoding='UTF-8'?>
<flow-definition plugin="workflow-job@1624.ve973eb_34e031">
  <actions/>
  <description>Log Audit System - local Jenkins CI/CD: copy source -&gt; quality gates -&gt; build -&gt; deploy 192.168.100.3 -&gt; regression</description>
  <keepDependencies>false</keepDependencies>
  <properties/>
  <definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition" plugin="workflow-cps@4403.4405.va_b_cdb_b_d0b_89f">
    <script>''' + PIPELINE + '''</script>
    <sandbox>true</sandbox>
  </definition>
  <triggers/>
  <disabled>false</disabled>
</flow-definition>
'''

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    if cmd == 'create':
        st, b = call('POST', f'/createItem?name={JOB}', CONFIG, {'Content-Type': 'text/xml; charset=utf-8'})
        print('create:', st, b[:300])
    elif cmd == 'reconfig':
        st, b = call('POST', f'/job/{JOB}/config.xml', CONFIG, {'Content-Type': 'text/xml; charset=utf-8'})
        print('reconfig:', st, b[:300])
    elif cmd == 'trigger':
        st, b = call('POST', f'/job/{JOB}/build')
        print('trigger:', st, b[:200])
    elif cmd == 'status':
        st, b = call('GET', f'/job/{JOB}/lastBuild/api/json')
        if st == 200:
            d = json.loads(b)
            print(json.dumps({'number': d.get('number'), 'building': d.get('building'),
                              'result': d.get('result'), 'timestamp': d.get('timestamp'),
                              'duration': d.get('duration')}, ensure_ascii=False))
        else:
            print('status:', st, b[:200])
    elif cmd == 'log':
        st, b = call('GET', f'/job/{JOB}/lastBuild/consoleText')
        print(b[-12000:])
    elif cmd == 'jobs':
        st, b = call('GET', '/api/json')
        print([(j['name'], j.get('url')) for j in json.loads(b).get('jobs', [])])
    else:
        print('usage: jenkins_ctl.py create|trigger|status|log|jobs')

if __name__ == '__main__':
    main()
