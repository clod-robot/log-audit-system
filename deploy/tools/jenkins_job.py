# -*- coding: utf-8 -*-
"""Jenkins 任务管理（基于 Jenkinsfile 生成流水线任务）。

用法：
  python deploy/tools/jenkins_job.py create     # 创建/覆盖任务
  python deploy/tools/jenkins_job.py trigger    # 触发构建
  python deploy/tools/jenkins_job.py status     # 查看最近一次构建
  python deploy/tools/jenkins_job.py log        # 输出控制台日志尾部
  python deploy/tools/jenkins_job.py jobs       # 列出所有任务
凭据可用环境变量覆盖：JENKINS_URL / JENKINS_USER / JENKINS_TOKEN
"""
import base64
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
JENKINSFILE = os.path.join(ROOT, 'Jenkinsfile')
_DEPLOY_ENV_FILE = os.path.join(ROOT, 'deploy', '.env')


def _load_deploy_env():
    vals = {}
    if os.path.isfile(_DEPLOY_ENV_FILE):
        with open(_DEPLOY_ENV_FILE, encoding='utf-8') as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                k, v = line.split('=', 1)
                vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


_ENV = _load_deploy_env()
BASE = (os.environ.get('JENKINS_URL') or _ENV.get('JENKINS_URL', 'http://127.0.0.1:8080')).rstrip('/')
USER = os.environ.get('JENKINS_USER') or _ENV.get('JENKINS_USER', 'admin')
PWD = os.environ.get('JENKINS_TOKEN') or _ENV.get('JENKINS_TOKEN', '')
if not PWD:
    raise SystemExit('缺少凭据：请设置环境变量 JENKINS_TOKEN（或写入 deploy/.env，参见 deploy/SECRETS.md）')
JOB = os.environ.get('JENKINS_JOB') or _ENV.get('JENKINS_JOB', 'log-audit-cicd')

OPENER = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def _auth():
    return 'Basic ' + base64.b64encode(f'{USER}:{PWD}'.encode()).decode()


def _crumb():
    try:
        req = urllib.request.Request(BASE + '/crumbIssuer/api/json', headers={'Authorization': _auth()})
        d = json.load(OPENER.open(req, timeout=15))
        return {d['crumbRequestField']: d['crumb']}
    except Exception:
        return {}


def call(method, path, data=None, headers=None):
    h = {'Authorization': _auth()}
    if headers:
        h.update(headers)
    if method == 'POST':
        h.update(_crumb())
    body = data.encode('utf-8') if isinstance(data, str) else data
    req = urllib.request.Request(BASE + path, data=body, headers=h, method=method)
    try:
        with OPENER.open(req, timeout=90) as resp:
            return resp.status, resp.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')


def job_config():
    script = open(JENKINSFILE, encoding='utf-8').read()
    desc = '日志审计系统构建流水线：源码同步 → 质量闸门 → 后端(mvn) → 前端(vite) → 制品归档；可选全链路部署'
    return f'''<?xml version='1.1' encoding='UTF-8'?>
<flow-definition plugin="workflow-job">
  <actions/>
  <description>{escape(desc)}</description>
  <keepDependencies>false</keepDependencies>
  <properties>
    <hudson.model.ParametersDefinitionProperty>
      <parameterDefinitions>
        <hudson.model.BooleanParameterDefinition>
          <name>DO_DEPLOY</name>
          <description>勾选后执行全链路：重建 + 部署到 192.168.100.3 + 冒烟 + 接口回归</description>
          <defaultValue>false</defaultValue>
        </hudson.model.BooleanParameterDefinition>
        <hudson.model.BooleanParameterDefinition>
          <name>SKIP_TESTS</name>
          <description>后端打包跳过单元测试</description>
          <defaultValue>true</defaultValue>
        </hudson.model.BooleanParameterDefinition>
        <hudson.model.ChoiceParameterDefinition>
          <name>NPM_MODE</name>
          <description>前端依赖安装方式</description>
          <choices class="java.util.Arrays$ArrayList">
            <a class="string-array">
              <string>ci</string>
              <string>install</string>
            </a>
          </choices>
        </hudson.model.ChoiceParameterDefinition>
      </parameterDefinitions>
    </hudson.model.ParametersDefinitionProperty>
  </properties>
  <definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition" plugin="workflow-cps">
    <script>{escape(script)}</script>
    <sandbox>true</sandbox>
  </definition>
  <triggers/>
  <disabled>false</disabled>
</flow-definition>
'''


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    if cmd in ('create', 'update'):
        cfg = job_config()
        st, body = call('GET', f'/job/{JOB}/config.xml')
        if st == 200:
            st2, b2 = call('POST', f'/job/{JOB}/config.xml', cfg,
                           {'Content-Type': 'text/xml; charset=utf-8'})
            print('update:', st2, b2[:300])
        else:
            st2, b2 = call('POST', '/createItem?name=' + urllib.parse.quote(JOB), cfg,
                           {'Content-Type': 'text/xml; charset=utf-8'})
            print('create:', st2, b2[:300])
    elif cmd == 'trigger':
        st, b = call('POST', f'/job/{JOB}/buildWithParameters?DO_DEPLOY=false&SKIP_TESTS=true&NPM_MODE=ci')
        print('trigger:', st, b[:200])
    elif cmd == 'status':
        st, b = call('GET', f'/job/{JOB}/lastBuild/api/json')
        if st == 200:
            d = json.loads(b)
            print(json.dumps({'number': d.get('number'), 'building': d.get('building'),
                              'result': d.get('result'),
                              'duration_sec': round((d.get('duration') or 0) / 1000, 1)},
                             ensure_ascii=False))
        else:
            print('status:', st, b[:200])
    elif cmd == 'log':
        st, b = call('GET', f'/job/{JOB}/lastBuild/consoleText')
        print(b[-14000:] if st == 200 else f'log: {st} {b[:200]}')
    elif cmd == 'jobs':
        st, b = call('GET', '/api/json?tree=jobs[name,color]')
        print(json.loads(b).get('jobs', []) if st == 200 else f'{st} {b[:200]}')
    else:
        print('usage: jenkins_job.py create|trigger|status|log|jobs')


if __name__ == '__main__':
    main()
