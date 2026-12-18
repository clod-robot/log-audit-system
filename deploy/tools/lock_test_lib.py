# -*- coding: utf-8 -*-
"""登录锁定全链路测试：构造 5 次真实验证码通过的失败登录 → 验证 429 锁定与 lock-status"""
import json, sys, os, hmac, hashlib, subprocess, urllib.request

SECRET = os.environ.get('AUDIT_JWT_SECRET', 'CHANGE_ME_TEST_SECRET').encode()
BASE = 'http://192.168.100.3:8090/api'
USER = 'locktest1'

def req(method, path, data=None):
    r = urllib.request.Request(BASE + path, method=method)
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        r.add_header('Content-Type', 'application/json')
    try:
        resp = urllib.request.urlopen(r, body, timeout=15)
        return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return json.loads(e.read().decode())

def set_redis_digest(cid, digest):
    """通过 ssh_helper 在远端 Redis 覆盖验证码摘要（模拟人工读码），返回输出文本"""
    import os, tempfile
    deploy = os.path.normpath(os.path.join(os.path.dirname(__file__), '..'))
    # 先取 Redis 密码（NOAUTH 需要认证）
    pw_file = os.path.join(deploy, '_redis_pw.cmd')
    with open(pw_file, 'w', encoding='utf-8') as f:
        f.write('sudo grep REDIS_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2\n')
    out = subprocess.run(['python', 'ssh_helper.py', 'exec', '--cmd-file', '_redis_pw.cmd'],
                         cwd=deploy, capture_output=True, text=True, timeout=60)
    pw = [l.strip() for l in (out.stdout + out.stderr).splitlines() if l.strip()][-1]
    cmd_file = os.path.join(deploy, '_locktest.cmd')
    with open(cmd_file, 'w', encoding='utf-8') as f:
        f.write("sudo docker exec $(sudo docker ps -qf name=redis) sh -c "
                "'redis-cli -a %s --no-auth-warning SET audit:captcha:%s %s EX 300'\n"
                % (pw, cid, digest))
    out = subprocess.run(['python', 'ssh_helper.py', 'exec', '--cmd-file', '_locktest.cmd'],
                         cwd=deploy, capture_output=True, text=True, timeout=60)
    return out.stdout + out.stderr

if __name__ == '__main__':
    pass
