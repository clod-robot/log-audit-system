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

def _run_remote_script(deploy, body):
    """用临时命令文件执行远端脚本，避免把运行时凭据写入仓库内已跟踪文件。"""
    import tempfile
    fd, path = tempfile.mkstemp(prefix='locktest_', suffix='.cmd')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(body)
        out = subprocess.run(['python', 'ssh_helper.py', 'exec', '--cmd-file', path],
                             cwd=deploy, capture_output=True, text=True, timeout=60)
        return out.stdout + out.stderr
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def set_redis_digest(cid, digest):
    """通过 ssh_helper 在远端 Redis 覆盖验证码摘要（模拟人工读码），返回输出文本"""
    import os
    deploy = os.path.normpath(os.path.join(os.path.dirname(__file__), '..'))
    # 先取 Redis 密码（NOAUTH 需要认证）
    out = _run_remote_script(deploy, 'sudo grep REDIS_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2\n')
    pw = [l.strip() for l in out.splitlines() if l.strip()][-1]
    out = _run_remote_script(
        deploy,
        "sudo docker exec $(sudo docker ps -qf name=redis) sh -c "
        "'redis-cli -a %s --no-auth-warning SET audit:captcha:%s %s EX 300'\n"
        % (pw, cid, digest),
    )
    return out

if __name__ == '__main__':
    pass
