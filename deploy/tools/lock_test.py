# -*- coding: utf-8 -*-
"""登录锁定全链路测试：
1) 申请验证码拿到 captchaId
2) 用 JWT 密钥计算 code='aaaaa' 的 HMAC 摘要，经 SSH 写入 Redis 覆盖（测试辅助，等价于知道验证码）
3) 提交 5 次密码错误的登录（验证码正确）→ 应触发 1 小时锁定
4) 第 6 次登录 → 429；GET /auth/lock-status → locked=true
"""
import json, hmac, hashlib, os, subprocess, tempfile, urllib.request

SECRET = os.environ.get('AUDIT_JWT_SECRET', 'CHANGE_ME_TEST_SECRET').encode()
BASE = 'http://192.168.100.3:8090/api'
USER = 'locktest1'
PWD = 'wrong-password'
DEPLOY = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))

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

REDIS_PW = None

def ssh_run(body):
    fd, cmdfile = tempfile.mkstemp(prefix='locktest_', suffix='.cmd')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(body + '\n')
        out = subprocess.run(['python', 'ssh_helper.py', 'exec', '--cmd-file', cmdfile],
                             cwd=DEPLOY, capture_output=True, text=True, timeout=60)
        return out.stdout + out.stderr
    finally:
        try:
            os.remove(cmdfile)
        except OSError:
            pass

def redis_set(cid, digest):
    global REDIS_PW
    if REDIS_PW is None:
        out = ssh_run('sudo grep REDIS_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2')
        REDIS_PW = out.strip().splitlines()[-1].strip()
        print('  redis pw loaded, len=', len(REDIS_PW))
    return ssh_run('sudo docker exec $(sudo docker ps -qf name=redis) sh -c \'redis-cli -a %s --no-auth-warning SET audit:captcha:%s %s EX 300\'' % (REDIS_PW, cid, digest))

def one_failed_login(n):
    c = req('GET', '/auth/captcha')
    cid = c['data']['captchaId']
    digest = hmac.new(SECRET, (cid + ':aaaaa').encode(), hashlib.sha256).hexdigest()
    out = redis_set(cid, digest)
    if 'OK' not in out:
        print('  [warn] redis set:', out.strip()[:120])
    r = req('POST', '/auth/login', {'username': USER, 'password': PWD,
                                    'captchaId': cid, 'captchaCode': 'aaaaa'})
    print('attempt %d -> code=%s msg=%s' % (n, r.get('code'), r.get('message')))

if __name__ == '__main__':
    print('== lock-status before ==')
    print(json.dumps(req('GET', '/auth/lock-status?username=' + USER), ensure_ascii=False))
    print('== 5 wrong logins ==')
    for i in range(1, 6):
        one_failed_login(i)
    print('== 6th attempt (should be 429 locked) ==')
    one_failed_login(6)
    print('== lock-status after ==')
    print(json.dumps(req('GET', '/auth/lock-status?username=' + USER), ensure_ascii=False))
