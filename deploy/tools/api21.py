# -*- coding: utf-8 -*-
"""测试机 192.168.100.21 API 调用助手：验证码 + MFA(TOTP) 登录，或直接执行 HTTP 请求。

用法:
  py -3 deploy/tools/api21.py login
  py -3 deploy/tools/api21.py call GET /soar/playbooks
  py -3 deploy/tools/api21.py call POST /soar/playbooks/save '{"playbookCode":"x",...}'
环境变量（或 deploy/.env，均不入库）:
  ADMIN_PASSWORD_10021  测试机 admin 密码（必填，不设默认值）
  ADMIN_MFA_SECRET_10021  TOTP Base32 密钥
"""
import os, sys, json, time, hmac, hashlib, base64, struct, urllib.request, urllib.error, urllib.parse

BASE = os.environ.get("API21_BASE", "http://192.168.100.21:8090/api")
HERE = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.normpath(os.path.join(HERE, "..", ".env"))


def load_env():
    vals = {}
    if os.path.exists(ENV_FILE):
        for line in open(ENV_FILE, encoding="utf-8"):
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip()
    return vals


def totp(secret, t=None):
    s = secret.replace(" ", "").upper()
    s += "=" * (-len(s) % 8)
    key = base64.b32decode(s)
    counter = int((t if t is not None else time.time()) // 30)
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000
    return "%06d" % code


def raw(method, path, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def login():
    sys.path.insert(0, HERE)
    import ddddocr
    ocr = ddddocr.DdddOcr(show_ad=False)
    env = load_env()
    password = os.environ.get("ADMIN_PASSWORD_10021") or env.get("ADMIN_PASSWORD_10021") or ""
    if not password:
        raise RuntimeError("ADMIN_PASSWORD_10021 未设置（环境变量或 deploy/.env）")
    secret = os.environ.get("ADMIN_MFA_SECRET_10021") or env.get("ADMIN_MFA_SECRET_10021", "")
    last = ""
    for _ in range(10):
        st, b = raw("GET", "/auth/captcha")
        d = json.loads(b).get("data") or {}
        cid, img = d.get("captchaId"), d.get("image")
        if not cid or not img:
            last = "captcha failed " + b[:120]
            continue
        code = ocr.classification(base64.b64decode(img.split(",", 1)[1] if "," in img else img)).strip()
        st, b = raw("POST", "/auth/login", body={"username": "admin", "password": password,
                                                 "captchaId": cid, "captchaCode": code})
        d = json.loads(b)
        data = d.get("data") or {}
        if d.get("code") == 200:
            if data.get("token"):
                return data["token"]
            if data.get("mfaRequired") and data.get("mfaToken"):
                # 等待进入新的 30s 步长，避免同一步长被 usedSteps 拒绝
                time.sleep(max(0, 30 - (time.time() % 30)) + 1)
                st2, b2 = raw("POST", "/auth/mfa/verify", body={"mfaToken": data["mfaToken"],
                                                                "code": totp(secret)})
                d2 = json.loads(b2)
                data2 = d2.get("data") or {}
                if d2.get("code") == 200 and data2.get("token"):
                    return data2["token"]
                last = "mfa failed " + b2[:200]
                continue
            last = "unexpected login data " + b[:200]
        else:
            last = "login failed %s %s (code=%r)" % (d.get("code"), d.get("message"), code)
    raise RuntimeError(last)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "login"
    if cmd == "login":
        print(login())
    elif cmd == "call":
        method, path = sys.argv[2], sys.argv[3]
        body = json.loads(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] else None
        token = os.environ.get("API21_TOKEN") or login()
        st, b = raw(method, path, token, body)
        print(st, b)
    elif cmd == "totp":
        print(totp(os.environ.get("ADMIN_MFA_SECRET_10021") or load_env().get("ADMIN_MFA_SECRET_10021", "")))
