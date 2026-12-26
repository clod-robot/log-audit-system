#!/usr/bin/env python3
"""数据面端到端：真实接入一条日志，验证 VIEWER(SELF) 看不到他人的数据。

用法：python deploy/tools/verify_scope_e2e.py [--host 192.168.100.3:8090]
"""
from captcha_login import login as captcha_login, get_env, require_env
import argparse
import json
import sys
import time
import urllib.error
import urllib.request

ADMIN = (get_env("ADMIN_USER", "admin"), require_env("ADMIN_PASSWORD"))
VIEWER = (get_env("SCOPE_E2E_VIEWER_USER", "scope_e2e_viewer"), require_env("SCOPE_E2E_VIEWER_PASSWORD"))
MARK = "SCOPE-E2E-" + str(int(time.time()))[-6:]


def client(host):
    base = f"http://{host}/api"

    def req(method, path, token=None, body=None, raw=None, extra=None, timeout=25):
        if raw is not None:
            data = raw.encode()
        else:
            data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if extra:
            headers.update(extra)
        r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001
            return -1, str(e)[:120]

    return req


def login(req, user, pwd):
    return captcha_login(user, pwd), None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.100.3:8090")
    args = ap.parse_args()
    req = client(args.host)

    admin_tok, err = login(req, *ADMIN)
    if not admin_tok:
        print(f"[FAIL] admin 登录失败 {err}")
        return 1
    print("[OK] admin 登录")

    st, body = req("POST", "/access/users/save", admin_tok, {
        "username": VIEWER[0], "realName": "数据面验证账号", "role": "VIEWER",
        "status": "1", "password": VIEWER[1], "roles": "VIEWER",
    })
    print(f"[setup] 创建/重置 {VIEWER[0]} -> {st}")
    if st != 200:
        print(body[:200])
        return 1

    st, body = req("POST", "/collect/datasources/save", admin_tok, {
        "sourceName": "scope_e2e_tmp", "protocol": "HTTP", "host": "127.0.0.1", "enabled": 1,
        "remark": MARK,
    })
    print(f"[setup] 创建 HTTP 数据源 -> {st} {body[:160]}")
    if st != 200:
        return 1
    ds_id = json.loads(body)["data"]["id"]

    st, body = req("POST", f"/collect/datasources/{ds_id}/token", admin_tok)
    if st != 200:
        print(f"[FAIL] 获取接入令牌失败 {st} {body[:160]}")
        return 1
    token = json.loads(body)["data"]["token"]
    print("[OK] 取得接入令牌")

    payload = json.dumps([{
        "eventName": MARK,
        "userName": "admin",
        "sourceIp": "10.9.9.9",
        "rawMessage": f"scope e2e marker {MARK}",
    }], ensure_ascii=False)
    st, body = req("POST", "/ingest/http", raw=payload, extra={"X-Ingest-Token": token})
    print(f"[ingest] -> {st} {body[:160]}")
    if st != 200 or int(json.loads(body)["data"].get("accepted", 0) or 0) < 1:
        print("[FAIL] 日志未被接收")
        return 2

    viewer_tok, err = login(req, *VIEWER)
    if not viewer_tok:
        print(f"[FAIL] viewer 登录失败 {err}")
        return 1

    q = {"page": 1, "size": 1, "keyword": MARK}
    st_a, body_a = req("POST", "/logs/search", admin_tok, q)
    st_v, body_v = req("POST", "/logs/search", viewer_tok, q)
    ta = json.loads(body_a)["data"].get("total") if st_a == 200 else -1
    tv = json.loads(body_v)["data"].get("total") if st_v == 200 else -1
    print(f"[scope] 关键字检索 {MARK}: admin total={ta} / viewer(SELF) total={tv}")

    ok = int(ta) >= 1 and int(tv) == 0
    print(f"[RESULT] {'行级数据范围生效' if ok else '数据范围未收敛，需排查'}")
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
