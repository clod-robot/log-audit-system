#!/usr/bin/env python3
"""VIEWER 权限矩阵探测：确认只读账号在管理类接口上是否被 403 拦截。

用法：python deploy/tools/probe_viewer.py [--host 192.168.100.3:8090]
"""
from captcha_login import login as captcha_login, get_env, require_env
import argparse
import json
import sys
import urllib.error
import urllib.request

ADMIN = (get_env("ADMIN_USER", "admin"), require_env("ADMIN_PASSWORD"))
VIEWER = (get_env("PROBE_VIEWER_USER", "probe_viewer_chk"), require_env("PROBE_VIEWER_PASSWORD"))


def make_req(host):
    base = f"http://{host}/api"

    def req(method, path, token=None, body=None, timeout=25):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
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
    req = make_req(args.host)

    admin_tok, err = login(req, *ADMIN)
    if not admin_tok:
        print(f"[FAIL] admin 登录失败 {err}")
        return 1
    print("[OK] admin 登录")

    # 以固定口令创建/重置一个 VIEWER 账号，保证后续探测与历史测试账号无关
    st, body = req("POST", "/access/users/save", admin_tok, {
        "username": VIEWER[0],
        "realName": "权限探测只读账号",
        "role": "VIEWER",
        "status": "1",
        "password": VIEWER[1],
        "roles": "VIEWER",
    })
    print(f"[setup] 创建/重置 {VIEWER[0]} -> {st} {body[:160]}")
    if st != 200:
        return 1

    # 回读该账号在库中的真实角色，排除"账号本身就是高权角色"的干扰
    st, body = req("GET", "/access/users", admin_tok)
    if st == 200:
        users = json.loads(body)["data"]
        for u in users:
            if u.get("username") == VIEWER[0]:
                print(f"[db] role={u.get('role')} roles={u.get('roles')} status={u.get('status')}")
                break
    else:
        print(f"[warn] 读取用户列表失败 {st}")

    viewer_tok, err = login(req, *VIEWER)
    if not viewer_tok:
        print(f"[FAIL] viewer 登录失败 {err}")
        return 1
    print("[OK] viewer 登录")

    st, body = req("GET", "/access/my", viewer_tok)
    perms, scope = [], "?"
    if st == 200:
        d = json.loads(body)["data"]
        perms, scope = d.get("permissions"), d.get("dataScope")
    print(f"[viewer] dataScope={scope} permissions={perms}")

    matrix = [
        ("GET", "/access/users", 403, "用户列表"),
        ("GET", "/access/roles", 403, "角色列表"),
        ("GET", "/access/permissions", 403, "权限点目录"),
        ("GET", "/access/departments", 403, "部门列表"),
        ("GET", "/settings", 403, "系统设置"),
        ("GET", "/cluster/nodes", 403, "分布式节点"),
        ("GET", "/storage/overview", 403, "冷热存储"),
        ("GET", "/dashboard/overview", 200, "大屏总览"),
        ("POST", "/logs/search", 200, "日志检索"),
    ]
    fails = []
    for method, path, expect, name in matrix:
        body = {"page": 1, "size": 5} if method == "POST" else None
        st, txt = req(method, path, viewer_tok, body)
        flag = "OK " if st == expect else "BAD"
        if st != expect:
            fails.append((name, path, expect, st))
        print(f"  [{flag}] {name:10s} {path:36s} -> {st} (期望 {expect}) {txt[:100] if st != expect else ''}")

    print()
    # 数据面：同一检索条件，管理员与只读账号的可见行数应不同（VIEWER=SELF 只能看自己的日志）
    q = {"page": 1, "size": 1}
    st_a, body_a = req("POST", "/logs/search", admin_tok, q)
    st_v, body_v = req("POST", "/logs/search", viewer_tok, q)
    ta = json.loads(body_a)["data"].get("total") if st_a == 200 else f"HTTP{st_a}"
    tv = json.loads(body_v)["data"].get("total") if st_v == 200 else f"HTTP{st_v}"
    print(f"[scope] 同一检索：admin total={ta} / viewer total={tv}")
    if st_v != 200:
        fails.append(("数据面检索", "/logs/search", 200, st_v))
    elif isinstance(ta, int) and isinstance(tv, int) and tv > 0 and tv >= ta:
        fails.append(("数据面收敛", "/logs/search", f"<{ta}", tv))

    if fails:
        print(f"[RESULT] {len(fails)} 项越权或不符预期")
        return 2
    print("[RESULT] VIEWER 权限矩阵全部符合预期")
    return 0


if __name__ == "__main__":
    sys.exit(main())
