#!/usr/bin/env python3
"""三权分立功能验证：三权账号各自能做/不能做的边界 + 监督闭环。"""
from captcha_login import login as captcha_login, get_env, require_env
import argparse
import json
import sys
import urllib.error
import urllib.request

ADMIN = (get_env("ADMIN_USER", "admin"), require_env("ADMIN_PASSWORD"))
SYS = (get_env("SYS_ADMIN_USER", "gov_sys_adm"), require_env("SYS_ADMIN_PASSWORD"))
SEC = (get_env("SEC_ADMIN_USER", "gov_sec_adm"), require_env("SEC_ADMIN_PASSWORD"))
AUD = (get_env("AUDIT_ADMIN_USER", "gov_aud_adm"), require_env("AUDIT_ADMIN_PASSWORD"))


def client(host):
    base = f"http://{host}/api"

    def req(method, path, token=None, body=None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(r, timeout=25) as resp:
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
    fails = []

    def check(name, got, expect):
        ok = got == expect
        if not ok:
            fails.append(name)
        print(f"  [{'OK ' if ok else 'BAD'}] {name}: {got} (期望 {expect})")

    admin = captcha_login(ADMIN[0], ADMIN[1])
    print("[OK] admin 登录")

    # 建三权账号
    for u, role in ((SYS, "SYS_ADMIN"), (SEC, "SEC_ADMIN"), (AUD, "AUDIT_ADMIN")):
        st, body = req("POST", "/access/users/save", admin, {
            "username": u[0], "realName": role, "role": role,
            "status": "1", "password": u[1], "roles": role})
        check(f"创建 {u[0]}({role})", st, 200)

    sys_tok, e1 = login(req, *SYS)
    sec_tok, e2 = login(req, *SEC)
    aud_tok, e3 = login(req, *AUD)
    for name, tok, err in (("SYS", sys_tok, e1), ("SEC", sec_tok, e2), ("AUD", aud_tok, e3)):
        print(f"[{'OK' if tok else 'FAIL'}] {name} 登录" + (f" {err}" if err else ""))

    print("\n== 系统管理员 SYS_ADMIN ==")
    st, b = req("GET", "/settings", sys_tok); check("查看系统设置", st, 200)
    st, b = req("GET", "/cluster/nodes", sys_tok); check("查看节点", st, 200)
    st, b = req("POST", "/rules/save", sys_tok, {"ruleCode": "GOV-T1", "ruleName": "x"}); check("改检测规则(禁)", st, 403)
    st, b = req("POST", "/access/users/save", sys_tok, {"username": "x1", "password": "12345678"}); check("改用户权限(禁)", st, 403)
    st, b = req("GET", "/gov/operation-logs?page=1&size=5", sys_tok); check("读操作日志(禁)", st, 403)

    print("\n== 安全管理员 SEC_ADMIN ==")
    st, b = req("GET", "/access/users", sec_tok); check("查看用户列表", st, 200)
    st, b = req("POST", "/gov/password-policy", sec_tok, {"minLength": 9}); check("改密码策略", st, 200)
    st, b = req("GET", "/settings", sec_tok); check("改系统设置(禁)", st, 403)
    st, b = req("POST", "/collect/datasources/save", sec_tok, {"sourceName": "x", "protocol": "HTTP"}); check("改采集接入(禁)", st, 403)
    st, b = req("GET", "/gov/operation-logs?page=1&size=5", sec_tok); check("读操作日志(禁)", st, 403)

    print("\n== 审计管理员 AUDIT_ADMIN ==")
    st, b = req("GET", "/gov/operation-logs?page=1&size=10", aud_tok); check("读操作日志", st, 200)
    if st == 200:
        d = json.loads(b)["data"]
        usernames = [r.get("username") for r in d.get("list", [])]
        print(f"        最近操作人: {usernames[:5]}  total={d.get('total')}")
        has_sec = any(u == SEC[0] for u in usernames)
        check("监督闭环：SEC_ADMIN 的操作被记录", has_sec, True)
    st, b = req("GET", "/gov/supervision", aud_tok); check("监督概览", st, 200)
    st, b = req("GET", "/gov/matrix", aud_tok); check("三权矩阵", st, 200)
    st, b = req("POST", "/gov/password-policy", aud_tok, {"minLength": 8}); check("改密码策略(禁)", st, 403)
    st, b = req("POST", "/access/users/save", aud_tok, {"username": "x2", "password": "12345678"}); check("改账号(禁)", st, 403)
    st, b = req("GET", "/settings", aud_tok); check("改系统配置(禁)", st, 403)
    st, b = req("GET", "/forensic/history?page=1&size=5", aud_tok); check("审计分析(检索历史)", st, 200)

    # 密码策略生效验证：SEC_ADMIN 用策略内不合规密码建用户应被拒
    # （控制器统一返回 HTTP 200 + body.code=400 的业务码口径）
    st, b = req("POST", "/access/users/save", sec_tok, {"username": "weakpw_user", "password": "abc12345"})
    code = json.loads(b).get("code") if st == 200 else st
    check("弱密码被密码策略拦截(minLength=9)", code, 400)
    req("POST", "/gov/password-policy", sec_tok, {"minLength": 8})  # 恢复默认

    print()
    if fails:
        print(f"[RESULT] {len(fails)} 项不符: {fails}")
        return 2
    print("[RESULT] 三权分立矩阵全部符合预期")
    return 0


if __name__ == "__main__":
    sys.exit(main())
