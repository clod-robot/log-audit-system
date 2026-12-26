#!/usr/bin/env python3
"""部署后全量回归：核心接口矩阵 + 数据范围 + 鉴权边界。

用法：python deploy/tools/regress_all.py [--host 192.168.100.3:8090]
"""
from captcha_login import login as captcha_login, get_env, require_env
import argparse
import json
import sys
import urllib.error
import urllib.request

ADMIN_USER = get_env("ADMIN_USER", "admin")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.100.3:8090")
    ap.add_argument("--user", default=ADMIN_USER)
    ap.add_argument("--password", default=None)
    args = ap.parse_args()
    if not args.password:
        args.password = require_env("ADMIN_PASSWORD")
    base = f"http://{args.host}/api"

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
            return -1, str(e)[:100]

    token = captcha_login(args.user, args.password)
    print("[OK] 登录（含验证码）")

    checks = [
        ("GET", "/access/my", None),
        ("GET", "/access/users", None),
        ("GET", "/access/roles", None),
        ("GET", "/dashboard/overview", None),
        ("GET", "/dashboard/trend?hours=24", None),
        ("GET", "/dashboard/distribution", None),
        ("GET", "/dashboard/attack-types", None),
        ("GET", "/dashboard/geo", None),
        ("POST", "/logs/search", {"page": 1, "size": 5}),
        ("POST", "/forensic/search", {"page": 1, "size": 5}),
        ("POST", "/forensic/timeline", {}),
        ("GET", "/forensic/history?page=1&size=5", None),
        ("POST", "/alerts/page", {"page": 1, "size": 5}),
        ("GET", "/alerts/statistics", None),
        ("GET", "/response/actions", None),
        ("GET", "/response/rules", None),
        ("GET", "/response/executions", None),
        ("GET", "/situation/all", None),
        ("GET", "/situation/retention", None),
        ("GET", "/situation/asset-level", None),
        ("GET", "/situation/alert-compliance", None),
        ("GET", "/situation/top-risk-assets", None),
        ("GET", "/collect/datasources/page", None),
        ("GET", "/collect/datasources/protocols", None),
        ("GET", "/collect/agents/page", None),
        ("GET", "/collect/rules/page", None),
        ("GET", "/cloud/accounts", None),
        ("GET", "/reports/catalog", None),
        ("GET", "/reports/catalog/facets", None),
        ("GET", "/reports/catalog/records", None),
        ("GET", "/custom-reports/list", None),
        ("GET", "/custom-reports/dictionary", None),
        ("GET", "/compliance/standards", None),
        ("GET", "/compliance/checks", None),
        ("POST", "/sse/ticket", None),
        ("GET", "/settings", None),
        ("GET", "/assets/page", None),
        ("GET", "/cluster/nodes", None),
        ("GET", "/notifications/channels", None),
        ("GET", "/notifications/policies", None),
        ("GET", "/notifications/messages?page=1&size=5", None),
        ("GET", "/rules/page", None),
    ]

    fails = []
    for method, path, body in checks:
        st, raw = req(method, path, token=token, body=body)
        ok = st == 200
        print(f"  [{'OK' if ok else 'FAIL'}] {st:>4} {method:<4} {path}")
        if not ok:
            fails.append((method, path, st, raw[:160]))

    # 鉴权边界：无 token 必须 401
    print("\n[鉴权边界] 无 token 访问敏感接口：")
    for path in ["/access/users", "/logs/search", "/collect/datasources/page"]:
        st, _ = req("GET", path)
        ok = st == 401
        print(f"  [{'OK' if ok else 'FAIL'}] {st} GET {path}")
        if not ok:
            fails.append(("GET", path, st, "expected 401"))

    print(f"\n结果：{len(checks) + 3 - len(fails)} 通过 / {len(fails)} 失败")
    for f in fails:
        print("  FAIL:", f)
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
