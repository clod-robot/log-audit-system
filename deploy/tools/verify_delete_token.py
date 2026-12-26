#!/usr/bin/env python3
"""删除令牌闭环验证：规则删除→同编码重建→再删→再建，全部应成功。

（修复前：软删行占用 uk_rule_code，第二次重建即触发 1062 静默失败）
"""
from captcha_login import login as captcha_login, get_env, require_env
import json
import sys
import urllib.error
import urllib.request

BASE = "http://192.168.100.3:8090/api"


def req(method, path, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    r = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=25) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


tk = captcha_login(get_env("ADMIN_USER", "admin"), require_env("ADMIN_PASSWORD"))

fails = []
for round_no in (1, 2, 3):
    code = f"GOV-SD-LOOP{round_no}"
    # 重建同编码规则
    st, b = req("POST", "/rules/save", tk, {"ruleCode": code, "ruleName": f"删除令牌验证{round_no}",
                                            "ruleCategory": "访问控制", "ruleType": "simple",
                                            "conditionExpr": "GOV-SD-LOOP-TEST", "threatLevel": 3, "riskScore": 50, "enabled": 0})
    ok = st == 200 and json.loads(b).get("code") == 200
    if not ok:
        fails.append(f"R{round_no}-create")
    print(f"R{round_no} 创建 {code}: HTTP{st} code={json.loads(b).get('code')}")

    # 找到 id 并删除
    st, b = req("GET", f"/rules/page?page=1&size=20&keyword={code}", tk)
    rid = None
    for r in json.loads(b)["data"]["list"]:
        if r.get("ruleCode") == code:
            rid = r["id"]
            break
    st, b = req("DELETE", f"/rules/{rid}", tk)
    ok = st == 200 and json.loads(b).get("code") == 200
    if not ok:
        fails.append(f"R{round_no}-delete")
    print(f"R{round_no} 删除 id={rid}: HTTP{st} code={json.loads(b).get('code')}")

print()
if fails:
    print(f"[RESULT] 失败: {fails}")
    sys.exit(2)
print("[RESULT] 删除令牌闭环 3 轮全部成功（软删不再阻塞同键重建）")
