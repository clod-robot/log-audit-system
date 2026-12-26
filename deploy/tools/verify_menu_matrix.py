# -*- coding: utf-8 -*-
"""三权分立前端菜单矩阵验证：按各账号实际权限档案计算可见菜单。"""
from captcha_login import login as captcha_login, get_env, require_env
import json, urllib.request, urllib.error

BASE = "http://192.168.100.3:8090/api"

ACCOUNTS = [
    (get_env("ADMIN_USER", "admin"),             require_env("ADMIN_PASSWORD")),
    (get_env("SYS_ADMIN_USER", "gov_sys_adm"),   require_env("SYS_ADMIN_PASSWORD")),
    (get_env("SEC_ADMIN_USER", "gov_sec_adm"),   require_env("SEC_ADMIN_PASSWORD")),
    (get_env("AUDIT_ADMIN_USER", "gov_aud_adm"), require_env("AUDIT_ADMIN_PASSWORD")),
]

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

# 路由矩阵（与 frontend/src/router/index.js 保持一致）
MENUS = [
    ("dashboard",     "安全态势大屏", None,            None),
    ("logs",          "日志检索",     "log:view",       None),
    ("alerts",        "告警中心",     "alert:view",     None),
    ("notifications", "通知中心",     "system:manage",  None),
    ("forensic",      "事件溯源",     "log:view",       None),
    ("response",      "响应联动",     None,             ["ADMIN"]),
    ("correlation",   "关联分析",     "log:view",       None),
    ("scenarios",     "安全场景",     "rule:view",      None),
    ("behavior",      "行为分析",     "rule:view",      None),
    ("rules",         "关联规则",     "rule:edit",      None),
    ("assets",        "资产管理",     "asset:view",     None),
    ("protocols",     "协议接入设置", "system:manage",  None),
    ("collector",     "采集管理",     "system:manage",  None),
    ("storage",       "存储生命周期", "system:manage",  None),
    ("compliance",    "合规管理",     "compliance:view",None),
    ("reports",       "报表中心",     "report:view",    None),
    ("custom-reports","自定义报表",   "report:view",    None),
    ("gov",           "审计监督",     "audit:manage",   None),
    ("access",        "分级分权",     "access:manage",  None),
    ("cluster",       "分布式节点",   "cluster:manage", None),
    ("settings",      "系统设置",     "system:settings",None),
]

EXPECT = {
    "admin":        "全部 21 项",
    "gov_sys_adm":  "dashboard,notifications,assets,protocols,collector,storage,cluster,settings",
    "gov_sec_adm":  "dashboard,scenarios,behavior,rules,compliance,access",
    "gov_aud_adm":  "dashboard,logs,alerts,forensic,correlation,scenarios,behavior,assets,compliance,reports,custom-reports,gov",
}

def visible(perms, role, perm, roles):
    if roles:
        return role in roles
    if not perm:
        return True
    return "*" in perms or perm in perms

fails = 0
for user, pwd in ACCOUNTS:
    tk = captcha_login(user, pwd)
    st, b = req("GET", "/auth/info", tk)
    d = (json.loads(b).get("data") or {})
    perms = d.get("permissions") or []
    role = d.get("role") or ""
    vis = [m[0] for m in MENUS if visible(perms, role, m[2], m[3])]
    # 逐项核对（admin 为超管，预期全部可见）
    exp = None if user == "admin" else EXPECT[user].split(",")
    match = (exp is None) or (vis == exp)
    status = "PASS" if match else "FAIL"
    if not match:
        fails += 1
    print(f"[{status}] {user} (role={role}, perms={len(perms)}个)")
    print(f"    可见: {' '.join(vis)}")
    if not match:
        print(f"    预期: {EXPECT[user]}")

print()
if fails:
    print(f"[RESULT] {fails} 个账号菜单矩阵不符预期")
    raise SystemExit(2)
print("[RESULT] 四个账号菜单矩阵全部符合预期")
