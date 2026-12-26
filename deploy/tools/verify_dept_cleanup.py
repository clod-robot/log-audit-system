# -*- coding: utf-8 -*-
"""部门清理回归验证：关键接口 + 数据范围解析"""
import json, sys
sys.path.insert(0, '.')
from captcha_login import login, api, get_env, require_env

BASE = 'http://192.168.100.3:8090/api'
t = login(get_env('ADMIN_USER', 'admin'), require_env('ADMIN_PASSWORD'), base=BASE)

def get(path):
    st, b = api('GET', path, token=t, base=BASE)
    try:
        return st, json.loads(b)
    except Exception:
        return st, b

ok = True
def check(name, cond, detail=''):
    global ok
    print(('PASS ' if cond else 'FAIL ') + name + (('  ' + str(detail)[:120]) if detail else ''))
    if not cond: ok = False

# 1. 用户列表：无 deptCode 字段
st, d = get('/access/users')
users = (d.get('data') or [])
check('GET /access/users', st == 200 and len(users) >= 1, f'st={st} n={len(users)}')
check('用户列表不含 deptCode', users and 'deptCode' not in users[0])

# 2. 角色列表：AUDITOR 范围已改 ALL，无 DEPT 值
st, d = get('/access/roles')
roles = (d.get('data') or [])
scopes = {r.get('roleCode'): r.get('dataScope') for r in roles}
check('GET /access/roles', st == 200 and len(roles) >= 1)
check('AUDITOR 数据范围=ALL', scopes.get('AUDITOR') == 'ALL', scopes)
check('无 DEPT 系数据范围', all('DEPT' not in (s or '') for s in scopes.values()), scopes)

# 3. 部门接口已删除：全局异常包装 code=404
st, d = get('/access/departments')
check('GET /access/departments 已移除(code=404)', isinstance(d, dict) and d.get('code') == 404, f'st={st} {str(d)[:120]}')

# 4. 日志检索正常（数据面回归）
st, d = get('/logs/search?page=1&size=5')
data = d.get('data') or {}
check('GET /logs/search', st == 200, f"st={st} total={data.get('total')}")

# 5. 态势接口正常
st, d = get('/situation/all')
check('GET /situation/all', st == 200, f'st={st}')

# 6. 报表字典正常
st, d = get('/custom-reports/dictionary')
check('GET /custom-reports/dictionary', st == 200, f'st={st}')

# 7. 我的权限接口
st, d = get('/access/my')
check('GET /access/my', st == 200 and (d.get('data') or {}).get('dataScope') == 'ALL', f'st={st} {str(d)[:120]}')

print('ALL PASS' if ok else 'HAS FAILURES')
sys.exit(0 if ok else 1)
