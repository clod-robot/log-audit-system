# -*- coding: utf-8 -*-
"""验证码登录并输出 JSON {"token": ...}，供 Playwright 脚本注入 localStorage"""
import json, sys
sys.path.insert(0, '.')
from captcha_login import login, get_env, require_env

t = login(get_env('ADMIN_USER', 'admin'), require_env('ADMIN_PASSWORD'),
          base='http://192.168.100.3:8090/api')
print(json.dumps({'token': t}))
