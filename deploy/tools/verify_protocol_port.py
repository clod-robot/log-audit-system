# -*- coding: utf-8 -*-
"""验证接入协议改造：协议接口返回端口/接入方式，端口修改接口可持久化并回读。"""
import json
from captcha_login import login, api, get_env, require_env

BASE = "http://192.168.100.3:8090/api"
USER, PASS = get_env("ADMIN_USER", "admin"), require_env("ADMIN_PASSWORD")

token = login(USER, PASS, base=BASE)
print("登录成功, token 长度:", len(token))

st, body = api("GET", "/collect/datasources/protocols", token=token, base=BASE)
d = json.loads(body)
print("protocols HTTP", st, "code", d.get("code"))
protos = d.get("data") or []
print("协议数量:", len(protos))
for p in protos:
    print("  %-11s port=%-6s mode=%-6s available=%s" % (
        p["code"], p.get("port"), p.get("accessMode"), p.get("available")))

assert all("port" in p and "accessMode" in p for p in protos), "协议接口缺少 port/accessMode 字段"

# 找一个非 Syslog 协议做端口修改测试（无需重启即可回读），改完立即改回
target = next(p for p in protos if p["code"] == "JDBC")
orig = target["port"]
test_port = 13306 if orig != 13306 else 13307
st, body = api("PUT", "/collect/datasources/protocols/JDBC/port", token=token,
               body={"port": test_port}, base=BASE)
print("修改 JDBC 端口 -> %s: HTTP %s %s" % (test_port, st, body[:200]))
assert json.loads(body).get("code") == 200, "端口修改失败"

st, body = api("GET", "/collect/datasources/protocols", token=token, base=BASE)
now = next(p for p in json.loads(body)["data"] if p["code"] == "JDBC")
print("回读 JDBC 端口:", now["port"])
assert now["port"] == test_port, "端口未持久化"

# 改回原值
api("PUT", "/collect/datasources/protocols/JDBC/port", token=token,
    body={"port": orig}, base=BASE)
st, body = api("GET", "/collect/datasources/protocols", token=token, base=BASE)
back = next(p for p in json.loads(body)["data"] if p["code"] == "JDBC")
print("已还原 JDBC 端口:", back["port"])
print("=== 全部验证通过 ===")
