# -*- coding: utf-8 -*-
"""验证 Syslog 首次上报自动登记数据源，且重复上报不重复建源。"""
import json
import socket
import time
from captcha_login import login, api, get_env, require_env

BASE = "http://192.168.100.3:8090/api"
HOST = "192.168.100.3"
UDP_PORT, TCP_PORT = 5140, 5141

token = login(get_env("ADMIN_USER", "admin"), require_env("ADMIN_PASSWORD"), base=BASE)
print("登录成功")

def count_sources(protocol):
    st, b = api("GET", "/collect/datasources/page?page=1&size=200&protocol=" + protocol,
                token=token, base=BASE)
    return int((json.loads(b).get("data") or {}).get("total", 0) or 0)

def send_udp(msg):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(msg.encode(), (HOST, UDP_PORT))
    s.close()

# 基线
before = count_sources("SYSLOG_UDP")
print("基线 SYSLOG_UDP 数据源数:", before)

# 发两条不同来源 IP 的日志（用 clientIp=127.0.0.1，本地回环）
msg1 = "<165>1 2026-11-27T17:30:00+08:00 test-host app 1 ID47 auto-register-test-1"
send_udp(msg1)
print("已发送第 1 条 syslog UDP")
time.sleep(3)

after1 = count_sources("SYSLOG_UDP")
print("第 1 条后数据源数:", after1)

# 再发一条，同一来源，不应重复建
msg2 = "<165>1 2026-11-27T17:30:05+08:00 test-host app 1 ID48 auto-register-test-2"
send_udp(msg2)
print("已发送第 2 条 syslog UDP")
time.sleep(3)

after2 = count_sources("SYSLOG_UDP")
print("第 2 条后数据源数:", after2)

if after1 > before:
    print("首次上报自动登记: 通过 (+%d)" % (after1 - before))
else:
    print("首次上报自动登记: 未生效")
if after2 == after1:
    print("重复上报不重复建源: 通过")
else:
    print("重复上报不重复建源: 失败 (+%d)" % (after2 - after1))

# 打印新增的数据源
st, b = api("GET", "/collect/datasources/page?page=1&size=200&protocol=SYSLOG_UDP",
            token=token, base=BASE)
for r in ((json.loads(b).get("data") or {}).get("list") or []):
    print("  数据源:", r.get("id"), r.get("sourceName"), "host=", r.get("host"),
          "type=", r.get("remark"))
