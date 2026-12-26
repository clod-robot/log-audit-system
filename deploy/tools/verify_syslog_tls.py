# -*- coding: utf-8 -*-
"""端到端验证 RFC5425 (Syslog over TLS, TCP 601)：
1) 接口下载证书 PEM；2) 用该证书信任 TLS 连接 601；
3) 发送 octet-counting 帧日志；4) 通过 API 查询确认入湖。
"""
import json
import socket
import ssl
import uuid
from captcha_login import login, api, get_env, require_env

BASE = "http://192.168.100.3:8090/api"
HOST = "192.168.100.3"
PORT = 601

token = login(get_env("ADMIN_USER", "admin"), require_env("ADMIN_PASSWORD"), base=BASE)
print("登录成功")

# 1) 下载证书（带 token 的 blob）
import urllib.request
req = urllib.request.Request(BASE + "/collect/datasources/protocols/SYSLOG_TLS/cert",
                             headers={"Authorization": "Bearer " + token})
with urllib.request.urlopen(req, timeout=15) as r:
    cert_pem = r.read().decode("ascii")
assert "BEGIN CERTIFICATE" in cert_pem, "证书下载内容异常"
open("/tmp/syslog-tls-cert.pem", "w").write(cert_pem)
print("证书已下载, 长度", len(cert_pem))

# 2) 建立信任该证书的 TLS 连接
ctx = ssl.create_default_context(cadata=cert_pem)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_REQUIRED
raw = socket.create_connection((HOST, PORT), timeout=10)
tls = ctx.wrap_socket(raw, server_hostname="log-audit-syslog")
print("TLS 握手成功, 协议:", tls.version(), " 加密套件:", tls.cipher()[0])

# 3) 发送 RFC5425 octet-counting 帧: "<len> <msg>"
event_id = "tls-e2e-" + uuid.uuid4().hex[:8]
msg = ('<165>1 2026-11-27T16:30:00+08:00 log-audit verify 1 ID47 '
       '[audit@1 eventId="%s" sourceIp="10.0.0.66"] RFC5425 TLS E2E test %s' % (event_id, event_id))
frame = ("%d %s" % (len(msg.encode()), msg)).encode()
tls.sendall(frame)
print("已发送 octet-counting 帧, 长度", len(frame))
tls.close()

# 4) 轮询 API 确认入湖（按关键字搜 eventId）
import time
found = False
for i in range(8):
    time.sleep(2)
    st, body = api("POST", "/logs/search", token=token,
                   body={"keyword": event_id}, base=BASE)
    d = json.loads(body)
    data = d.get("data") or {}
    total = int(data.get("total", 0) or 0)
    if total > 0:
        found = True
        print("入湖确认: 命中", total, "条, 耗时", (i + 1) * 2, "秒")
        break
if not found:
    print("警告: 未在日志检索中命中，最后响应:", body[:300])
print("=== E2E %s ===" % ("通过" if found else "未确认"))
