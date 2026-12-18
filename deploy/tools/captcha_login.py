# -*- coding: utf-8 -*-
"""带图形验证码的登录助手：OCR 识别验证码，一次性登录后返回 JWT。
供回归/验证脚本共用；验证码错误自动换一张重试。
"""
import base64
import json
import urllib.request
import urllib.error

BASE = "http://192.168.100.3:8090/api"
_OCR = None

def api(method, path, token=None, body=None, base=BASE):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=25) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

def _ocr_image(data_url):
    global _OCR
    if _OCR is None:
        import ddddocr
        _OCR = ddddocr.DdddOcr(show_ad=False)
    raw = base64.b64decode(data_url.split(",", 1)[1] if "," in data_url else data_url)
    return _OCR.classification(raw).strip()

def login(username, password, attempts=12, base=BASE):
    last = ""
    for _ in range(attempts):
        st, b = api("GET", "/auth/captcha", base=base)
        d = (json.loads(b).get("data") or {})
        cid, image = d.get("captchaId"), d.get("image")
        if not cid or not image:
            last = "验证码获取失败: " + b[:120]
            continue
        try:
            code = _ocr_image(image)
        except Exception as e:
            last = "OCR 失败: " + str(e)
            continue
        st, b = api("POST", "/auth/login", body={
            "username": username, "password": password,
            "captchaId": cid, "captchaCode": code
        }, base=base)
        d = json.loads(b)
        if d.get("code") == 200 and (d.get("data") or {}).get("token"):
            return d["data"]["token"]
        last = f"登录失败 {d.get('code')} {d.get('message')} (识别={code!r})"
    raise RuntimeError(last)

if __name__ == "__main__":
    import sys
    print(login(sys.argv[1], sys.argv[2])[:40] + "...")
