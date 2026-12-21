#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R4 SOAR 冒烟验证脚本（需在已部署的后端 + MySQL 环境运行）。

端到端验证一条「告警 → 条件 → 封禁（dry-run）→ 通知」剧本：
  1. GET  /soar/summary、/soar/actions 确认鉴权与 SOAR 模块可用；
  2. 取一条真实告警（ALERT_ID 指定，或取 /alerts/page 第一条）；
  3. POST /soar/playbooks/save  创建剧本（DAG 校验 + 版本 1）；
  4. POST /soar/playbooks/{id}/run?alertId=&dryRun=1 以演练模式异步执行；
  5. 轮询 GET /soar/executions/{id}，断言执行成功、节点轨迹依次为 cond/block/notify 且均 SUCCEEDED、
     封禁与通知节点摘要均为 dry-run（未实际发起外部请求、未写通知库）；
  6. GET /soar/executions/export 与 /soar/approvals/export 校验 CSV（UTF-8 BOM + 表头 + 包含本次执行）；
  7. 默认逻辑删除测试剧本（执行记录保留）；--keep 则保留剧本便于在「自动化响应」页查看。

用法（Git Bash / Linux / macOS，任意目录下执行）：
    BASE_URL=http://127.0.0.1:8080 TOKEN=<登录后的 Bearer Token> python infra/scripts/soar_smoke.py
    # 可选：ALERT_ID=123 指定告警；--keep 保留测试剧本
    # TOKEN 获取：浏览器登录后 localStorage.getItem('audit_token')

环境变量：BASE_URL（默认 http://127.0.0.1:8080）、TOKEN（必填）、ALERT_ID（可选）、
          SOAR_SMOKE_WAIT_SECONDS（轮询总时长，默认 30）。
脚本需要调用方账号具备 ADMIN 或 SEC_ADMIN 角色（SOAR 写权限）。
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

BASE_URL = (os.environ.get("BASE_URL") or "http://127.0.0.1:8080").rstrip("/")
API = BASE_URL + "/api"
TOKEN = os.environ.get("TOKEN") or ""
ALERT_ID = (os.environ.get("ALERT_ID") or "").strip()
WAIT_SECONDS = int(os.environ.get("SOAR_SMOKE_WAIT_SECONDS") or "30")
KEEP = "--keep" in sys.argv[1:]

TERMINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}
_passed = 0
_failed = 0


def http(method, path, body=None, expect_json=True, timeout=30):
    """返回 (http_status, 解析后的 JSON 或原始 bytes)。不抛 HTTPError，交由断言处理。"""
    url = API + path
    data = None
    headers = {"Authorization": "Bearer " + TOKEN, "Accept": "application/json"}
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            if expect_json:
                return resp.status, json.loads(raw.decode("utf-8"))
            return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read()
        if expect_json:
            try:
                return e.code, json.loads(raw.decode("utf-8"))
            except Exception:
                return e.code, {"code": e.code, "message": raw.decode("utf-8", "replace")}
        return e.code, raw


def check(name, cond, detail=""):
    global _passed, _failed
    if cond:
        _passed += 1
        print("  [PASS] " + name + ((" — " + str(detail)) if detail else ""))
    else:
        _failed += 1
        print("  [FAIL] " + name + ((" — " + str(detail)) if detail else ""))
    return cond


def api_ok(name, method, path, body=None):
    status, res = http(method, path, body)
    ok = status == 200 and isinstance(res, dict) and res.get("code") == 200
    check(name, ok, "HTTP %s, code=%s%s" % (status, res.get("code") if isinstance(res, dict) else "?",
                                            (" message=" + str(res.get("message"))) if isinstance(res, dict) and res.get("message") and res.get("message") != "success" else ""))
    return res if ok else None


def main():
    print("== R4 SOAR 冒烟验证 ==")
    print("目标: " + API + ("  (演练模式，不会发起真实封禁)"))
    if not TOKEN:
        print("缺少 TOKEN 环境变量：请先登录并在浏览器 localStorage.getItem('audit_token') 获取")
        return 2
    if not ALERT_ID:
        print("未指定 ALERT_ID，将尝试从 /alerts/page 取第一条告警")

    # ---------- 1. 模块可用性 ----------
    summary = api_ok("GET /soar/summary 可访问", "GET", "/soar/summary?days=1")
    if not summary:
        print("SOAR 接口不可用或鉴权失败，终止")
        return 1
    d = (summary.get("data") or {})
    print("  概览: total=%s active=%s pendingApprovals=%s" % (d.get("total"), d.get("active"), d.get("pendingApprovals")))
    actions = api_ok("GET /soar/actions 可访问", "GET", "/soar/actions")
    if actions is not None:
        print("  动作目录数量: %s" % len(actions.get("data") or []))

    # ---------- 2. 取告警 ----------
    alert_id = ALERT_ID
    alert_row = None
    if not alert_id:
        page = api_ok("POST /alerts/page 查询告警", "POST", "/alerts/page?page=1&size=20", {})
        rows = ((page or {}).get("data") or {}).get("list") or []
        if not rows:
            print("告警库为空：请先导入日志产生告警，或用 ALERT_ID=<告警ID> 指定一条已存在告警，终止")
            return 1
        alert_row = next((r for r in rows if r.get("sourceIp")), rows[0])
        alert_id = str(alert_row.get("id"))
    else:
        page = api_ok("POST /alerts/page 查询告警", "POST", "/alerts/page?page=1&size=20", {})
        rows = ((page or {}).get("data") or {}).get("list") or []
        alert_row = next((r for r in rows if str(r.get("id")) == str(alert_id)), None)
    print("  使用告警 ALERT_ID=" + str(alert_id))
    # 系统资源类告警没有 sourceIp；演练剧本为封禁动作显式指定一个 RFC 5737 文档地址，
    # 避免因告警缺少源IP 导致 BLOCK_IP 适配器在参数校验阶段失败（不涉及真实外呼）。
    block_params = {}
    if alert_row is not None and not alert_row.get("sourceIp"):
        block_params["ip"] = "203.0.113.10"
        print("  该告警无 sourceIp，封禁动作使用演练目标 IP=203.0.113.10")

    # ---------- 3. 创建剧本 ----------
    code = "smoke-%d" % int(time.time())
    graph = {
        "start": "cond",
        "nodes": [
            {
                "key": "cond",
                "type": "CONDITION",
                "name": "条件：告警有效（alertId > 0）",
                "config": {"branches": [{"expr": "alertId > 0", "next": "block"}]},
                "next": "notify"
            },
            {
                "key": "block",
                "type": "ACTION",
                "name": "封禁源IP（演练）",
                "config": {
                    "actionType": "BLOCK_IP",
                    "name": "封禁源IP",
                    "riskLevel": "HIGH",
                    "url": "http://127.0.0.1:9/firewall/block",
                    "method": "POST",
                    "bodyTemplate": "{\"action\":\"block\",\"ip\":\"${ip}\",\"reason\":\"soar-smoke\"}",
                    "params": block_params
                },
                "next": "notify"
            },
            {
                "key": "notify",
                "type": "ACTION",
                "name": "通知值班",
                "config": {
                    "actionType": "NOTIFY",
                    "name": "站内通知",
                    "params": {
                        "title": "SOAR冒烟：${alertTitle}",
                        "content": "告警 ${alertId} 命中剧本 ${playbookCode}，源IP ${sourceIp}（dry-run）"
                    }
                }
            }
        ]
    }
    payload = {
        "playbookCode": code,
        "name": "冒烟：告警→条件→封禁→通知",
        "description": "由 infra/scripts/soar_smoke.py 创建的演练剧本，可删除",
        "graphJson": json.dumps(graph, ensure_ascii=False),
        "triggerMinLevel": 1,
        "triggerAlertType": "",
        "autoExecute": 0,
        "dryRun": 1,
        "enabled": 1,
        "timeoutSeconds": 300
    }
    saved = api_ok("POST /soar/playbooks/save 创建剧本（DAG 校验）", "POST", "/soar/playbooks/save", payload)
    if not saved:
        return 1
    pb = saved.get("data") or {}
    pb_id = pb.get("id")
    check("新建剧本版本为 1", pb.get("version") == 1, "version=%s id=%s" % (pb.get("version"), pb_id))

    exit_code = 1
    try:
        # ---------- 4. 运行（演练） ----------
        run = api_ok("POST /soar/playbooks/%s/run?alertId=%s&dryRun=1 触发运行" % (pb_id, alert_id),
                     "POST", "/soar/playbooks/%s/run?alertId=%s&dryRun=1" % (pb_id, alert_id))
        if not run:
            return 1
        exec_id = (run.get("data") or {}).get("id")
        check("返回执行 ID", exec_id is not None, "executionId=%s" % exec_id)

        # ---------- 5. 轮询执行轨迹 ----------
        detail = None
        deadline = time.time() + WAIT_SECONDS
        last_status = None
        while time.time() < deadline:
            status, res = http("GET", "/soar/executions/%s" % exec_id)
            if status == 200 and res.get("code") == 200:
                detail = res.get("data") or {}
                last_status = (detail.get("execution") or {}).get("status")
                if last_status in TERMINAL:
                    break
            time.sleep(0.5)
        if detail is None:
            check("GET /soar/executions/{id} 可用于查询轨迹", False, "无法获取执行详情")
            return 1
        exec_obj = detail.get("execution") or {}
        runs = detail.get("nodeRuns") or []
        print("  执行状态: %s，节点轨迹 %d 条" % (exec_obj.get("status"), len(runs)))
        for r in runs:
            print("    - %-8s %-10s %-10s attempt=%s %s" % (
                r.get("nodeKey"), r.get("nodeType"), r.get("status"), r.get("attempt"),
                ("err=" + str(r.get("errorMsg"))) if r.get("errorMsg") else ""))
        ok_exec = check("执行终态为 SUCCEEDED", exec_obj.get("status") == "SUCCEEDED",
                        "status=%s err=%s" % (exec_obj.get("status"), exec_obj.get("errorMsg") or "-"))
        check("执行标记为演练模式(dryRun=1)", exec_obj.get("dryRun") == 1)
        keys = [r.get("nodeKey") for r in runs]
        check("节点轨迹包含 cond → block → notify 且顺序正确", keys == ["cond", "block", "notify"], "实际: " + ",".join(map(str, keys)))
        by_key = {r.get("nodeKey"): r for r in runs}
        check("条件节点 cond 命中 block 分支",
              '"next":"block"' in (by_key.get("cond", {}).get("outputJson") or "")
              or '"next": "block"' in (by_key.get("cond", {}).get("outputJson") or ""),
              by_key.get("cond", {}).get("outputJson"))
        for k in ("cond", "block", "notify"):
            check("节点 %s 状态为 SUCCEEDED" % k, (by_key.get(k) or {}).get("status") == "SUCCEEDED",
                  (by_key.get(k) or {}).get("errorMsg") or "")
        check("封禁节点摘要为 dry-run（未实际调用防火墙）",
              "dry-run" in (by_key.get("block", {}).get("outputJson") or ""),
              (by_key.get("block", {}).get("outputJson") or "")[:160])
        check("通知节点摘要为 dry-run（未写通知库）",
              "dry-run" in (by_key.get("notify", {}).get("outputJson") or ""),
              (by_key.get("notify", {}).get("outputJson") or "")[:160])
        check("节点轨迹中不含高危审批暂停（演练跳过审批）",
              not [a for a in (detail.get("approvals") or []) if a.get("executionId") == exec_id],
              "approvals=%d" % len(detail.get("approvals") or []))
        check("执行状态与轨迹断言全部通过", ok_exec)

        # ---------- 6. 导出 CSV ----------
        st, raw = http("GET", "/soar/executions/export?alertId=%s" % alert_id, expect_json=False)
        ok_csv = st == 200 and raw[:3] == b"\xef\xbb\xbf"
        text = raw.decode("utf-8", "replace") if raw else ""
        check("执行导出 CSV：HTTP 200 + UTF-8 BOM", ok_csv, "HTTP %s, bytes=%d" % (st, len(raw or b"")))
        check("执行导出 CSV：表头正确且包含本次执行",
              "执行ID,剧本编码,剧本名称" in text and (code in text), "含剧本编码=%s" % (code in text))
        st2, raw2 = http("GET", "/soar/approvals/export?executionId=%s" % exec_id, expect_json=False)
        text2 = raw2.decode("utf-8", "replace") if raw2 else ""
        check("审批导出 CSV：HTTP 200 + UTF-8 BOM + 表头",
              st2 == 200 and raw2[:3] == b"\xef\xbb\xbf" and "审批ID,执行ID,剧本编码" in text2,
              "HTTP %s, bytes=%d" % (st2, len(raw2 or b"")))

        # ---------- 7. 清理测试剧本 ----------
        if KEEP:
            print("  --keep：保留测试剧本 %s（id=%s）便于页面查看" % (code, pb_id))
        else:
            api_ok("DELETE /soar/playbooks/%s 清理测试剧本" % pb_id, "DELETE", "/soar/playbooks/%s" % pb_id)
        exit_code = 0 if _failed == 0 else 1
    finally:
        print("== 结果: %d 通过, %d 失败 ==" % (_passed, _failed))
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
