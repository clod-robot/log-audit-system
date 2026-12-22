# SOAR 剧本编排（R4）落地说明

> 对应差距审查 [R4](./一流SIEM差距审查与AI提示词.md)：Playbook DAG 编排（条件 / 动作 / 人工审批 / 等待 / 并行 / 子流程，超时、重试、失败分支、补偿动作）、动作目录（封禁 IP / 禁用账号 / 隔离主机预留适配器 / 通知 / Webhook / 创建工单）、高危审批 + dry-run 演练、前端自动化响应页（剧本列表、执行轨迹逐节点状态）。
> 硬约束保持：不回退安全基线；所有出站走 `SsrfSafeHttpClient` + 出站白名单；新增接口沿用 `@PreAuthorize` + 审计切面；无演示桩、无硬编码样例；单节点不扩容；不依赖 ES，MySQL / ES 两种部署行为一致。

---

## 0. 一览

| 能力 | 后端入口 | 前端入口（自动化响应页） | 权限 |
|---|---|---|---|
| 动作目录列表 | `GET /api/soar/actions` | 动作目录 tab | ADMIN / SEC_ADMIN / AUDITOR / AUDIT_ADMIN |
| 新增/修改动作 | `POST /api/soar/actions/save` | 动作目录 → 新建/编辑 | ADMIN / SEC_ADMIN |
| 启停动作 | `PUT /api/soar/actions/{id}/toggle?enabled=` | 动作目录 → 状态开关 | ADMIN / SEC_ADMIN |
| 删除动作（逻辑删除） | `DELETE /api/soar/actions/{id}` | 动作目录 → 删除 | ADMIN / SEC_ADMIN |
| 剧本列表 / 详情 | `GET /api/soar/playbooks`、`GET /api/soar/playbooks/{id}` | 剧本编排 tab | 同读权限 |
| 保存剧本（DAG 校验、版本 +1） | `POST /api/soar/playbooks/save` | 剧本编排 → 新建/编辑 | ADMIN / SEC_ADMIN |
| 启停 / 删除剧本 | `PUT /api/soar/playbooks/{id}/toggle`、`DELETE /api/soar/playbooks/{id}` | 剧本编排 → 开关/删除 | ADMIN / SEC_ADMIN |
| 手动运行（支持 dry-run 覆盖） | `POST /api/soar/playbooks/{id}/run?alertId=&dryRun=` | 剧本编排 → 运行/演练 | ADMIN / SEC_ADMIN |
| 执行记录分页 / 详情（含节点轨迹与审批） | `GET /api/soar/executions`、`GET /api/soar/executions/{id}` | 执行记录、执行轨迹抽屉 | 同读权限 |
| 取消执行 | `POST /api/soar/executions/{id}/cancel` | 执行记录 → 取消 | ADMIN / SEC_ADMIN |
| 清理过期执行记录（保留期见 §4.8） | `POST /api/soar/executions/cleanup` | 执行记录 → 清理过期 | ADMIN / SEC_ADMIN |
| 导出执行记录 CSV | `GET /api/soar/executions/export` | 执行记录 → 导出 CSV | 同读权限 |
| 审批记录分页 / 决定 / 导出 | `GET /api/soar/approvals`、`POST /api/soar/approvals/{id}/decide`、`GET /api/soar/approvals/export` | 人工审批 tab（通过/驳回、导出 CSV） | 读：四角色；决定：ADMIN / SEC_ADMIN |
| 概览统计 | `GET /api/soar/summary?days=` | 页面顶部标签 | 同读权限 |

新增代码包：`com.audit.soar`（`SoarProperties`、`PlaybookGraph`、`ConditionEvaluator`、`PlaybookValidator`、`PlaybookEngine`、`PlaybookService`、`SoarRetentionService`、`SoarController`）与 `com.audit.soar.action`（动作适配 SPI：`SoarActionAdapter`、`SoarActionRegistry`、`ActionDef`、`ActionContext`、`ActionResult`、`ActionTargets`、`TemplateRenderer`、`OutboundActions` 及 6 个适配器）。
新增表：`soar_playbook`、`soar_execution`、`soar_node_run`、`soar_approval`；`response_action` 幂等加列 `action_type`（默认 `WEBHOOK`）、`risk_level`（默认 `LOW`）、`params_json`。
告警联动：`AlertServiceImpl.createAlert` 在原有 `ResponseOrchestrator.onAlert` 之后调用 `playbookEngine.onAlert(alert)`（异常隔离，不影响告警落库）。

---

## 1. 数据模型

DDL 位于 `infra/mysql/init/schema.sql` 末尾「R4 SOAR 剧本编排」段，全部 `CREATE TABLE IF NOT EXISTS`，加列使用 `information_schema.COLUMNS` 判断的幂等 `PREPARE/EXECUTE` 写法（无 Flyway）。

| 表 | 关键列 | 说明 |
|---|---|---|
| `soar_playbook` | `playbook_code`（唯一键含 `deleted`）、`name`、`description`、`graph_json` MEDIUMTEXT、`trigger_min_level`、`trigger_alert_type`、`auto_execute`、`dry_run`、`enabled`、`timeout_seconds`（默认 3600，0=不限）、`version`、`created_by`、`deleted` BIGINT | 剧本定义。保存时版本递增；运行态快照 `graph_json` 写入 `soar_execution.runtime_json`，剧本后续修改不影响在途执行与审批恢复 |
| `soar_execution` | `playbook_id/code/name`、`alert_id`、`trigger_type`（AUTO/MANUAL/SUBPB）、`status`（RUNNING/WAITING/WAITING_APPROVAL/SUCCEEDED/FAILED/CANCELLED）、`dry_run`、`context_json` TEXT、`runtime_json` TEXT、`error_msg`、`operator`、`parent_execution_id`、`parent_node_key`、`depth`、`resume_at`、`deadline`、`started_at`、`finished_at`、`duration_ms` | 执行实例与持久化游标。`idx_exec_due_wait(status,resume_at)`、`idx_exec_due_timeout(status,deadline)` 支撑定时恢复；`idx_exec_parent` 支撑子流程回联父执行 |
| `soar_node_run` | `execution_id`、`node_key`、`node_type`、`node_name`、`status`、`attempt`、`input_json`、`output_json`、`error_msg`、`resume_at`、`started_at`、`finished_at`、`duration_ms` | 每个节点每次尝试的状态轨迹；`input/output` 截断 6000 字符、`error_msg` 截断 500；`idx_node_exec(execution_id,create_time)` 保序输出 |
| `soar_approval` | `execution_id`、`node_run_id`、`node_key`、`playbook_code`、`action_name`、`target`、`reason`、`risk_level`、`status`（PENDING/APPROVED/REJECTED/EXPIRED/CANCELLED）、`requested_by`、`decided_by`、`decide_remark`、`decide_time`、`expire_time` | 审批单。Mapper `updateById` 带 `WHERE status='PENDING'` 条件更新，防止并发重复决定；`idx_appr_expire(status,expire_time)` 支撑自动过期 |

删除均为逻辑删除（`deleted = id`）。终态执行超过保留期（默认 180 天）由 `SoarRetentionService` 定时或手动清理，级联逻辑删除其 `soar_node_run` 与 `soar_approval`；活跃执行（RUNNING / WAITING / WAITING_APPROVAL）不参与清理（见 §4.8）。

---

## 2. 剧本 DAG 定义

### 2.1 结构

```json
{
  "start": "check",
  "nodes": [
    {"key": "check", "type": "CONDITION", "name": "等级判定",
     "config": {"branches": [{"expr": "threatLevel >= 4", "next": "block"}]},
     "next": "notify"},
    {"key": "block", "type": "ACTION", "name": "封禁源IP",
     "config": {"actionId": 1, "params": {"ip": "${sourceIp}", "durationMinutes": "60"}},
     "next": "notify", "nextOnFailure": "fallback",
     "retry": {"max": 2, "intervalSeconds": 5}, "timeoutSeconds": 60,
     "compensate": {"actionType": "NOTIFY", "name": "解封回滚",
                    "params": {"recipient": "netops", "title": "已解封 ${sourceIp}"}}},
    {"key": "fallback", "type": "ACTION", "config": {"actionType": "CREATE_TICKET"}},
    {"key": "notify", "type": "ACTION", "config": {"actionType": "NOTIFY"}}
  ]
}
```

- 顶层：`start`（起始节点 key）、`nodes`（非空数组，≤100 个；单节点定义 ≤200KB 总 JSON）。
- 节点 key：`[A-Za-z][A-Za-z0-9_-]{0,47}`，不可重复。
- 每个节点可选 `next`（成功后去向，空=流程结束）、`nextOnFailure`（失败分支，空=失败终止并回滚）、`retry {max, intervalSeconds}`、`timeoutSeconds`、`compensate`、`branches`。

### 2.2 节点类型与配置

| 类型 | 配置 | 约束（保存期校验 `PlaybookValidator`） |
|---|---|---|
| `CONDITION` | `config.branches[] = {expr, next}`（**按顺序**求值，首个为真即跳转）；全部不命中走节点 `next` | 每个分支 `expr` 可编译、`next` 存在且不自指；不允许补偿；结构图整体无环 |
| `ACTION` | `config.actionId`（引用动作目录，须存在且启用）或内联 `config.actionType` + 目录字段；`config.params` 合并覆盖动作参数 | 动作可解析（含 `compensate` 补偿定义）；`retry.max` 0-5、`retry.intervalSeconds` 0-60、`timeoutSeconds` 1-300；url 仅 http/https（或含占位符） |
| `APPROVAL` | 可选 `config.target`、`config.reason`（均支持 `${var}` 占位符） | 超时 1-604800 秒（缺省取 `approval-timeout-seconds`）；不支持补偿与重试 |
| `WAIT` | `config.seconds` 1-3600（实际生效受 `wait-max-seconds` 上限约束） | 不支持补偿 |
| `PARALLEL` | `config.branches` 为分支起始节点 key 列表（≥2，≤10）；`next` 为汇聚（join）节点 | 分支 BFS 收集到汇聚点前的节点仅允许 ACTION / CONDITION，不得含高危动作、不得配置补偿、不得跨分支共享、分支内失败分支不得指向汇聚点（保证汇聚前全部完成或明确失败）；`timeoutSeconds` 1-300（缺省 60） |
| `SUBPLAYBOOK` | `config.playbookCode` 指向另一个已存在、启用且非自身的剧本 | 递归深度 ≤ `max-depth`（默认 3） |

`compensate` 使用与 ACTION 相同的动作定义格式（目录 `actionId` 或内联 `actionType/url/.../params`）。

### 2.3 条件表达式语法（`ConditionEvaluator`，自研递归下降）

- 比较：`== != > >= < <=`；数值按数值比较，非数值按字符串比较；缺失变量按 `null` 处理（`null` 与任何非空值做 `==` 为 false，`missingField != 'x'` 为 true）。
- 字符串：`contains`、`startsWith`、`endsWith`、`matches`（正则，正则在表达式内用单引号包裹，长度 ≤200）；`in ('a','b',...)` 成员判断。
- 逻辑：`&& || !`，同时接受 `and / or / not`；括号分组。
- 字面量：单引号字符串、数字、`true / false / null`；变量支持 `a.b` 嵌套取值。
- 限制：单条表达式 ≤500 字符。
- 示例：`threatLevel >= 4 && (sourceIp != '' || userName contains 'admin') && alertType in ('暴力破解','Webshell')`。

### 2.4 无环校验

对 `next`、`nextOnFailure`、条件分支 `next`、并行分支节点展开做三色 DFS，存在环即拒绝保存。`SUBPLAYBOOK` 节点另做递归引用校验：沿已保存剧本的 SUBPLAYBOOK 引用做 DFS，若间接回指当前剧本（A→B→A）同样拒绝（「存在循环引用」）。

---

## 3. 动作目录与适配器

动作定义 `ActionDef` 来源于 `response_action` 表（R2 既有表，R4 加 `action_type / risk_level / params_json`）。`riskLevel=HIGH` 或类型属于 `BLOCK_IP / DISABLE_ACCOUNT / ISOLATE_HOST` 即为**高危动作**（真实执行前必须人工审批）。

动作适配器 SPI：`SoarActionAdapter { String type(); ActionResult execute(ActionDef def, ActionContext ctx); }`，`SoarActionRegistry` 收集全部 Bean；新增动作类型只需新增一个 `@Component` 适配器。

| `actionType` | 风险 | 执行行为 | 关键参数 / 输出 |
|---|---|---|---|
| `WEBHOOK` | 默认 LOW | 渲染 `bodyTemplate`（缺省用告警字段生成 JSON）后 POST 到 `url` | `url` 必填 http/https；方法 POST/PUT/PATCH；`headersJson`、`authToken`（Bearer）、`timeoutMs` 500-30000（保存校验 100-30000） |
| `BLOCK_IP` | HIGH（类型必高危） | 调防火墙/安全组适配接口，`url` 为空报「未配置封禁接口地址」；缺目标 IP 报「缺少封禁目标 IP」 | `params.ip`（缺省取告警 `sourceIp`）、`params.op`=`block/unblock`、`params.durationMinutes`（数字）；默认 body：`{"action":"${op}","ip":"${ip}","durationMinutes":"...","reason":"SOAR:${playbookName}","executionId":"..."}`；输出 `blockedIp` / `unblockedIp` |
| `DISABLE_ACCOUNT` | HIGH | 调账号系统适配接口；缺账号报「缺少待禁用账号」 | `params.account`（缺省取 `userName`）；输出 `disabledAccount` |
| `ISOLATE_HOST` | HIGH | **预留适配器**：`url` 为空时演练模式返回成功（说明为预留适配器），真实执行失败提示「隔离主机接口未配置」；配置了 `url` 后走真实调用 | `params.host`（缺省取 `hostName`/`assetName`）；输出 `isolatedHost` |
| `NOTIFY` | 默认 LOW | 写站内通知 `notification_message`（`channelType=MESSAGE`）；演练模式不写库 | `params.recipient`（缺省「消息中心」）、`params.title`（缺省 `<动作名>：${alertTitle}`）、`bodyTemplate`；输出 `notificationId` |
| `CREATE_TICKET` | 默认 LOW | 建事件工单 `incident`（`incidentNo = TKT-yyyyMMdd-XXXXXX`，SLA 按等级 4h/24h/48h）+ 一条 `incident_timeline` 备注；演练模式不写库 | `params.title`（缺省 `SOAR 工单：${alertTitle}`）；输出 `ticketNo`、`incidentId` |

**出站安全**：所有 HTTP 动作统一经 `OutboundActions.call → SsrfSafeHttpClient.request`（仅 http/https、禁止重定向、DNS rebinding 防护、内网地址 fail-closed），目标域名必须在出站白名单中。**占位符**：`${var}`、`${a.b}`，`TemplateRenderer.renderJson` 对变量值做 JSON 转义防 payload 注入；URL 模板渲染后再次校验协议。**dry-run 语义**：演练模式下 HTTP 动作不发起真实请求（返回「dry-run：计划调用 POST url（未实际发起）」并记录请求体），`NOTIFY / CREATE_TICKET` 不写库，仅记录节点轨迹与渲染后的输入输出。

---

## 4. 执行引擎（`PlaybookEngine`）

### 4.1 运行态与推进

- 执行实例化时把 `graph_json` 快照进 `runtime_json`，并初始化 `context_json`（告警字段：`alertId/alertTitle/alertType/threatLevel/riskScore/sourceIp/destIp/userName/assetName/ruleName/eventTime` 等 + `playbookCode/playbookName/playbookId/executionId/dryRun/operator/now`）。
- `RuntimeState { graphJson, cursor, approved[], compensateStack[], compensated[], sub{node, childExecutionId} }` 序列化到 `runtime_json`：挂起/重启/多实例接管都能从 `cursor` 继续。
- `advance(id)` 循环推进（单次最多 500 步，超出按疑似环路失败）。每进入一个节点先写 `soar_node_run`（RUNNING / WAITING / WAITING_APPROVAL …），结束更新状态、`attempt`、耗时、`input_json / output_json`（截断 6000）、`error_msg`（截断 500）。
- 节点输出 `outputs` 会合并进上下文（`ctx.putAll`），后续节点可用 `${key}` 引用（如封禁成功后的 `blockedIp`）。
- 执行有三层超时：节点级 `timeoutSeconds`、并行分支超时、执行级 `deadline = startedAt + timeoutSeconds`。

### 4.2 高危动作人工审批

- 真实执行（非演练）遇到高危动作且该节点不在 `rt.approved`：创建 `soar_node_run(WAITING_APPROVAL)` + `soar_approval(riskLevel=HIGH, reason="高危动作需人工审批：<动作名>（操作对象：<target>）")`，执行置 `WAITING_APPROVAL` 并停止推进。
- 审批单过期时间：`node.timeoutSeconds`（若配置）否则 `approval-timeout-seconds`（默认 86400）。
- `decide(approvalId, approve, remark, operator)`：
  - 仅 `PENDING` 可决定（并发由 `updateById ... AND status='PENDING'` 兜底）；已过期先置 `EXPIRED` 再拒绝；
  - **职责分离**：审批人不能与发起人相同（发起人为 `SYSTEM` 的自动执行除外）；
  - **通过**：审批单 `APPROVED`；`APPROVAL` 节点→节点 `SUCCEEDED`，`cursor=node.next`；高危 `ACTION` 节点→节点 key 加入 `rt.approved`，执行回到 `RUNNING` 并恢复执行（复用等待中的节点记录，`attempt=1` 重新计时）；随后触发 `afterAdvance` 唤醒父执行（若为子流程）；
  - **驳回**：审批单 `REJECTED`，节点 `REJECTED`，走 `handleFailure("审批被拒绝：<remark>")`（有 `nextOnFailure` 走失败分支，否则执行失败并回滚补偿栈）。
- 显式 `APPROVAL` 节点（`riskLevel=NORMAL`）同样创建审批单；演练模式直接自动通过（`output.autoApproved=true`）继续。
- 审批过期由定时任务 `reap()` 处理：`EXPIRED` + 节点 `TIMED_OUT` + `handleFailure("审批超时未处理")`。
- 审批记录与执行记录均支持 CSV 导出（`GET /soar/approvals/export`、`GET /soar/executions/export`，UTF-8 BOM、逗号/引号/换行转义、最多 5000 行）。

### 4.3 重试、失败分支与补偿回滚

- 重试：`ACTION` 节点按 `maxRetry+1` 次循环，间隔 `retryIntervalSeconds` 秒；每次/最终结果记录在同一个 `soar_node_run`（`attempt` 递增）。
- 失败处理 `handleFailure`：
  1. 若失败节点自身声明 `compensate`，先执行该补偿并标记已补偿；
  2. 有 `nextOnFailure` → `cursor = nextOnFailure`，执行继续（失败分支）；
  3. 否则 `failExecution`：对**补偿栈逆序**逐个执行已完成节点的补偿（跳过已补偿的），任一补偿失败在 `error_msg` 追加 `；回滚补偿失败: <nodeKey>` 但**继续**回滚其余节点；最后执行置 `FAILED`。
- 补偿动作记录为独立节点轨迹：`nodeKey = "<原节点>#compensate"`、`nodeType = COMPENSATE`、`nodeName = "补偿：<原节点名>"`，输入输出同样留痕。
- 补偿在 dry-run 下同样不发起真实外部调用/不写库，仅记录轨迹。

### 4.4 等待、超时与定时恢复（`reap`）

- `WAIT` 节点：首次进入写 `WAITING` 节点记录（`resumeAt = now + min(config.seconds, wait-max-seconds)`），执行置 `WAITING`、`soar_execution.resume_at` 落库；到点后由定时任务唤醒继续。
- 定时任务 `reapScheduled()`：`@Scheduled(fixedDelayString = "${audit.soar.reaper-interval-ms:5000}")`，仅在 `AuditProperties/SOAR enabled=true` 且 `RoleGuard.isWeb()`（Web 进程）时执行；每轮最多处理 50 条到点等待、50 条超时执行、50 条过期审批。
- 执行级超时：`deadline <= now` 的执行（RUNNING/WAITING/WAITING_APPROVAL）→ 在途节点置 `TIMED_OUT`、待审批置 `EXPIRED`、执行 `FAILED`（`errorMsg` 含「执行超时（截止 …）」）并回滚补偿栈。
- 执行完成/失败/取消后清空 `resume_at`，避免被定时任务重复扫描。

### 4.5 并行与子流程

- `PARALLEL`：临时线程池并发执行各分支（线程数 `min(parallel-threads, 分支数)`），每个分支拿到上下文快照、按 ACTION/CONDITION 顺序执行并收集各自输出；全部成功合并输出后 `cursor = node.next`；任一失败或超时 → 并行节点 `FAILED/TIMED_OUT`，走 `handleFailure`（无 `nextOnFailure` 则回滚）。分支节点记录同样写入 `soar_node_run` 供轨迹查看。
- `SUBPLAYBOOK`：创建子执行（`triggerType=SUBPB`、`parent_execution_id`、`parent_node_key`、`depth=parent+1`，继承父上下文并覆盖 `playbookCode/playbookName/executionId/dryRun/parentExecutionId`，子 `deadline` 不超过父 `deadline`）；父执行置 `WAITING`；子执行终态后 `afterAdvance` 逐级唤醒父执行：子 `SUCCEEDED` → 父节点 `SUCCEEDED` 并合并子上下文差异字段继续；子 `FAILED/CANCELLED` → 父节点 `FAILED`「子流程<状态>：<原因>」并走 `handleFailure`。深度超过 `max-depth` 直接判节点失败。

### 4.6 取消

`cancel(id, operator)`：仅非终态可取消；挂起中的节点记录置 `CANCELLED`、`PENDING` 审批单置 `CANCELLED`、执行置 `CANCELLED`（`errorMsg = "人工取消：<operator>"`），**不触发补偿**；若取消的是子执行则同样唤醒父执行处理。

### 4.7 告警自动触发

`PlaybookEngine.onAlert(AlertEvent)`（由 `AlertServiceImpl.createAlert` 调用）：
- `audit.soar.enabled=false` 时直接跳过；
- 取 `selectAutoEnabled()`（`enabled=1 AND auto_execute=1`），按 `triggerMinLevel`（空=不限；否则 `alert.threatLevel >= triggerMinLevel`）与 `triggerAlertType`（空=全部；否则告警 `alertType` 等于其中之一，逗号分隔）匹配；
- 每条命中的剧本创建一次 `triggerType=AUTO`、`operator=SYSTEM`、`dryRun=剧本.dryRun` 的执行，并提交到 `ThreadPoolManager.getAlertPool()` 异步推进（不阻塞告警落库链路）。

### 4.8 执行记录保留与清理（`SoarRetentionService`）

- 只清理**已终态**（`SUCCEEDED / FAILED / CANCELLED`）且 `update_time` 早于 `now - retention-days` 的执行；活跃执行（`RUNNING / WAITING / WAITING_APPROVAL`）即使超过保留期也不会被清理，由执行超时 / 审批过期 / 人工取消收口。
- 每条执行级联逻辑删除其 `soar_node_run` 与 `soar_approval`（`deleted = id`），三张表按同一批 id 处理。
- 分批执行：每批 `cleanup-batch-size`（默认 500，夹取 1–2000）条，单轮最多 200 批（≤10 万条），避免单条长事务 / 锁表；不足一批即结束。
- 定时入口 `@Scheduled(fixedDelayString = "${audit.soar.cleanup-interval-ms:3600000}")`，仅 `RoleGuard.isWeb()` 进程执行；`retention-days <= 0` 关闭自动清理。
- 手动入口 `POST /api/soar/executions/cleanup`（ADMIN / SEC_ADMIN），返回 `{cleaned, retentionDays}`；前端「执行记录」筛选栏「清理过期」按钮（仅写权限可见，二次确认）。
- 清理为逻辑删除：被清理记录在列表、统计与导出中不再出现，但物理空间不会立即释放（InnoDB 新插入会复用页）；需要回收磁盘时由运维在低峰执行 `OPTIMIZE TABLE soar_execution, soar_node_run, soar_approval`。不提供恢复接口。

索引支撑：`idx_exec_status(deleted, status, update_time)` 直接服务清理查询（`deleted = 0 AND status IN (终态) AND update_time < cutoff ORDER BY update_time`），`idx_node_exec(execution_id, …)` 与 `idx_appr_exec(execution_id)` 服务级联删除，无新增索引。

---

## 5. 配置项

`backend/src/main/resources/application.yml` 的 `audit.soar` 段与 `infra/.env.example` 两处同步：

| 配置 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `audit.soar.enabled` | `AUDIT_SOAR_ENABLED` | `true` | 总开关（同时控制自动触发与定时恢复） |
| `audit.soar.max-depth` | `AUDIT_SOAR_MAX_DEPTH` | `3` | 子流程最大嵌套深度 |
| `audit.soar.parallel-threads` | `AUDIT_SOAR_PARALLEL_THREADS` | `4` | 单个并行节点最大分支线程数 |
| `audit.soar.approval-timeout-seconds` | `AUDIT_SOAR_APPROVAL_TIMEOUT_SECONDS` | `86400` | 审批单默认过期时间 |
| `audit.soar.wait-max-seconds` | `AUDIT_SOAR_WAIT_MAX_SECONDS` | `3600` | WAIT 节点单次等待上限 |
| `audit.soar.reaper-interval-ms` | `AUDIT_SOAR_REAPER_INTERVAL_MS` | `5000` | 定时恢复扫描间隔 |
| `audit.soar.retention-days` | `AUDIT_SOAR_RETENTION_DAYS` | `180` | 终态执行记录保留天数；`<=0` 关闭自动与手动清理 |
| `audit.soar.cleanup-interval-ms` | `AUDIT_SOAR_CLEANUP_INTERVAL_MS` | `3600000` | 清理任务扫描间隔（毫秒） |
| `audit.soar.cleanup-batch-size` | `AUDIT_SOAR_CLEANUP_BATCH_SIZE` | `500` | 单批清理条数（夹取 1–2000，单轮最多 200 批） |
| `audit.soar.high-risk-required-approvals` | `AUDIT_SOAR_HIGH_RISK_REQUIRED_APPROVALS` | `1` | 高危动作（真实执行）所需的不同审批人数：`1`=单审批人；`2`=双人复核（同一人不得对同一节点重复投票，且均不得为发起人，全部通过才推进） |
| `audit.ingest.rate-limit-per-minute` | `AUDIT_INGEST_RATE_LIMIT_PER_MINUTE` | `60` | 接入通道（`POST /ingest/http` 按数据源、`POST /agent/logs` 按 Agent）每分钟请求数配额；`0` 关闭；超限返回 429 并计入 `audit_logs_ingest_rate_limited_total` |

---

## 6. 前端自动化响应页

- 新增路由 `/soar`（名称 `SoarAutomation`，菜单「自动化响应」），`meta.roles = ['ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN']`（读权限，与后端一致）；页面内写操作按钮仅对 `ADMIN / SEC_ADMIN` 显示（`permStore.role`）。
- 页面（`frontend/src/views/SoarAutomation.vue`）四个标签页 + 顶部概览标签（近 30 天执行数、进行中、待审批、成功率、剧本数/启用数）：
  1. **剧本编排**：列表（编码、名称、自动触发条件、演练、启用开关、版本、超时、更新时间；操作：运行 / 演练 / 编辑 / 删除）；新建/编辑弹窗（基本信息 + DAG JSON 编辑，带「插入模板」「格式化」按钮，保存走服务端 DAG 校验）；
  2. **执行记录**：状态 / 剧本编码 / 演练 / 告警 ID 过滤、分页、导出 CSV、取消；「执行轨迹」抽屉展示执行概要 + 节点时间线表格（节点、名称、类型、状态、尝试次数、耗时、时间、错误），行展开查看格式化后的输入/输出 JSON，并列出该执行的审批记录；
  3. **人工审批**：状态 / 执行 ID 过滤、分页、导出 CSV；`PENDING` 记录可「通过 / 驳回」（弹窗填写意见，驳回必填原因）；
  4. **动作目录**：六个动作类型的目录维护（新增/编辑/启停/删除，支持 `paramsJson` 参数模板）。
- 手动运行/演练弹窗：输入已存在的告警 ID，并选择「按剧本配置 / 演练 / 真实执行」。
- API 封装：`frontend/src/api/index.js` 新增 `soarApi`（导出接口 `responseType: 'blob'` 直接下载 CSV；`cleanupExecutions` 对应 `POST /soar/executions/cleanup`）。
- 执行记录筛选栏新增「清理过期」按钮（仅 ADMIN/SEC_ADMIN 可见）：二次确认后调用清理接口，提示本次清理条数与保留天数，并刷新执行 / 审批 / 概览。
- **顺带修复既有页面取数反模式（6 个页面）**：`BehaviorAnalysis / CorrelationAnalysis / ForensicSearch / NotificationCenter / ResponseAutomation / ScenarioCenter` 原先 `const { data } = await api()` 解构到的是响应壳里的业务数据，再判断 `data.code === 200` 恒为 false（列表永远为空）；错误提示读 `data.msg` 而 `Result` 字段是 `message`；`ForensicSearch` 导出把 Blob 当 `res.data` 取，下载内容变成 "undefined"。已统一改为直接接收响应体 `const data = await api()`（`Promise.all` 场景取 `a?.code` / `a.data`）、提示改 `data?.message`、Blob 判断改 `res instanceof Blob`；新页面统一遵循 `const res = await api(); res?.data` 约定。

---

## 7. 测试与构建

| 测试类 | 用例数 | 覆盖 |
|---|---|---|
| `ConditionEvaluatorTest` | 7 | 比较/逻辑/字符串运算、`in`、嵌套变量、缺失变量、非法表达式 |
| `PlaybookValidatorTest` | 9 | 起始节点/引用/自指、条件/动作/审批/等待/并行/子流程约束、补偿校验、环检测 |
| `SoarActionAdaptersTest` | 11 | 6 个适配器参数校验、模板渲染、出站请求封装、dry-run 不写库、工单 SLA、隔离主机预留适配器 |
| `PlaybookEngineTest` | 24 | 条件分支、高危审批门控（通过/驳回/职责分离/过期）、显式审批、重试、失败分支、节点补偿、栈式逆序回滚与补偿失败续滚、WAIT 恢复、执行/审批/并行超时、并行成功与失败、子流程成功/失败/深度限制、取消、告警自动触发（等级+类型匹配）、dry-run 全程不产生外部调用、步数上限 |
| `PlaybookServiceTest` | 10 | 保存字段/标志/超时校验、编码唯一、版本递增与编码不可变、DAG 引用与停用动作/环/表达式非法拒绝、启停删除、运行校验与 dryRun 缺省/覆盖、执行详情、统计聚合与成功率 |
| `SoarControllerTest` | 15 | 动作目录保存校验与归一化、更新不存在的 404、分页夹取、审批决定解析（缺失/字符串 false/非法值）、**CSV 导出 BOM/表头/特殊字符转义**、概览委托、**清理过期接口委托与 0 条返回** |
| `SoarRetentionServiceTest` | 8 | 只清理过期终态（活跃 RUNNING/WAITING/WAITING_APPROVAL 与未到期保留）、级联逻辑删除轨迹与审批、保留期<=0 关闭、多批循环、保留期边界、批大小夹取、定时入口与幂等 |
| `MapperXmlValidityTest` | 1 | 扫描 `resources/mapper/*.xml` 全部进行 DOM 解析校验，拦截裸 `&` 等导致启动失败的 XML 问题（离线可跑） |
| `ControllerAuthorizationTest`（追加） | 1 | SOAR 读接口四角色、写接口（含 `cleanupExecutions`）仅 ADMIN/SEC_ADMIN 且不得放给只读角色 |

构建结果：`mvn -o test` 全量 **358 用例，0 失败，0 错误，2 跳过**（ES 实机集成测试默认跳过；SOAR 相关新增测试 86 个 + Mapper XML 门禁 1 个）；`mvn -o -DskipTests package` 产出 `backend/target/log-audit-system-1.0.0.jar`（106,633,131 字节，约 106.6 MB）；`npm run build` 成功（`SoarAutomation` 分包 38.02 kB / gzip 10.28 kB）。

冒烟脚本：`infra/scripts/soar_smoke.py`（标准库 urllib，无第三方依赖；用法见 §9 前言）。

---

## 8. 容量估算（单节点，不扩容）

假设日均 1000 次执行、平均每次 8 个节点记录：

| 表 | 单行估算 | 日增行数 | 日增空间 | 保留期内稳态（180 天） |
|---|---|---|---|---|
| `soar_execution` | context/runtime JSON 约 1-3 KB（平均 2 KB） | 1,000 | 约 2 MB | 约 0.36 GB |
| `soar_node_run` | input/output 各 ≤6 KB 截断、典型 0.5-1 KB | 8,000 | 约 4-8 MB | 约 0.72-1.44 GB |
| `soar_approval` | 约 0.5 KB | 按高危节点占比，通常 <1,000 | <0.5 MB | <0.1 GB |
| 索引与行开销（约 30-50%） | — | — | 约 3-5 MB | 约 0.55-0.9 GB |
| **合计** | — | — | **约 10-15 MB/日** | **约 1.7-2.8 GB（稳态上限）** |

- `context_json / runtime_json` 为 TEXT（MySQL 64KB 上限），在节点数 ≤100、上下文为告警字段与少量输出键时远低于上限。
- 单节点每日 1000 次执行、8000 条节点记录的写入量远低于既有日志表量级（日增 1000 万条），对 MySQL 压力可忽略。
- 有了 `SoarRetentionService`（默认保留 180 天，见 §4.8），三张表与索引随清理保持有界，稳态空间即上表最后一列（约 1.7-2.8 GB）；不再线性增长。
- 清理是逻辑删除，InnoDB 不立即回收磁盘而是复用页，所以磁盘高水位取决于清理前峰值与批次；长期运行若需压回高水位，可在低峰执行 `OPTIMIZE TABLE soar_execution, soar_node_run, soar_approval`（会重建表，需评估窗口）。单轮清理上限 10 万条，按当前日增（约 9,000 行/日）远高于每小时需清理量，不会积压。
- 保留期调小（如 90 天）只会加速清理；调大（如 365 天）稳态空间约线性放大到 3.5-5.5 GB，仍在单节点可接受范围。

---

## 9. 测试机部署验证与动态验证清单

### 9.1 测试机实测记录（192.168.100.21，2026-12-22）

R1–R4 代码已整体部署到测试机 `192.168.100.21`（web 8080 + collector 8082、采集 5140/5141/601、前端 8090，独立 MySQL/Kafka/Redis），并在真机完成以下验证：

**部署动作**：追加执行 `schema.sql` 尾部幂等段落（R2/R3/R4 共新增 13 张表，库表 35 → 48；`response_action` / `alert_event` / `security_rule` 扩展列补齐）；替换后端 jar（106,633,131 字节，旧包备份 `.bak-1207`）；替换前端产物（58 文件，含 `SoarAutomation` 分包）；双进程重启后 `/api/health/ready` 均 `UP`（db/redis UP）。

**部署中发现并修复的 3 个问题**（均已在仓库修复并提交）：
1. `SecurityRuleMapper.xml` 中 4 处 `'C&C通信'` 的裸 `&` 未写成 `&amp;`，单元测试不加载 MyBatis 映射所以未暴露，部署启动即报 `SAXParseException` → 已转义，并新增 `MapperXmlValidityTest`（DOM 解析全部 mapper XML，离线门禁）。
2. 存量库漂移：测试机 `sys_user` 缺 `mfa_enabled / mfa_secret / mfa_recovery_hash / password_update_time / password_must_change` 5 列，且缺 `sys_user_password_history` 表，导致登录 500 `Unknown column 'mfa_enabled'` → `schema.sql` 末尾新增「存量库幂等补齐」段（`CREATE TABLE IF NOT EXISTS` + information_schema 守卫的 5 个 ALTER），在测试机执行后登录恢复。
3. 新代码生产安全守卫：`SPRING_PROFILES_ACTIVE=prod` 下要求 `AUDIT_AGENT_ENROLL_TOKEN`（缺失拒绝启动），采集进程旧 keystore 需 `SYSLOG_TLS_PASSWORD`（旧默认口令 `AuditTls@2026`）→ 测试机 `audit.env` / `audit-collector.env` 补齐后正常启动，双进程 `Started LogAuditApplication` 约 31s、启动后 0 ERROR。

**实测通过项**：
- 冒烟脚本 `soar_smoke.py` 对 `http://192.168.100.21:8090` 实跑：**22 通过 0 失败**（概览/动作目录可用、建剧本版本 1、dry-run 运行、轨迹 `cond→block→notify` 均 SUCCEEDED、封禁与通知摘要含 dry-run、无审批单、执行/审批 CSV 含 BOM 与表头、清理剧本）；脚本因首版 DAG 写成 `nodes` 对象且假定告警有 `sourceIp` 已修正（改为数组格式；资源类告警无源IP 时演练剧本使用文档地址 `203.0.113.10`）。
- WAIT 节点 + reaper：创建 `WAIT(2s) → NOTIFY` 演练剧本，运行后观测到 `WAITING`，约 5s 内由 `reapScheduled` 自动恢复并 `SUCCEEDED`，轨迹 `w/n` 均成功。
- 高危审批（`dryRun=0`，`NOTIFY` 标 `riskLevel=HIGH`）：执行暂停 `WAITING_APPROVAL` 并生成 1 条 `PENDING/HIGH` 审批单；发起人 admin 自审被拒（`审批人不能与发起人相同（职责分离）`）；`soar_approver`（SEC_ADMIN）通过后恢复执行并 `SUCCEEDED`、审批单 `APPROVED`；再次运行由审批人驳回 → 节点 `REJECTED`、执行 `FAILED`（`审批被拒绝：风险过高，驳回`）。
- 过期清理接口：`POST /api/soar/executions/cleanup` 返回 `{cleaned:0, retentionDays:180}`（新鲜记录不删）；`SoarRetentionServiceTest` 覆盖真实删除路径。
- R2/R3/R0 概览接口在测试机均返回 `code=200`：`/incidents/statistics`、`/ueba/risk/summary`、`/ueba/models`、`/threat-intel/overview`、`/threat-intel/feeds`、`/threat-intel/attack-tactics`、`/suppressions`、`/response/*`。

**测试机状态说明**：admin 账号已走真实流程绑定 MFA（TOTP 密钥记录在本地 `deploy/.env` 的 `ADMIN_MFA_SECRET_10021`，不进仓库）；审批验证使用的 `soar_approver` 账号已禁用，可删除。`192.168.100.3` 的 22 端口当前不可达，未同步。

**提示词 D 真机补验（2026-12-22 10:20–10:51，D1–D6）**

部署：jar 106,648,810 字节（含 `PlaybookValidator.referencesPlaybook` 间接循环校验），前端重建后同步替换 `/usr/local/nginx/html/log-audit`；重启 `log-audit` / `log-audit-collector` 后 `/api/health/ready` 均 UP。测试数据统一 `e2e-` 前缀，验证后已物理清除（剧本/执行/节点/审批/动作/数据源/告警/日志），临时审批账号 `e2e_appr_*` 已禁用并删除角色绑定。

| 项 | 场景 | 原始结果摘要 | 结论 |
|---|---|---|---|
| D1 | 告警自动触发 `onAlert` | 数据源 `e2e-onalert2-1797906279`（HTTP 令牌）+ 剧本 `autoExecute=1, triggerAlertType=权限提升, dryRun=1`；warmup 后发 `procdump -ma lsass.exe lsass.dmp` 日志 → 告警 `393589726776467456` → 执行 `393589728303194112`：`triggerType=AUTO`、`alertId` 匹配、`dryRun=1`、`SUCCEEDED`，notify 节点 SUCCEEDED | 通过 |
| D2 | PARALLEL / SUBPLAYBOOK / 循环校验 | 并行剧本执行 `393590850665390080` 四节点（`par/a1/b1/join`）全 SUCCEEDED；父子剧本执行 `393590856524832768` + 子执行 `393590857028149248`（`parentExecutionId`/`parentNodeKey=sub`）均 SUCCEEDED；自引用被 400 拒绝；A→B→A 间接循环返回 400「存在循环引用（间接调用回当前剧本）」 | 通过 |
| D3 | 过期清理真实删除 | 终态执行 `393591101866450944` 等 `update_time` 改到 200 天前 → `POST /soar/executions/cleanup` 返回 `cleaned=2` / `cleaned=1`；`soar_execution`、`soar_node_run`、`soar_approval` 三表 `deleted=id`；详情返回 `{"code":404,"message":"执行记录不存在"}`，列表 `list:[]` | 通过 |
| D4 | 真实外呼与 SSRF 拦截 | 同机 `19090` 端口监听收到真实 POST（`Authorization: Bearer d4-token-…`、`X-Secret: header-secret-…`、body 含标题），执行 `393591864118288384` SUCCEEDED；`/soar/actions/save` 返回 `authToken=******`、headersJson 掩码、库内为 `gcm:` 密文；3 条 SSRF 目标（`127.0.0.1` / `localhost` / `169.254.169.254`）执行均 FAILED（「禁止访问回环/链路本地/元数据地址」「禁止访问本机地址」），监听计数未增加 | 通过 |
| D5 | 多实例 reaper 抢占 | 同机起第二 web 实例（`SERVER_PORT=8180`）与主实例并存；WAIT 3s → WEBHOOK 剧本执行 `393592737452072960` 观测到 WAITING→SUCCEEDED，`resume_at` 清空，节点 `w`/`h` 各 1 条，监听 `/reap/…` 仅命中 **1** 次（无重复补偿）；结束 kill 临时实例 | 通过 |
| D6 | 前端浏览器全流程 | Playwright-core + 本机 Chrome headless，16 步全 PASS（见下） | 通过 |

**D6 明细**（脚本 `e2e-tmp/d6_ui.js`，截图 `output/r4-d6/`）：登录并打开「自动化响应」→ 新建剧本 `e2e-ui-1797907716`（DAG 保存校验通过）→ 运行弹窗提交（执行 `393595685120843776` 进入待审批）→ 执行轨迹抽屉（WAITING_APPROVAL/人工审批）→ 第二账号（临时 SEC_ADMIN）浏览器审批通过 → 执行自动推进 `SUCCEEDED`、轨迹审批节点与 `notify` 均成功 → 再次运行并由审批人驳回 → 执行 `FAILED`、轨迹显示「已驳回」→ 执行/审批导出 CSV（UTF-8 BOM、含本次记录）→ 点「清理过期」提示「已清理 0 条过期执行记录（保留 180 天）」→ 界面删除测试剧本成功。

**本阶段发现并修复的 3 个缺陷**（均已入库）：

1. `PlaybookValidator.validateSub` 仅校验直接自引用，A→B→A 可保存 → 新增 `referencesPlaybook` 沿已保存剧本的 SUBPLAYBOOK 引用做 DFS，回指当前剧本即拒绝（`PlaybookValidatorTest.subPlaybookValidation` 追加断言）。
2. `SoarAutomation.vue` 运行/演练弹窗与执行/审批筛选用 `Number()` 转换雪花 ID（> 2^53 精度丢失），告警 ID `393592422283681792` 被发成 `…681800` 导致运行接口报错、弹窗不关闭 → 改为字符串传递；`IncidentCenter.vue` 抑制规则 `ruleId` 同类问题一并改为字符串校验。
3. `SoarAutomation.vue` 的 `cleanupExecutions()` 被误嵌在 `cancelExecution()` 函数体内，模板绑定的顶层函数不存在，点「清理过期」无任何反应 → 移回顶层。

**9.2 仍需在测试环境逐项人工确认的项**（下列清单中尚未在 9.1 实测覆盖的部分）：


> 自动冒烟：部署后执行 `BASE_URL=http://127.0.0.1:8080 TOKEN=<audit_token> python infra/scripts/soar_smoke.py`（可选 `ALERT_ID=<告警ID>`、`--keep`），脚本会自动完成「建剧本 → dry-run 运行 → 轮询轨迹断言 cond/block/notify 均 SUCCEEDED 且摘要含 dry-run → 校验执行/审批导出 CSV 的 BOM 与表头 → 清理测试剧本」，输出逐项 PASS/FAIL 并以退出码反映结果，覆盖下表的剧本校验（部分）、#4、#13；脚本需要 ADMIN/SEC_ADMIN 的 Token，只看演练路径、不会发起真实封禁。其余各项仍需按下表逐项人工验证。

| # | 场景 | 步骤 | 期望 |
|---|---|---|---|
| 1 | DDL 幂等 | 对已存在 R3 表结构执行 `schema.sql` 两遍 | 无报错；`response_action` 三列存在；4 张新表与索引创建成功 |
| 2 | 动作目录 | 新建 `BLOCK_IP`（url 指向白名单内的模拟防火墙）与 `NOTIFY` 动作；分别不填 url / 填非 http 地址保存 | 前者保存成功；后两者返回 400 并提示原因 |
| 3 | 剧本保存校验 | 保存含环、未知 `actionId`、非法表达式、`start` 不存在的 JSON | 均返回 400 及具体节点/分支提示；合法剧本 `version=1`，再次保存 `version=2` |
| 4 | 告警 → 条件 → 封禁 → 通知（dry-run） | 配置 `threatLevel>=4` 条件剧本并勾选演练；对告警 4 级手动运行/或等待命中自动触发 | 执行 `SUCCEEDED`、`dryRun=1`；节点轨迹依次为 `condition → block → notify` 均成功；模拟防火墙未收到任何请求；通知表与事件表无新增 |
| 5 | 高危审批（真实执行） | 关闭演练手动运行同一剧本 | 执行停在 `block` 节点 `WAITING_APPROVAL`；审批列表出现 `HIGH` 单；审批人=发起人决定返回 400「职责分离」；另一 ADMIN 通过后 `block` 真实调用模拟防火墙并继续 `notify`；驳回则走 `nextOnFailure` 或失败并执行 `block#compensate` 解封 |
| 6 | 审批过期 | 将 `approval-timeout-seconds` 调小（如 60），等待 reaper 扫描 | 审批单 `EXPIRED`、节点 `TIMED_OUT`、执行 `FAILED` 且错误信息含「审批超时未处理」 |
| 7 | 重试与失败分支 | 模拟防火墙第一次 500、第二次 200；另配置节点 `nextOnFailure` | 同一节点记录 `attempt=2` 最终成功；持续失败时跳转失败分支节点；无失败分支时执行 FAILED |
| 8 | 补偿回滚 | 剧本 A→B，A 成功、B 失败，A 带 `compensate`；再令 A 的补偿接口返回 500 | 轨迹出现 `B` FAILED、`a#compensate`（FAILED）；`error_msg` 含「回滚补偿失败: a」；若多节点回滚，其余补偿仍继续执行 |
| 9 | WAIT 恢复 | 配置 WAIT 10 秒后通知；另将执行 `timeout_seconds` 设为 5 | 10 秒内执行 `WAITING`，到点后 reaper 恢复并 `SUCCEEDED`；超时场景执行 FAILED 含「执行超时」 |
| 10 | 并行 | PARALLEL 两分支（均 ACTION，白名单内接口）；再令其中一分支失败 | 全部成功时两分支节点轨迹齐全并继续汇聚后节点；失败时并行节点 FAILED 并按失败分支/回滚处理 |
| 11 | 子流程 | 父剧本 SUBPLAYBOOK 调子剧本；子剧本含审批节点 | 子执行 `triggerType=SUBPB`、`parentExecutionId` 正确；审批通过/子流程完成后父执行自动恢复；嵌套超过 `max-depth` 保存被拒绝 |
| 12 | 取消 | 运行中/待审批执行点取消 | 执行 `CANCELLED`，挂起节点 `CANCELLED`，待审批单 `CANCELLED`，不产生补偿记录 |
| 13 | 导出 CSV | 执行记录/审批页点击导出，Excel 打开 | 中文表头与内容正常（BOM 生效）；名称含逗号/引号/换行的字段被正确转义 |
| 14 | 权限 | 用 AUDITOR 调 `POST /soar/playbooks/save`；用 VIEWER 调 `GET /soar/playbooks` | 前者 403，后者 403；AUDITOR/SEC_ADMIN 可正常查询与导出 |
| 15 | 多实例 reaper | 部署两个节点（一 Web 一非 Web）观察 WAIT/过期审批 | 仅 Web 进程执行扫描；`soar_execution.resume_at` 到点后被清空且不重复推进 |
| 16 | 出站安全 | 将动作 url 指向 `http://127.0.0.1:8080`、`http://169.254.169.254` 或白名单外域名 | 真实执行失败且不产生出站连接；演练模式仅记录计划调用 |
| 17 | 过期清理（定时 + 手动） | 将 `AUDIT_SOAR_RETENTION_DAYS` 设为 1 重启（或把若干已终态执行的 `update_time` 改到保留期之前），等待 `cleanup-interval-ms` 触发，或调 `POST /api/soar/executions/cleanup` | 返回 `cleaned=N`（只计过期的 SUCCEEDED/FAILED/CANCELLED）；其 `soar_node_run` 与 `soar_approval` 被级联逻辑删除，执行列表/详情/导出不再出现；未到期或 RUNNING/WAITING/WAITING_APPROVAL 保留；间隔内再次调用 `cleaned=0`；`retention-days=0` 时定时与手动均不删除 |
| 18 | 历史页面取数修复 | 逐页打开「行为分析 / 关联分析 / 取证检索 / 消息中心 / 响应联动 / 场景中心」并操作分页、查询、导出 | 列表与概览有数据；失败提示显示后端 `message`；取证 CSV 导出为正常表格文件（首字节含 BOM，不再是 "undefined"） |

---

## 10. 已知限制与后续

- **过期清理为逻辑删除**：终态执行超过 `retention-days`（默认 180 天）由 `SoarRetentionService` 自动清理（也可手动 `POST /soar/executions/cleanup` 或前端按钮），级联逻辑删除轨迹与审批；不提供恢复接口，物理磁盘需运维在低峰 `OPTIMIZE TABLE` 回收；如需更长期留痕，应把执行记录归档到外部存储而不是调大保留期。
- **`ISOLATE_HOST` 为预留适配器**：真实隔离需为目标 EDR/主机安全平台填写接口地址与参数模板（保存与审批/回滚链路已就绪，真实调用复用 `OutboundActions`）。
- **并行节点为单机临时线程池**：分支仅支持 ACTION/CONDITION，不支持分支内等待/审批/子流程（校验期拒绝）；`parallel-threads` 控制并发上限，避免耗尽线程。
- **补偿栈为线性逆序**：对并行节点内的动作不参与补偿栈回滚（校验期已禁止并行分支配置补偿）；补偿动作失败不会中断其余回滚，但会使执行 `error_msg` 记录失败项。
- **审批人范围**：任意具备 `ADMIN / SEC_ADMIN` 写权限且非发起人的用户可审批；未按组织结构做更细粒度的审批组隔离。
- **前端取数约定**：`request.js` 拦截器直接返回响应体 `{code, message, data}`，正确写法是 `const res = await api(); res?.data`；`Result` 提示字段为 `message`（不是 `msg`）。本次已修复 6 个旧页面，后续新增页面沿用此约定。
- **动态验证范围**：已在 `192.168.100.21` 真机验证冒烟 22 项、WAIT+reaper、高危审批通过/驳回/职责分离、清理接口、R2/R3 概览接口（§9.1），以及 2026-12-22 上午的 D1–D6 补验：告警自动触发 `onAlert`、PARALLEL 并行与 SUBPLAYBOOK 子流程（含间接循环校验）、清理任务真实删除与三表级联、真实 HTTP 外呼与 SSRF 拦截、双 Web 实例 reaper 单次推进、前端浏览器 16 步全流程（§9.1 提示词 D 段）。**仍未经真机验证**的仅有：真实外部防火墙/EDR 动作（需目标环境白名单与接口）、审批超时自动过期（`approval-timeout-seconds` 调小后等待）、重试/失败分支/补偿回滚的真实多节点编排、AUDITOR/VIEWER 角色越权 403（单测覆盖 RBAC 切面）。

---

## 11. 2026-12-22 代码审查整改（V1–V5 / B1–B5 / G4）

对应 `docs/代码审查与整改提示词-2026-12-22.md` 提示词 A 的落地结果：

- **V1 动作目录密钥保护**（`soar/action/ActionSecretService`）：`authToken` 与 `headersJson` 中敏感头落库统一走 `CloudSecretCipher` AES-GCM（`gcm:` 前缀）；`GET /api/soar/actions` 与 `GET /api/response/actions` 返回前脱敏为 `******`；保存时回传占位值/空值回填旧密文，历史明文在首次保存时顺带迁移为密文；执行前（`PlaybookEngine.loadAction`、`ResponseOrchestrator.execute`）解密使用，解密失败记 warn 并按"未配置"处理（不会把密文当明文发出）。旧模块 `ResponseController` 同口径。
- **V2 CSV 公式注入防护**：`SoarController.csv()` 对 `stripLeading()` 后首字符为 `= + - @ \t` 的值前置 `'`，单元格限长 32767，换行替换为空格；执行记录/审批记录两处导出同时生效。
- **V3 高危动作双人复核**：新增 `audit.soar.high-risk-required-approvals`（默认 1，可设 2）。为 2 时 `doAction` 为同一高危节点生成 2 张待审批单，审批人需为 2 名不同用户（`runtime_json.approvers` 按节点记录已投票人，同一人重复投票被拒绝），全部通过后才推进执行动作；通过/驳回时自动关闭同执行其余待审批单。审批记录保留全部票。
- **V4 接入通道限流**（`collector/core/IngestRateLimiter`）：`POST /ingest/http` 按数据源、`POST /agent/logs` 按 Agent ID 做 60 秒固定窗口限流（默认 60 次/分钟，可配 0 关闭），超限在解析正文前直接返回 `429`；拒绝计数写入 `MetricsCollector`（`ingest.rate_limited`），`/api/metrics` 暴露 `audit_logs_ingest_rate_limited_total`。
- **V5 超长报文不再截断**：两个接入控制器移除 `substring(0, MAX_BODY)` 截断逻辑，超限直接返回 `413`（HTTP 2MB / Agent 5MB），避免半截 JSON 被按行写入日志库。
- **B1 审批与推进并发幂等**：`PlaybookEngine` 按 executionId 分片加 `ReentrantLock`（64 条纹，覆盖 `advance / decide / cancel / reap / 超时`）；`decide` 以 `soar_approval` 的 `status='PENDING'` 条件更新做 CAS，影响 0 行抛「审批已被处理」中止，不再继续推进或回滚；`expireApproval` 同样检查 CAS；`reap()` 先以 `clearResumeAt`（`resume_at IS NOT NULL`）或 `claimTimeout`（`status IN (...)` + `deadline <= now`）条件更新抢占，返回 1 才推进/超时收尾。
- **B2 多实例 reaper 抢占**：同上，WAIT 恢复靠 `clearResumeAt` 原子抢占、超时靠 `claimTimeout` 原子认领，多 Web 实例同时扫描只有一个推进者。
- **B3 告警后置链路可观测**：`AlertServiceImpl.createAlert` 四处静默 `catch (Exception ignored)` 改为 `log.warn`（含 alertId 与异常摘要）并计数 `alerts.posthook_failed`，`/api/metrics` 暴露 `audit_alerts_posthook_failed_total`；各链路仍互不影响。
- **B4 多表写入原子性**：`SoarRetentionService.cleanup()` 每批在 `TransactionTemplate` 内执行（先逻辑删 execution 再级联 node_run/approval，异常整体回滚，定时入口自调用也生效）；`decide` 的同步写库段（审批 CAS + 节点轨迹 + 关闭其余审批单 + 执行状态/游标）纳入事务，动作执行与补偿外呼在事务提交后、执行锁内进行。`createExecution` 当前仅单表单条 insert，无需额外事务。
- **B5 运行中剧本禁止删除**：`PlaybookService.delete` 先查 `countActiveByPlaybook`（RUNNING/WAITING/WAITING_APPROVAL），存在则拒绝并提示先取消或等待结束；执行终态后可正常删除；`SoarController.deletePlaybook` 区分 404（不存在）与 400（存在运行中执行）。
- **G4 数据范围覆盖**：`soar` 执行分页/计数/详情/导出与审批分页/计数/导出、`ueba` 风险榜与详情、`threatintel` 命中列表、`detection` 规则回测均接入 `DataScopeHelper`：SELF 仅见本人（执行 `operator` / 审批 `requested_by` / 风险实体 `USER=本人` / 命中 `user_name` / 回测日志 `userName`）；NODE 且无归属列时默认拒绝（`1=0` 或零结果），`audit.datascope.show-unassigned=true` 时放行未归属数据。

验证：新增/更新单测覆盖以上各项（`ActionSecretServiceTest`、`IngestRateLimiterTest`、`HttpIngestControllerTest`、`PlaybookEngineTest` 并发审批/双人复核/reap 幂等、`SoarControllerTest` 脱敏/公式注入/数据范围、`PlaybookServiceTest` 活跃执行删剧本、`SoarRetentionServiceTest`、`RuleBacktestServiceTest` 数据范围、`EntityRiskServiceTest`、`PrometheusMetricsControllerTest`）；`mvn -o test` 全量 381 用例通过（2 个 ES 集成用例默认跳过）。
