# G7 情报源增强 + G8 审批 SLA

> 对应 `docs/代码审查与整改提示词-2026-12-22.md` 提示词 E，2026-12-22 落地。多租户评估见 `docs/多租户设计评估.md`。

## 1. G7：MISP / TAXII 消费与 STIX 2.1 导出

**新增/修改**
- `threatintel/parser/MispFeedParser.java`：MISP Event JSON（`Event.Attribute`）→ IOC；映射 ip/domain/url/md5/sha256，MISP 威胁等级 1~4 → 置信度 90/80/70/60。
- `threatintel/parser/TaxiiFeedParser.java`：TAXII 2.1 携带的 STIX 2.1 Bundle（`objects[type=indicator]`）→ IOC；只解析白名单观察表达式（ipv4/ipv6/domain/url/hash），不执行表达式语言。
- 两者注册进 `ThreatIntelService.parsers`（`feed_format=misp|taxii`），复用既有 `importIocs` 幂等入库、IOC 匹配与回溯链路。
- `threatintel/MispTaxiiClient.java`：URL/开关来自配置，API Key 支持 `gcm:` 密文（`CloudSecretCipher`，历史明文兼容但绝不落日志）；所有出站统一走 `SsrfSafeHttpClient`（DNS rebinding / 出站白名单防护）。
- `threatintel/StixExportService.java` + `GET /api/threat-intel/export/stix?limit=`：只读导出 STIX 2.1 Bundle（`spec_version=2.1`、indicator 对象、白名单 pattern、稳定 UUID），无网络 I/O。
- `POST /api/threat-intel/pull/misp`、`/pull/taxii`：仅 ADMIN/SYS_ADMIN；未启用时明确 400，不静默。

**配置**（application.yml + infra/.env.example）
`AUDIT_TI_MISP_ENABLED/URL/API_KEY`、`AUDIT_TI_TAXII_ENABLED/URL/API_KEY`，默认全部关闭；API Key 可先用 `CloudSecretCipher` 加密为 `gcm:` 值再写入配置。

## 2. G8：审批 SLA 提醒与升级

**新增**
- `soar_approval_sla` 表（幂等追加，`UNIQUE KEY uk_sla_approval(approval_id)`）：`reminded_at / escalated_at / escalated_to / status`，提醒与升级各只执行一次。
- `ApprovalSlaService`：`@Scheduled` 仅 web 进程执行；扫描 PENDING 且带截止时间的审批：
  - 距到期 ≤ `approval-sla-reminder-minutes`（默认 30）时写站内消息「审批即将超时」；
  - 超时且 `approval-sla-escalation-minutes > 0`（默认 0=关闭）时，以 CAS 延长截止时间并记录升级说明，同时向 `approval-sla-escalate-to` 指定用户发「审批超时已升级」消息。
- **权限边界**：升级只延长截止时间 + 发通知，**不改变审批权限**（仍由原有 `decide` 的角色/职责分离校验把关）；收件人默认仅发起人，配置指定则覆盖。
- `SoarApprovalMapper.selectPendingWithDeadline` 与 `extendExpire`（`WHERE status='PENDING'` CAS）；`InMemorySoarStore` 同步实现。

**配置**
`AUDIT_SOAR_APPROVAL_SLA_ENABLED=true`、`AUDIT_SOAR_APPROVAL_SLA_REMINDER_MINUTES=30`、`AUDIT_SOAR_APPROVAL_SLA_ESCALATION_MINUTES=0`、`AUDIT_SOAR_APPROVAL_SLA_ESCALATE_TO=`、`AUDIT_SOAR_APPROVAL_SLA_POLL_MS=60000`。

## 3. G6：多租户结论

**不做多租户改造**。现状是单组织内网审计平台，`DataScopeHelper` 的 ALL/SELF/NODE 已满足分级分权；方案 A（行级 tenant_id）需改 50+ 表与 200+ 注入点且历史回填风险高，方案 B/C 运维成本 O(租户数)。完整对比与未来触发条件见 `docs/多租户设计评估.md`。

## 4. 验证结果（2026-12-22）

**单测**：`mvn -o test` **419 用例 0 失败 0 错误 2 跳过**。新增 `ExternalFeedParserTest`（MISP/TAXII 解析、畸形输入）、`StixExportServiceTest`（Bundle 结构、spec_version、白名单 pattern）、`ApprovalSlaServiceTest`（提醒/升级/关闭）；`InMemorySoarStore` 补齐新 Mapper 方法。

**测试机 `192.168.100.21` 真机**（jar 106,762,190 字节，DDL 幂等追加 `soar_approval_sla` 成功）：
- `GET /api/threat-intel/export/stix?limit=5` → `{"code":200,"type":"bundle","spec_version":"2.1","objects":[]}`（测试机无启用 IOC）。
- `POST /api/threat-intel/pull/misp` → `code=400`「MISP 情报源未启用」，fail-closed 生效。
- 审批 SLA：建 `e2e-sla-*` 剧本并运行至 WAITING_APPROVAL，把审批截止时间改到 3 分钟后；60 秒轮询后 `soar_approval_sla` 出现 `REMINDED` 行（`reminded_at` 非空），`notification_message` 出现「审批即将超时」站内消息（收件人 admin）。验证后已取消执行、删除剧本并物理清除审批/执行/消息/SLA 记录。

**构建**：`mvn -o -DskipTests package` 通过、`frontend npm run build` 通过。

## 5. 已知限制

- MISP/TAXII 只做事件/指标消费，不做 MISP 事件关联关系同步；STIX 导出只输出 indicator，不含 relationship/bundle 级签名。
- API Key 以 `gcm:` 密文写入配置，仍需运维保证配置文件权限（不进仓库）；明文兼容仅用于存量迁移。
- 审批 SLA 升级默认关闭（仅提醒）；启用后是「延长截止时间 + 通知指定审批人」，不是把审批权转移给新用户。
- SLA 轮询 60 秒，提醒/升级时间精度为分钟级；与 R4 reaper 的审批过期（默认 24h）共存，升级后的截止时间以 reaper 扫描为准。
