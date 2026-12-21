# 一流 SIEM 差距审查与补齐提示词

> 审查日期：2026-12-21　审查基线：`f34206c`（P0 威胁情报 + P1 单节点 ES 保守配置 + 归档回灌全量重建均已落地）

## 一、审查结论

**定位**：合规导向的集中式日志审计平台，**二流偏上**。强在"安全闭环 + 双版本检索 + 存储全生命周期 + 合规报表"；短板全部集中在 **检测工程深度、事件运营、UEBA、SOAR、平台可观测性** 五个方向——这正是一流 SIEM（Splunk ES / Sentinel / QRadar / 国内态势感知）的分水岭。

| 能力域 | 现状（证据） | 与一流的差距 | 优先级 |
|---|---|---|---|
| 数据面：采集 / 解析 | 17 种解析器（Syslog/CEF/LEEF/Grok/JSON/KV/CSV/WebAccess/IIS/W3C/K8s/MySQL 慢查询/VRP/SNMP trap/Windows Event）；Kafka 可选；Syslog TCP/UDP/TLS | 缺流量类（NetFlow/IPFIX/sFlow）、云审计（ActionTrail/CloudAudit/CloudTrail）、API Push 与解析插件 SPI | R5 |
| 检索与存储 | 双引擎（MySQL / ES 8.12）；ES 按周索引 3 主 0 副 + ILM 365 天 + 读写别名 + 分词器零停机切换 + 归档回灌全量重建 | 无并行分片/跨索引查询优化（`ElasticsearchSearchEngine` 无 aggs/msearch）；**无压测与基准数据**；无真实 ES 滚动端到端验证记录 | **R1** |
| 检测：规则 / 关联 | `RuleEngine` 有 keyword/threshold/correlation/aggregate + 去重窗口；内置 200+ 规则带 ATT&CK 映射；`CorrelationService` 按维度聚链 | 无 Sigma 导入导出；无规则回测（历史 dry-run）与误报反馈；无保存检索 / 定时检索；关联停留在同桶分组而非带时序状态机的多步序列 | R2 / R5 |
| 威胁情报 | P0 已闭环：IOC 库 + 内存匹配（精确/域名后缀）+ 免费源拉取 + 命中留痕 + 覆盖度报表 | 可选增强：MISP/TAXII 消费、STIX 导出、回溯狩猎（新 IOC 对历史检索命中） | R2 附带 |
| UEBA | `BehaviorBaselineService` 仅 4 维 z-score（loginHour/loginIp/opFreq/traffic）+ 阈值告警 | 无统一实体风险分、无 peer group、无时序季节性、无 first-seen、无风险传播图、模型不可解释 | **R3** |
| 事件运营 | `AlertCenter` 告警去重 + 恢复 + SSE 推送 | 无 Incident/Case 归并与工单流转（SLA、责任人、状态机、闭环备注、证据链、审批留痕）；无 MTTD/MTTR 度量 | **R2** |
| SOAR | `ResponseOrchestrator`：告警触发单动作 → webhook 渲染占位符 → 重试/延迟；有执行记录 | 无 Playbook DAG（条件/分支/审批/等待/子流程/超时/补偿回滚）；动作目录只有 webhook，缺防火墙封禁、禁用账号、隔离主机等，且无 dry-run 演练 | **R4** |
| 平台可观测性 | `/api/health/live`、`/ready`；蓝绿部署 + 热升级 + 集群心跳 | 无 Micrometer/Prometheus 指标（全仓 0 处）；无采集延迟/队列积压/丢弃数/ES 写失败/慢查询指标；无链路追踪 | **R1** |
| 高可用 / 多租户 | 单节点 ES、单 MySQL；DataScope 仅数据权限（全仓 1 处 tenant 字样） | 单点风险；无真正多租户隔离（等保场景可接受，先做设计不动代码） | R5（评估） |
| 强项（不回退） | 安全闭环（路径穿越/反序列化/SSRF/fail-closed/出站白名单）；Hash 链防篡改 + 列式压缩归档；PDF/Word 报表；合规评估；蓝绿发布 | — | 约束 |

**一句话**：P0 补齐了"情报"，P1 补齐了"规模"；要接近一流，下一步按 **R1 吞吐与观测 → R2 检测工程与事件运营 → R3 UEBA → R4 SOAR 剧本 → R5 分析语言与接入** 推进。

---

## 二、AI 提示词（整段复制给 AI 即可）

```text
# 角色
你是日志审计 / SIEM 平台的首席架构师兼资深后端工程师，熟悉 Splunk ES、Microsoft Sentinel、QRadar 的检测工程与运营模型。你负责把本项目从"合规导向的集中式审计平台（二流偏上）"推进到"接近一流 SIEM"，按 R1→R5 阶段推进，一次只做一个阶段。

# 项目基线（执行前必须先读代码核对，以下为事实摘要）
- 仓库：log-audit-system/（backend=Java 21 + Spring Boot 3.2 + MyBatis；frontend=Vue 3 + Element Plus；infra=Docker Compose + MySQL 8 + Redis + 可选 Kafka + 可选 ES 8.12.2）
- 构建：Maven 用 /c/Users/Administrator/.workbuddy/binaries/maven/apache-maven-3.9.9/bin/mvn；后端 `mvn test` / `mvn -DskipTests package`；前端 `npm run build`（在 frontend/ 下）
- 已闭环的安全基线（任何改动不得回退）：toRealPath 路径穿越防护、禁用 Jackson default typing、Redis/JDBC 白名单、ProductionSecurityGuard fail-closed、SsrfSafeHttpClient（防 DNS rebinding）、OutboundUrlGuard、出站白名单（deploy/security/egress/）
- 检索架构：`AUDIT_SEARCH_ENGINE=mysql|elasticsearch` 双版本；统一接口 LogSearchEngine；ES 已落地 按周索引（3 主 0 副，命名 {alias}-{analyzer}-{yyyy}W{ww}）、ILM（hot→delete 365 天）、读别名覆盖全部周索引 + 写别名指向当前周、/reanalyze 只影响新索引（零重建）、/reindex 全量重建 = ArchiveReplayService 归档回灌 + MySQL 从归档最大 id 补尾
- 容量基线：日增 1000 万条、留存 1 年 = 36.5 亿条；单条 _source 基准 1KB → ES 约 8TB 可用；磁盘/内存预算不扩容（ES 堆 ≤ 4g，单节点）
- 检测现有资产：RuleEngine（keyword / threshold / correlation / aggregate + 去重窗口）、BuiltinRuleLoader（内置规则已带 ATT&CK 字段）、CorrelationService（跨设备聚链）、ScenarioService、BehaviorBaselineService（仅 loginHour/loginIp/opFreq/traffic 四维 z-score）、ResponseOrchestrator（单动作 webhook + 占位符 + 重试）、threatintel 包（IOC 匹配 + 免费源拉取 + 覆盖度）、AlertService（告警去重 + 恢复）、report 包（PDF/Word 报表）、compliance 包、storage 包（ArchiveService/HashChain/GzipCodec/RetentionPolicyService）
- 归一化：normalizer/parser 已有 17 种解析器（Syslog/Cef/Leef/Grok/Json/Kv/Csv/WebAccess/IisW3c/KubernetesCri/MysqlSlowQuery/HuaweiVrp/SnmpTrap/WindowsEvent/DpTemplate 等）
- 数据库变更规范：infra/mysql/init/schema.sql 里用 `SET @c = (SELECT COUNT(*) ...)` 幂等 ALTER 模式追加；不用 Flyway
- 全部包路径前缀 com.audit；字段命名与现有风格一致（驼峰 + MyBatis XML）

# 总目标
在不破坏既有安全闭环与双版本检索的前提下，按 R1→R5 顺序补齐与一流 SIEM 的差距。每阶段完成后系统在该能力域达到"可上线、可运维、可审计"。

# 硬约束（违反任一条视为不合格）
1. 不回退任何安全基线；新增出站调用一律走 SsrfSafeHttpClient + 出站白名单；新增 HTTP 接口一律遵循现有鉴权/RBAC/审计切面。
2. 不破坏双版本检索：新检索能力必须同时支持 mysql 与 elasticsearch 两种 engine，行为等价，或明确降级说明。
3. 不写演示桩、不硬编码样例数据、不跳过测试；所有数字/结论必须来自真实执行输出。
4. 单节点保守预算：不假设扩容；ES 堆 ≤4g；新表/新索引必须给出容量估算。
5. 每阶段开始：先输出《改动清单》（文件级：路径 + 改什么；新增表幂等 DDL；新增配置项 env 名 + 默认值；影响面；风险与回滚；验收用例），然后停止，等我回复"确认"再动手。不要一次跨阶段。
6. 每阶段收尾：`mvn test` 全绿（允许真实 ES 集成测试默认跳过）→ `mvn -DskipTests package` 成功 → `npm run build` 成功 → 更新 docs/ 与 README → `git commit`（中文，前缀 feat/Px 阶段名）。编译/测试失败必须修到全绿再汇报。
7. 环境受限（本机无 ES/无 Docker）时如实说明，并把剩余动态验证写成可执行的验证清单（命令 + 预期）。
8. 汇报格式：先给结果（改了什么/验证数字/commit），再给未完成项与风险。

# 阶段路线（每次只做一个阶段，先清单后动手）

## R1 检测与检索吞吐 + 可观测性（收尾 P1）
要解决：无压测数据、ES 查询未针对跨周索引优化、无运行指标。
交付：
- ES 查询优化：跨周索引检索走一次请求；利用 alias 过滤；对 `audit-log-fulltext` 的常见查询路径（时间范围 + 关键字 + 过滤）做 slow log 分析与请求体优化；必要时引入 msearch 合并 Dashboard 统计请求。
- 压测工具：`tools/bench/` 下可运行的写入生成器 + 检索基准脚本（并发写入 N docs/s、检索 P50/P95/P99、统计类查询），产出 `docs/压测报告.md` 模板与本次基线数字。
- 真实 ES 端到端验证清单：跨周 rollover、ILM 绑定生效、读别名新增周索引、写别名原子切换、/reanalyze 零停机、/reindex 归档回灌、损坏归档跳过。
- 运行指标：暴露 `/actuator/prometheus`（或轻量 `/api/metrics`），至少覆盖：采集吞吐、队列积压、丢弃数、ES 写入成功/失败数、慢查询次数、JVM 堆。同步加 Grafana/Prometheus 抓取配置示例。
- 索引治理：防字段爆炸（mapping 字段上限检测告警或 dynamic 策略），`_source` 精简评估。
验收：压测脚本可复现并给出数字；指标端点有输出；新增单测；全量测试通过。

## R2 检测工程与事件运营（告警中心 → 事件中心）
要解决：规则不可回测、误报无治理、告警无法归并为事件。
交付：
- Sigma 规则导入（子集：logsource / detection(selection, condition 逻辑) / 时间窗），映射到现有 RuleEngine 表达；导出不做或后续；导入失败行明确报错。
- 规则回测：给定规则 + 时间范围，对历史日志（MySQL 或 ES 按当前 engine）dry-run 输出命中数与样本，不改生产状态。
- Incident/Case 管理：告警按 同实体/同规则族/同 ATT&CK 战术 在时间窗内归并为事件；事件有状态机（新建→处理中→已闭环→误报）、责任人、SLA 截止时间、时间线（关联告警与日志）、闭环备注；新增表幂等 DDL；前端事件中心页。
- 误报治理：抑制规则（按实体/规则/时间窗，带过期时间）、告警真/误报标记回流统计（规则误报率、TOP 命中规则、MTTD/MTTR）。
- 威胁情报附带：新 IOC 入库后对近 N 天检索回溯命中（retro-hunt）。
验收：导入 1 条公开 Sigma 规则能命中样本日志；回测接口返回命中数；事件状态流转有单测；全量测试通过。

## R3 UEBA 与实体风险
要解决：行为分析停留在 4 维 z-score，无统一风险视图。
交付：
- 实体风险分：user / host / ip / asset 四类实体，因子 = 告警（按级别加权）+ IOC 命中 + 行为异常 + 响应动作，带时间衰减；得分必须可解释（列出贡献因子与权重）。
- 行为模型扩展（可插拔 SPI，至少两个可离线运行）：peer group 对比、时序季节基线（EWMA）、first-seen 关系（用户首次登录该主机 / IP 首次出现）、稀有进程/端口组合。
- 风险传播：登录→主机→访问资源一跳扩散（上限可配），写入风险快照表。
- 训练调度、冷启动策略、模型参数落库可审计；前端行为分析页展示实体风险榜与因子明细。
验收：构造异常样本能触发对应因子并解释；风险分单测覆盖衰减与权重；全量测试通过。

## R4 SOAR 剧本编排
要解决：只有单动作 webhook 响应，无剧本。
交付：
- Playbook DAG：节点类型 条件 / 动作 / 人工审批 / 等待 / 并行 / 子流程；支持超时、重试、失败分支、补偿动作。
- 动作目录（全部出站走 SsrfSafeHttpClient + 白名单）：封禁 IP（防火墙/安全组 API 适配）、禁用账号、隔离主机（接口预留适配器）、发通知、Webhook、创建工单。
- 审批：高危动作需审批人，审批记录与执行记录可导出；dry-run 演练模式（只记录不执行）。
- 前端自动化响应页：剧本列表、执行轨迹（每节点状态）。
验收：一条"告警→条件→封禁→通知"剧本可 dry-run 跑通并留执行轨迹；节点失败能走失败分支或补偿；全量测试通过。

## R5 分析语言与生态接入
要解决：只有结构化条件查询，无管道分析、无定时检索、接入面仍偏日志。
交付：
- 类 SPL 检索管道（最小可用子集）：`search <条件> | where | stats count/sum/avg by ... | sort | top | head`，翻译到 MySQL 与 ES 两个引擎（ES 用 aggregations），双版本结果等价。
- 保存检索 + 定时任务：按 cron 执行，可输出为告警或报表。
- 接入扩展：API Push 通用端点（带鉴权与限流）、NetFlow/IPFIX（至少 v5/v9 解析入库）、云审计（阿里云 ActionTrail / 腾讯云 CloudAudit 拉取，走白名单）；解析器 SPI 插件化。
- 多租户评估：只给设计方案（是否引入 tenant 维度、对现有表/索引/查询的影响），不改代码。
验收：同一条管道查询在 mysql 与 es 引擎下返回一致结果（有对照单测）；定时检索能触发并留痕；全量测试通过。

# 可直接复用的资产（先读再设计，禁止重造）
- 安全：security/（SsrfSafeHttpClient、OutboundUrlGuard、ProductionSecurityGuard）、config/RedisConfig、config/SecurityConfig
- 规则与检测：rule/RuleEngine、rule/BuiltinRuleLoader、analyze/correlation/CorrelationService、analyze/scenario/*、analyze/behavior/BehaviorBaselineService、analyze/response/ResponseOrchestrator、analyze/situation/*
- 告警与通知：service/AlertServiceImpl、notify/NotificationDispatcher、sse/*
- 检索与存储：search/*（LogSearchEngine、EsIndexManager、EsReindexService、ArchiveReplayService、EsLogIndexWriter、EsQueryBuilder）、storage/*（ArchiveService、HashChain、GzipCodec、RetentionPolicyService）
- 情报：threatintel/*（IocMatcher、ThreatIntelService、ThreatIntelScheduler、parser/*）
- 报表/合规：report/*、compliance/*
- 配置规范：backend/src/main/resources/application.yml + infra/.env.example（新增配置必须两处同步 + 文档）

# 第一轮只做这件事
先读代码（至少：rule/RuleEngine、search/ 下核心类、analyze/response、analyze/behavior、docs/单节点容量规划与落地.md、infra/mysql/init/schema.sql 的相关表），然后只输出 **R1 的《改动清单》**（文件级改动、新增配置、影响面、风险与回滚、验收用例、预计新增测试数），停下等我确认。不要改任何文件。
```

---

## 三、使用说明

1. 整段复制上面代码块，粘贴到新会话的第一条消息即可（提示词自带项目基线，不依赖历史上下文）。
2. 每个阶段 AI 会先给《改动清单》，确认后才会动手；阶段完成会自动跑测试/打包/前端构建并提交。
3. 建议顺序不要跳：R1 先补观测与压测（否则后面所有优化无数据支撑），R2 事件运营与 R1 的指标（MTTD/MTTR）天然衔接，R3/R4 建立在这些之上。
