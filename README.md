# Log Audit System · 日志审计系统

一个面向网络安全合规场景的**集中式日志审计平台**，覆盖日志的采集、归一化、存储、检索、告警分析、可视化与运维全生命周期。采用 Spring Boot 3 + Vue 3 前后端分离架构，支持 syslog / SNMP Trap / Kafka / JDBC / 云日志等多源接入，内置规则引擎、行为基线、关联分析、合规评估与自动化响应能力。

> **许可证**：[GNU Affero General Public License v3.0 (AGPL-3.0)](./LICENSE)。任何通过网络提供本软件服务的修改版本，都必须向用户提供对应源代码。

---

## 技术栈

| 层次 | 技术 |
|---|---|
| 后端 | Java 21、Spring Boot 3.2.12、Spring Security、MyBatis、Netty、Spring Kafka、Redis、EasyExcel、POI、PDFBox、snmp4j、JSch |
| 前端 | Vue 3、Vite 6、Element Plus、Pinia、Vue Router、Axios、ECharts |
| 存储 | MySQL 8、Redis、Kafka（KRaft）、可选 Elasticsearch（全文检索版）；精简版仅 MySQL+Kafka+Redis |
| 运维 | Jenkins、Nginx、systemd、蓝绿部署脚本、SSE 实时推送 |

---

## 功能一览

### 1. 日志采集（Collector）
- **多协议接入**：Syslog（UDP/TCP/TLS）、SNMP Trap、HTTP Ingest、Kafka Topic、JDBC 轮询、文件传输、WMI、Agent 上报。
- **云日志采集**：阿里云 / 华为云 / 腾讯云日志服务接入，云账号密钥加密存储，云资源自动发现。
- **设备画像目录**：内置 `device-profiles.json` 设备型号适配库，日志源自动注册。
- **接收端口自适应**：`ReceiverPortResolver` 统一管理各协议监听端口。
- **独立采集进程**：`AUDIT_ROLE=collector` 模式下独占 514/601 等端口，主进程蓝绿升级时采集**零中断**。

### 2. 日志归一化（Normalization）
- 内置 15+ 解析器：Syslog、CEF、LEEF、JSON、KV、CSV、Grok、Windows Event、IIS W3C、Web Access、MySQL 慢查询、Kubernetes CRI、SNMP Trap、华为 VRP、DP 模板。
- 模板化提取（`SequenceAligner` / `TemplateLibrary` / `MessageTemplateizer`）与维度字典映射。
- 日志聚合（`LogAggregator`）：重复日志合并计数（`repeat_count`），保留原始数量不丢失。
- 水位线机制（`WatermarkService`）与归一化统计。

### 3. 日志检索与取证
- 多条件组合检索、全文检索、时间范围过滤、分页查询、字段 TopN 聚合统计（`GET /logs/aggregate`，双引擎一致）。
- 双版本检索引擎（`AUDIT_SEARCH_ENGINE`）：精简版纯 MySQL、全文检索版 Elasticsearch（中文分词可配置、切换只影响新索引）。
- 大规模落地：按周索引 + 分片/副本可配 + ILM 生命周期 + 读写别名，支持日增 1000 万 / 留存 1 年（详见 [`docs/单节点容量规划与落地.md`](./docs/单节点容量规划与落地.md)）。
- 检索优化与可观测性（R1）：按时间范围裁剪候选周索引、总数统计上限、深分页保护、慢查询计数、mapping 字段上限检测；运行指标 `GET /api/metrics`（Prometheus 文本，令牌或仅回环）；压测脚本 `tools/bench/bench.py`（见 [`docs/压测报告.md`](./docs/压测报告.md)、[`docs/ES端到端验证清单.md`](./docs/ES端到端验证清单.md)）。
- 事件溯源（`ForensicQuery` / `EventChain`）：按会话/资产/账号串联攻击链。
- 检索结果支持 Excel 导出（EasyExcel）。

### 4. 规则引擎与告警
- 安全规则（`SecurityRule`）与关联规则（`CorrelationService`）：条件匹配、阈值、多事件序列关联。
- CIS 内置规则加载器（`CisRuleLoader`）与安全场景库（`SecurityScenario` / `ScenarioLoader`）。
- 告警中心（`AlertCenter`）：告警事件管理、告警策略、告警去重与恢复。
- **实时推送**：基于 SSE（Server-Sent Events），`AlertSsePublisher` 抽象；采集进程经 Kafka `audit-alert-sse` 主题将告警转发至 Web 进程下发浏览器。
- **系统资源告警**：`SystemMetricsService` 采集 CPU / 内存 / 磁盘使用率，阈值触发告警并实时推送。
- **检测工程与事件运营（R2）**（详见 [`docs/检测工程与事件运营R2落地说明.md`](./docs/检测工程与事件运营R2落地说明.md)）：
  - Sigma 规则子集导入（`POST /api/detection/sigma/import`，支持多文档、`and/or/not`、`|contains/startswith/endswith/re/all`、`N of pattern`、`| count() by` + `timeframe`、`attack.*` 标签与 level 映射；dry-run 预览，单条失败隔离，内置规则不覆盖）；
  - 规则回测 dry-run（`POST /api/detection/backtest`，按 `ruleId` 或临时表达式对历史日志只读评估，MySQL 键集扫描 / ES `search_after` 双引擎，支持 simple/threshold/correlation/aggregate）；
  - 事件中心（`/api/incidents/**`，告警按同实体/规则族/ATT&CK 战术在时间窗归并，状态机新建→处理中→已闭环/误报，责任人、SLA 截止与超时、时间线、闭环备注）；
  - 误报治理（抑制规则 `/api/suppressions/**` 带过期时间与限定条件，告警人工真/误报反馈 `PUT /api/alerts/feedback/{id}`，误报率 / MTTD / MTTR / 规则排行 `GET /api/alerts/governance/*`）；
  - IOC 回溯狩猎（`POST /api/threat-intel/retro-hunt`，新 IOC 入库自动异步回溯近 N 天日志并生成汇总告警）；
  - ES 扩展字段 `dimensions` 过滤修复（eq/neq/like 生效，`lt/gt` 明确报错提示改用 MySQL 引擎）。
- **UEBA 与实体风险（R3）**（详见 [`docs/UEBA与实体风险R3落地说明.md`](./docs/UEBA与实体风险R3落地说明.md)）：
  - 实体风险分：USER / HOST / IP / ASSET 四类实体，因子 = 告警（按级别 1级2/2级6/3级10/4级16/5级24）+ IOC 命中（15+riskScore×0.25，上限 40）+ 行为异常（deviationScore×0.3）+ 响应动作（成功 8 / 未成功 4），按半衰期（默认 24h）指数衰减，综合分截断 100；`entity_risk_snapshot.factors_json` 记录权重口径与逐因子贡献；
  - 风险传播：用户（登录）→ 主机 → 资源 IP 一跳扩散（基于窗口内告警共现实体，系数/阈值/单目标上限/每源目标数均可配，严格一跳不链式放大）；
  - 可插拔行为模型 SPI（`BehaviorModel`），内置 4 个可离线训练模型：Peer Group 同伴组对比、时序季节基线 EWMA、First-Seen 首次出现关系（用户-主机 / 用户-来源IP）、稀有进程/端口组合；状态落 `ueba_model_state`，模型参数/状态/版本/训练人落 `ueba_model` 可审计；
  - 训练调度（默认每日 02:20，仅 web 进程，可配 cron / 手动触发）与冷启动（样本不足为 `COLD_START`，不产出信号）；实时检测在日志入库后异步评估 READY 模型并写 `behavior_anomaly`（Redis 按天去重）；
  - 接口 `/api/ueba/risk/**`、`/api/ueba/models/**`；前端行为分析页新增「实体风险榜」（概览卡、风险分/因子分列、因子明细抽屉、重算按钮）与「UEBA 行为模型」（训练、启停、状态审计）。

### 5. 安全态势与可视化
- 安全态势大屏（ECharts）：攻击趋势、资产分布、告警等级、地域来源等图谱。
- 行为分析（`BehaviorBaselineService`）：行为基线建模与异常检测（`BehaviorAnomaly`）；R3 增加 UEBA 实体风险榜与 4 个可插拔行为模型（见上）。
- 关联分析（`CorrelationAnalysis`）：跨日志源、跨时间的事件关联。

### 6. 自动化响应（SOAR）
- 响应规则（`ResponseRule`）与响应动作（`ResponseAction`）。
- 响应编排器（`ResponseOrchestrator`）与执行记录（`ResponseExecution`）。
- 支持封禁 IP、通知推送、工单联动等动作。
- **SOAR 剧本编排（R4）**（详见 [`docs/SOAR剧本编排R4落地说明.md`](./docs/SOAR剧本编排R4落地说明.md)）：
  - Playbook DAG（`soar_playbook.graph_json`，保存期校验无环、引用与分支约束）：节点类型 `CONDITION / ACTION / APPROVAL / WAIT / PARALLEL / SUBPLAYBOOK`，支持节点重试（0-5 次）、节点/执行超时、失败分支 `nextOnFailure`、节点级补偿动作 `compensate` 与栈式逆序回滚（补偿失败记录到 `error_msg` 并继续其余回滚）；条件表达式内置递归下降求值器（比较、`contains/startsWith/endsWith/matches/in`、`&& || !`、括号、嵌套变量，单条 ≤500 字符，无脚本引擎）；
  - 动作目录（`response_action` 加 `action_type / risk_level / params_json`，SPI `SoarActionAdapter`）：`WEBHOOK`、`BLOCK_IP`（防火墙/安全组适配）、`DISABLE_ACCOUNT`、`ISOLATE_HOST`（预留适配器，配置 url 即启用真实调用）、`NOTIFY`（站内通知）、`CREATE_TICKET`（建事件工单 + 时间线）；所有出站统一走 `SsrfSafeHttpClient`（http/https、禁重定向、内网地址 fail-closed、出站白名单），变量模板 JSON 转义防注入；
  - 高危审批：类型属 `BLOCK_IP / DISABLE_ACCOUNT / ISOLATE_HOST` 或 `riskLevel=HIGH` 的真实执行必须人工审批（`soar_approval` 记录申请人/审批人/意见/时间/过期时间，职责分离、并发决定受 `status='PENDING'` 条件更新保护、超时自动过期）；显式 `APPROVAL` 节点支持任意流程卡点；审批记录与执行记录均可导出 CSV（UTF-8 BOM + 转义）；
  - dry-run 演练模式：剧本级默认或运行级覆盖；跳过审批、HTTP 动作仅记录计划调用、通知/工单不写库，全程留节点轨迹；等待/审批/子流程挂起后由 `PlaybookEngine.reap` 定时恢复（仅 Web 进程，游标持久化于 `soar_execution.runtime_json`，单次推进上限 500 步）；
  - 告警自动触发：`AlertServiceImpl.createAlert` 在告警落库后异步评估 `auto_execute=1` 的剧本（按 `trigger_min_level` 与 `trigger_alert_type` 匹配），不阻塞告警主链路；
  - 记录保留与清理：`SoarRetentionService` 定时（默认每小时、仅 Web 进程）逻辑删除超过 `audit.soar.retention-days`（默认 180 天）的终态执行并级联清理节点轨迹与审批记录（分批 500 条、单轮 ≤200 批、活跃执行永不清理），也可通过 `POST /api/soar/executions/cleanup` 或页面「清理过期」按钮手动触发；容量稳态约 1.7-2.8 GB（日增 1000 次执行），不再线性增长；
  - 接口 `/api/soar/**`（动作目录、剧本管理、手动运行、执行分页/详情/取消、过期清理、审批分页/决定、CSV 导出、概览统计）；前端新增「自动化响应」页（剧本列表/新建编辑带 DAG 模板与格式化、手动运行/演练、执行轨迹抽屉逐节点状态与输入输出、人工审批通过/驳回、动作目录维护、清理过期、导出与概览）；
  - 端到端冒烟脚本 `infra/scripts/soar_smoke.py`（部署环境执行，演练模式验证 告警→条件→封禁→通知 剧本与轨迹/CSV 导出）。
  - 审查整改（2026-12-22，V1–V5 / B1–B5 / G4）：动作目录 `authToken`/敏感头 AES-GCM 加密落库且接口脱敏、CSV 公式注入防护、高危动作双人复核（`AUDIT_SOAR_HIGH_RISK_REQUIRED_APPROVALS=2`）、执行锁 + 审批/超时/reaper 条件更新抢占、告警后置失败计数与日志、`/api/metrics` 新增 `audit_alerts_posthook_failed_total` 与 `audit_logs_ingest_rate_limited_total`；执行/审批/UEBA 风险榜/情报命中/规则回测均接入分级分权数据范围；详见 `docs/SOAR剧本编排R4落地说明.md` §11。
  - 已在测试机 `192.168.100.21`（MySQL/Kafka/Redis 独立环境）完成部署与真机验证：冒烟脚本 22/22、WAIT 节点 reaper 恢复、高危审批通过/驳回/职责分离、清理接口、R2/R3 概览接口；详见 `docs/SOAR剧本编排R4落地说明.md` §9.1。
  - 真机补验（2026-12-22 上午，提示词 D，D1–D6 全通过）：告警自动触发 `onAlert`、PARALLEL 并行与 SUBPLAYBOOK 子流程（新增 A→B→A 间接循环拒绝）、过期清理真实删除三表级联、真实 HTTP 外呼（`gcm:` 密文解密后带 `Authorization` 发出）与 127.0.0.1/169.254.169.254 SSRF 拦截、双 Web 实例 reaper 单次推进、前端浏览器 16 步全流程（建剧本→运行→待审批→通过/驳回→轨迹→导出 CSV→清理过期→删除）；期间修复前端雪花 ID `Number()` 精度丢失与「清理过期」按钮函数误嵌套两处缺陷。详见 `docs/SOAR剧本编排R4落地说明.md` §9.1 提示词 D 段。

### 7. 威胁情报（P0）
- IOC 指标库（ip/domain/url/md5/sha256）+ 内存匹配引擎（精确 + 域名后缀），命中按置信度/风险分阈值提权告警并留痕。
- 情报源拉取（abuse.ch URLhaus/Feodo/SSLBL、CISA KEV、OTX），统一走防 DNS rebinding 的安全出站客户端；默认关闭，需放通出站白名单。
- 批量导入（纯文本 / CSV / JSON · OTX / STIX 2.1）、200+ 内置规则 ATT&CK 战术映射与覆盖度报表。
- 详见 [`docs/威胁情报与ATT&CK落地说明.md`](./docs/威胁情报与ATT&CK落地说明.md)。

### 8. 合规管理
- 合规标准 / 检查项 / 评估记录（`ComplianceStandard` / `ComplianceCheck` / `ComplianceAssessment`）。
- 合规评估器（`ComplianceEvaluator`）按规则集自动打分。

### 9. 报表中心
- 报表模板、`ReportDataService` 数据聚合、PDF（`PdfReportGenerator`）/ Word（`WordReportGenerator`）导出。
- 自定义报表设计器（`CustomReportDesigner`）。
- 定时任务生成与归档。

### 10. 资产管理
- 资产台账（`Asset`）、资产生命周期（`AssetLifecycleLog`）、资产自动发现（云资源 / 日志源）。
- 分级分权（数据权限 `DataScope`，RBAC `SysUser` / `SysRole`）。

### 11. 存储生命周期
- 分层存储策略（Hot / Warm / Cold / Frozen），设计模式 Strategy + Decorator + Chain 实现。
- 冷热数据物理介质隔离、ILM 策略（`IlmPolicyBuilder`）。
- 归档（`ArchiveService`）、备份（本地 / NFS / FTP）、保留策略（`RetentionPolicyService`）、容量监控。
- 完整性校验：Hash 链（`HashChain`）防篡改、Gzip 压缩、列式 / 字典 / 差分编码。

### 12. 系统管理与安全
- 认证授权：JWT + 验证码（`CaptchaService`）、Token 黑名单、会话空闲超时。
- **登录防爆破**：Redis（`audit:loginfail:*`）记录失败次数，支持按 IP / 账号 / 来源 IP 多维判定，1 小时内 5 次失败全屏蓝底阻断并倒计时，管理员可解锁。
- 可信代理 XFF 解析（`ClientIpResolver`），拒绝全放行配置。
- 审计监督（`OperationLogAspect`）：操作日志留痕、口令策略（`PasswordPolicyService`）。
- 网络管理（`NetworkManageController`）：网卡识别、IP 设置、ping / traceroute 诊断、NTP 时间同步、日志时间语义说明。
- 系统设置热更新（`RuntimeSettings` / `SettingsBootstrap`），统一时区。
- 健康探针：`/api/health/live`、`/api/health/ready` 探测 DB / Redis。

### 13. 集群与部署
- 集群节点心跳（`ClusterNode` / `ClusterHeartbeat`）。
- **蓝绿部署**（`deploy_bluegreen.py`）：临时端口预热 → 健康探针 → Nginx 切流 → 失败回滚，补丁式升级几乎无需重启。
- **补丁式热升级**：Redis 分布式锁避免并发升级，主进程与采集进程解耦。
- Jenkins CI/CD（`Jenkinsfile`）与一键部署脚本。

### 14. R5 类 SPL 管道分析与定时检索
- 管道语法：`search <字段><op><值> | where ... | stats count|sum|avg|min|max(<数值字段>) by <字段> | sort | top | head`，自研解析器（无脚本引擎），字段白名单 + 语句/段数/行数/时间范围硬上限；MySQL `GROUP BY` 与 ES `terms` 聚合双引擎等价，同一结构返回（`POST /api/logs/pipe`）。
- 保存检索（`saved_search`）支持新建/改名/删除/立即执行；定时检索（`scheduled_search`）按 cron 执行，条件更新抢占防多实例重复，命中可生成告警（同日去重），每次执行写 `scheduled_search_run` 留痕且失败不静默。
- 前端「日志检索」页增加管道模式与结果表，`/saved-searches` 管理保存检索与定时任务；详见 [`docs/R5第一阶段-管道分析与定时检索.md`](./docs/R5第一阶段-管道分析与定时检索.md)。
- 测试机 `192.168.100.21` 已验证：DDL 幂等两遍、管道查询 200、非法管道 400、保存检索创建、定时任务 22 秒内 2 次 SUCCESS 留痕与启停删除；全量 401 用例通过。

### 15. R5 第二阶段：接入扩展
- NetFlow v5/v9 与最小 IPFIX UDP 接收（默认 2055/udp，可关闭）：模板缓存、报文限长/限条、可信源白名单、未知模板丢弃计数，流记录转统一事件直接入湖；`/api/metrics` 暴露 `audit_netflow_*_total`。
- 解析器 SPI：15 个内置解析器全部走 `LogParser` 责任链；外部 jar 仅从本地白名单目录加载（包名白名单 + 独立 ClassLoader + 只调用 SPI 方法），默认关闭。
- HTTP 接入支持 gzip（`Content-Encoding: gzip`，有界解压防压缩炸弹）、按令牌限流与批量上限 413 明确报错；提供 `infra/scripts/push_http_example.py` 与 `netflow_e2e.py`，令牌只从环境变量读取。
- 测试机真机已验证 v5/v9 报文解析落库（字段正确、解析器标识正确），验证后恢复配置；全量 412 用例通过。详见 [`docs/R5第二阶段-接入扩展.md`](./docs/R5第二阶段-接入扩展.md)。

### 16. 情报源增强与审批 SLA（G6–G8）
- 多租户评估结论：**当前不做**多租户改造（单组织内网平台，`DataScopeHelper` 已满足分级分权；行级 tenant_id 改造面与回填风险过高）；方案对比与未来触发条件见 [`docs/多租户设计评估.md`](./docs/多租户设计评估.md)。
- MISP Event / TAXII 2.1（STIX Bundle）情报消费：URL/API Key 配置化，Key 支持 `gcm:` 密文，出站统一走 `SsrfSafeHttpClient` 白名单；IOC 支持只读导出 STIX 2.1 Bundle。
- 审批 SLA：到期前 30 分钟提醒、超时可配置自动升级（延长截止时间 + 通知指定审批人，不改变审批权限）；提醒/升级各只执行一次，失败不静默。详见 [`docs/G7G8-情报源增强与审批SLA.md`](./docs/G7G8-情报源增强与审批SLA.md)。
- 测试机真机已验证 STIX 导出 200、MISP 未启用 fail-closed、审批 SLA 到期前提醒落库与站内消息；全量 419 用例通过。

---

## 系统架构

```
                         ┌──────────────────────┐
   Syslog/TLS/SNMP/Kafka │  采集进程 (collector) │
   云日志/JDBC/HTTP ─────▶│  AUDIT_ROLE=collector │
                         │  端口 514/514/601     │
                         └──────────┬───────────┘
                                    │ Kafka audit-normalized
                                    ▼
                         ┌──────────────────────┐
                         │   Web 进程 (8080)     │
                         │  AUDIT_ROLE=web       │
                         │  入库 / 规则 / API     │
                         └──────────┬───────────┘
                                    │ SSE
                                    ▼
                         ┌──────────────────────┐
                         │  Vue 3 前端 (Nginx)   │
                         └──────────────────────┘
```

Web 与 Collector 双进程部署，通过 Kafka 解耦；蓝绿升级只重启 Web 进程，采集持续运行。

---

## 快速开始

```bash
# 后端构建（需 JDK 21 + Maven）
cd backend
mvn clean package -DskipTests

# 前端构建
cd frontend
npm install && npm run build:prod

# 初始化数据库
mysql -u root -p < infra/mysql/init/schema.sql

# 配置 infra/.env 后启动基础设施
cd infra && docker compose up -d

# 启动应用（示例）
java -jar backend/target/log-audit-system.jar
```

详细部署见 [`docs/部署文档.md`](./docs/部署文档.md)、[`docs/部署报告-192.168.100.3.md`](./docs/部署报告-192.168.100.3.md) 与 [`docs/部署报告-192.168.100.21.md`](./docs/部署报告-192.168.100.21.md)。

> 默认管理员账号密码等敏感信息**不在**本仓库中明文存放，请部署时通过环境变量或初始化脚本自行设置。

---

## 目录结构

- `backend/` — Spring Boot 后端源码与 MyBatis 映射
- `frontend/` — Vue 3 前端源码
- `infra/` — Docker Compose（精简版 `docker-compose.lite.yml` / 全文检索版 `docker-compose.full.yml` / IK 覆盖 `docker-compose.ik.yml`）、MySQL / ES 配置
- `deploy/` — 部署脚本、蓝绿发布、运维工具
- `docs/` — 部署文档、安全审计报告、架构设计文档

---

## 许可证

本项目使用 **GNU Affero General Public License v3.0** 开源，详见 [LICENSE](./LICENSE)。

简而言之：
- 可以自由使用、修改、分发；
- **若修改后通过网络对外提供服务，必须向用户开放修改版源码**；
-  derivatives 必须同样采用 AGPL-3.0；
- 不提供任何担保。
